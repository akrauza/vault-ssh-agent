// Package vault talks to HashiCorp Vault on the agent's behalf: it logs in
// with the configured auth method, keeps the agent's own token renewed, and
// signs SSH public keys. It never reads ~/.vault-token or invokes the vault
// CLI.
package vault

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/vault/api"

	"github.com/akrauza/vault-ssh-agent/internal/auth"
	"github.com/akrauza/vault-ssh-agent/internal/config"
	"github.com/akrauza/vault-ssh-agent/internal/tokenstore"
)

// ErrNoToken means the agent has no usable token and must log in.
var ErrNoToken = errors.New("no valid Vault token; run 'vault-ssh-agent login'")

// SignRequest describes one certificate to be signed.
type SignRequest struct {
	Mount      string
	Role       string
	PublicKey  string   // authorized_keys format
	Principals []string // empty uses the role's default_user
	TTL        time.Duration
	Extensions []string // nil uses the role's default_extensions
}

// Signed is a certificate Vault issued, with what identifies the request in
// Vault's own audit log.
type Signed struct {
	Certificate string // authorized_keys format
	RequestID   string
	// TokenAccessor names the token used without being able to act as it.
	TokenAccessor string
}

// Client is the agent's Vault client.
type Client struct {
	cfg    config.Vault
	store  tokenstore.Store
	api    *api.Client
	log    *slog.Logger
	method auth.Method

	// AutoLogin lets SignKey log in on demand when the method can run
	// unattended. Logins only ever happen when a certificate is needed.
	AutoLogin bool

	// Record, if set, receives logins, logouts and the use of a stored token
	// for the audit log. It never sees a token.
	Record func(event string, attrs ...slog.Attr)

	mu       sync.Mutex // guards the fields below and serialises renewal
	token    string
	accessor string
	expires  time.Time     // zero for non-expiring tokens
	ttl      time.Duration // TTL as of the last load or renewal
	capped   bool          // renewal no longer extends the token (max TTL)

	loginMu     sync.Mutex // one interactive login at a time
	loginFailed time.Time
}

// loginBackoff stops a failed or abandoned login from reopening the browser
// on every ssh connection.
const loginBackoff = time.Minute

// New builds a client. The token is loaded from store on first use.
func New(cfg config.Vault, store tokenstore.Store, log *slog.Logger) (*Client, error) {
	method, err := auth.New(cfg.Auth)
	if err != nil {
		return nil, err
	}
	ac := api.DefaultConfig()
	ac.Address = cfg.Address
	if cfg.CACert != "" {
		if err := ac.ConfigureTLS(&api.TLSConfig{CACert: cfg.CACert}); err != nil {
			return nil, fmt.Errorf("configuring TLS: %w", err)
		}
	}
	c, err := api.NewClient(ac)
	if err != nil {
		return nil, err
	}
	// api.NewClient picks up VAULT_TOKEN; the agent only uses its own token.
	c.ClearToken()
	if cfg.Namespace != "" {
		c.SetNamespace(cfg.Namespace)
	}
	return &Client{cfg: cfg, store: store, api: c, log: log, method: method}, nil
}

// StoreName describes where the token is kept.
func (c *Client) StoreName() string { return c.store.Name() }

// Unattended reports whether the login method can run without a terminal
// (e.g. OIDC in the browser), so a GUI can offer "Log In".
func (c *Client) Unattended() bool { return c.method.Unattended() }

// MethodName describes the configured login method.
func (c *Client) MethodName() string { return c.method.Describe() }

// Login authenticates with the configured method and stores the new token.
// p may be nil when nobody is at a terminal.
//
// TODO(scoped-token): the token is used as issued. With OIDC it carries
// every policy your identity's groups grant, often far more than signing needs.
// Next step: exchange it for a periodic token from a dedicated 'ssh-agent'
// token role limited to ssh-client-signer/sign/*, then revoke the login token.
func (c *Client) Login(ctx context.Context, p auth.Prompter) error {
	err := c.login(ctx, p)
	if err != nil {
		c.record("vault_login", slog.String("result", "failed"), slog.String("method", c.method.Describe()),
			slog.String("reason", err.Error()))
	}
	return err
}

func (c *Client) record(event string, attrs ...slog.Attr) {
	if c.Record != nil {
		c.Record(event, attrs...)
	}
}

func (c *Client) login(ctx context.Context, p auth.Prompter) error {
	// Log in on a token-less clone so a stale token is never sent.
	clone, err := c.api.Clone()
	if err != nil {
		return err
	}
	clone.ClearToken()
	sec, err := c.method.Login(ctx, clone, p)
	if err != nil {
		return err
	}
	if sec == nil || sec.Auth == nil || sec.Auth.ClientToken == "" {
		return errors.New("login response contained no token")
	}
	if err := c.store.Set(sec.Auth.ClientToken); err != nil {
		return fmt.Errorf("storing token in %s: %w", c.store.Name(), err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setLocked(sec.Auth.ClientToken, sec.Auth.Accessor, time.Duration(sec.Auth.LeaseDuration)*time.Second)
	c.log.Info("logged in to Vault", "method", c.method.Describe(),
		"ttl", (time.Duration(sec.Auth.LeaseDuration) * time.Second).String(), "policies", sec.Auth.Policies)
	c.record("vault_login", slog.String("result", "ok"), slog.String("method", c.method.Describe()),
		slog.Int("ttl_seconds", sec.Auth.LeaseDuration), slog.Any("policies", sec.Auth.Policies),
		slog.String("token_accessor", sec.Auth.Accessor))
	return nil
}

func (c *Client) setLocked(token, accessor string, ttl time.Duration) {
	c.token, c.accessor = token, accessor
	c.api.SetToken(token)
	c.ttl = ttl
	c.capped = false
	c.expires = time.Time{}
	if ttl > 0 {
		c.expires = time.Now().Add(ttl)
	}
}

// ensureToken makes sure a valid token is loaded, renewing it when past half
// its TTL, and logging in on demand when the method allows it unattended.
func (c *Client) ensureToken(ctx context.Context) error {
	err := c.KeepAlive(ctx)
	if !errors.Is(err, ErrNoToken) || !c.AutoLogin {
		return err
	}
	if !c.method.Unattended() {
		return fmt.Errorf("%w (%s needs a terminal)", ErrNoToken, c.method.Describe())
	}

	c.loginMu.Lock()
	defer c.loginMu.Unlock()
	// Another caller may have logged in while we waited.
	if err := c.KeepAlive(ctx); !errors.Is(err, ErrNoToken) {
		return err
	}
	if time.Since(c.loginFailed) < loginBackoff {
		return ErrNoToken
	}
	c.log.Info("no usable Vault token, logging in", "method", c.method.Describe())
	if err := c.Login(ctx, nil); err != nil {
		c.loginFailed = time.Now()
		return fmt.Errorf("login: %w", err)
	}
	return nil
}

// KeepAlive loads and, when due, renews the token without ever logging in.
// The daemon calls it periodically so periodic tokens don't lapse while idle.
func (c *Client) KeepAlive(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ensureLocked(ctx)
}

func (c *Client) ensureLocked(ctx context.Context) error {
	if c.token == "" {
		tok, err := c.store.Get()
		if errors.Is(err, tokenstore.ErrNotFound) {
			return ErrNoToken
		}
		if err != nil {
			return err
		}
		ttl, accessor, err := c.lookupSelf(ctx, tok)
		if err != nil {
			return err
		}
		c.setLocked(tok, accessor, ttl)
		// From an earlier run or 'vault-ssh-agent login'.
		c.record("vault_token_loaded", slog.Int("ttl_seconds", int(ttl.Seconds())),
			slog.String("token_accessor", accessor))
	}
	if c.expires.IsZero() {
		return nil
	}
	remaining := time.Until(c.expires)
	if remaining <= 0 {
		c.forgetLocked()
		return ErrNoToken
	}
	return c.maybeRenewLocked(ctx, remaining)
}

// maybeRenewLocked renews the token once less than half its TTL remains.
func (c *Client) maybeRenewLocked(ctx context.Context, remaining time.Duration) error {
	if c.capped || remaining > c.ttl/2 {
		return nil
	}
	sec, err := c.api.Auth().Token().RenewSelfWithContext(ctx, 0)
	if err != nil {
		if isAuthError(err) {
			c.forgetLocked()
			return ErrNoToken
		}
		// Keep using the token; renewal is retried on the next request.
		c.log.Warn("token renewal failed", "err", err)
		return nil
	}
	ttl := time.Duration(sec.Auth.LeaseDuration) * time.Second
	newExp := time.Now().Add(ttl)
	if !newExp.After(c.expires.Add(time.Minute)) {
		c.capped = true
		c.log.Info("Vault token has reached its max TTL; a new login will be needed", "expires", c.expires.Round(time.Second))
		return nil
	}
	c.expires, c.ttl = newExp, ttl
	c.log.Info("renewed Vault token", "ttl", ttl.Round(time.Second))
	return nil
}

// lookupSelf returns the token's remaining TTL and accessor, or ErrNoToken if
// it is invalid.
func (c *Client) lookupSelf(ctx context.Context, token string) (time.Duration, string, error) {
	clone, err := c.api.Clone()
	if err != nil {
		return 0, "", err
	}
	clone.SetToken(token)
	sec, err := clone.Auth().Token().LookupSelfWithContext(ctx)
	if err != nil {
		if isAuthError(err) {
			return 0, "", ErrNoToken
		}
		return 0, "", fmt.Errorf("looking up token: %w", err)
	}
	ttl, err := sec.TokenTTL()
	if err != nil {
		return 0, "", err
	}
	accessor, err := sec.TokenAccessor()
	return ttl, accessor, err
}

func (c *Client) forgetLocked() {
	c.token, c.accessor = "", ""
	c.expires = time.Time{}
	c.api.ClearToken()
}

// API returns an API client carrying the agent's token, renewing it if
// due. It logs in only if AutoLogin is set.
func (c *Client) API(ctx context.Context) (*api.Client, error) {
	if err := c.ensureToken(ctx); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	clone, err := c.api.Clone()
	if err != nil {
		return nil, err
	}
	clone.SetToken(c.token)
	return clone, nil
}

// TokenInfo reports the stored token's accessor-level details for status.
type TokenInfo struct {
	DisplayName string
	Policies    []string
	TTL         time.Duration
	Renewable   bool
}

// Info looks up the stored token without renewing or logging in.
func (c *Client) Info(ctx context.Context) (*TokenInfo, error) {
	tok, err := c.store.Get()
	if errors.Is(err, tokenstore.ErrNotFound) {
		return nil, ErrNoToken
	}
	if err != nil {
		return nil, err
	}
	clone, err := c.api.Clone()
	if err != nil {
		return nil, err
	}
	clone.SetToken(tok)
	sec, err := clone.Auth().Token().LookupSelfWithContext(ctx)
	if err != nil {
		if isAuthError(err) {
			return nil, ErrNoToken
		}
		return nil, err
	}
	info := &TokenInfo{}
	info.TTL, _ = sec.TokenTTL()
	info.Renewable, _ = sec.TokenIsRenewable()
	info.Policies, _ = sec.TokenPolicies()
	if dn, ok := sec.Data["display_name"].(string); ok {
		info.DisplayName = dn
	}
	return info, nil
}

// Logout revokes the stored token and removes it from the store.
func (c *Client) Logout(ctx context.Context) error {
	tok, err := c.store.Get()
	if errors.Is(err, tokenstore.ErrNotFound) {
		return ErrNoToken
	}
	if err != nil {
		return err
	}
	clone, err := c.api.Clone()
	if err != nil {
		return err
	}
	clone.SetToken(tok)
	if err := clone.Auth().Token().RevokeSelfWithContext(ctx, ""); err != nil && !isAuthError(err) {
		return fmt.Errorf("revoking token: %w", err)
	}
	c.mu.Lock()
	var accessor string
	if c.token == tok {
		accessor = c.accessor
		c.forgetLocked()
	}
	c.mu.Unlock()
	c.record("vault_logout", slog.String("token_accessor", accessor))
	return c.store.Delete()
}

// SignKey asks Vault to sign a public key.
func (c *Client) SignKey(ctx context.Context, req SignRequest) (Signed, error) {
	if err := c.ensureToken(ctx); err != nil {
		return Signed{}, err
	}

	data := map[string]any{
		"public_key": req.PublicKey,
		"cert_type":  "user",
	}
	// Without principals, Vault uses the role's default_user.
	if len(req.Principals) > 0 {
		data["valid_principals"] = strings.Join(req.Principals, ",")
	}
	if req.TTL > 0 {
		data["ttl"] = int(req.TTL.Seconds())
	}
	if req.Extensions != nil {
		ext := make(map[string]string, len(req.Extensions))
		for _, e := range req.Extensions {
			ext[e] = ""
		}
		data["extensions"] = ext
	}

	c.mu.Lock()
	ac, tok, accessor := c.api, c.token, c.accessor
	c.mu.Unlock()

	sec, err := ac.SSHWithMountPoint(req.Mount).SignKeyWithContext(ctx, req.Role, data)
	if err != nil {
		// A 403 is either a dead token or a role this token can't use;
		// only drop the token if a lookup confirms it is dead.
		if isAuthError(err) {
			if _, _, lerr := c.lookupSelf(ctx, tok); errors.Is(lerr, ErrNoToken) {
				c.mu.Lock()
				if c.token == tok {
					c.forgetLocked()
				}
				c.mu.Unlock()
				return Signed{}, ErrNoToken
			}
		}
		return Signed{}, fmt.Errorf("signing with %s/sign/%s: %w", req.Mount, req.Role, err)
	}
	if sec == nil || sec.Data == nil {
		return Signed{}, fmt.Errorf("signing with %s/sign/%s: empty response", req.Mount, req.Role)
	}
	signed, ok := sec.Data["signed_key"].(string)
	if !ok || signed == "" {
		return Signed{}, fmt.Errorf("signing with %s/sign/%s: no signed_key in response", req.Mount, req.Role)
	}
	return Signed{Certificate: signed, RequestID: sec.RequestID, TokenAccessor: accessor}, nil
}

func isAuthError(err error) bool {
	var re *api.ResponseError
	return errors.As(err, &re) && (re.StatusCode == 401 || re.StatusCode == 403)
}
