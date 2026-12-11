// Package auth implements the Vault login methods the agent can use to get
// its own token. Methods with an official HashiCorp helper package
// (approle, userpass, ldap, aws) use it; the rest call the documented API
// endpoints through the same api.Client.
package auth

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/hashicorp/vault/api"
	"github.com/hashicorp/vault/api/auth/approle"
	awsauth "github.com/hashicorp/vault/api/auth/aws"
	"github.com/hashicorp/vault/api/auth/ldap"
	"github.com/hashicorp/vault/api/auth/userpass"

	"github.com/akrauza/vault-ssh-agent/internal/config"
)

// ErrNeedsTerminal is returned when a method has to prompt but no terminal
// is available (i.e. inside the daemon).
var ErrNeedsTerminal = errors.New("this login method needs a terminal; run 'vault-ssh-agent login'")

// Prompter asks the user for input. A nil Prompter means nobody is there.
type Prompter interface {
	Prompt(label string, secret bool) (string, error)
}

// Method logs in to Vault.
type Method interface {
	// Login authenticates using client (which carries no token) and returns
	// the auth secret.
	Login(ctx context.Context, client *api.Client, p Prompter) (*api.Secret, error)
	// Unattended reports whether Login can run without a Prompter, which is
	// what allows the daemon to log in on demand.
	Unattended() bool
	// Describe is a short human-readable description, e.g. "oidc at auth/oidc".
	Describe() string
}

// New returns the Method configured by a.
func New(a config.Auth) (Method, error) {
	switch a.Method {
	case "oidc":
		return &oidc{cfg: a}, nil
	case "userpass", "ldap", "radius":
		return &password{cfg: a}, nil
	case "approle":
		return &appRole{cfg: a}, nil
	case "jwt":
		return &jwt{cfg: a}, nil
	case "aws":
		return &aws{cfg: a}, nil
	case "token":
		return &token{}, nil
	}
	return nil, fmt.Errorf("unsupported auth method %q", a.Method)
}

func describe(a config.Auth) string { return fmt.Sprintf("%s at auth/%s", a.Method, a.Mount) }

// --- userpass, ldap, radius ---

type password struct{ cfg config.Auth }

func (m *password) Unattended() bool { return m.cfg.PasswordFile != "" || m.cfg.PasswordEnv != "" }
func (m *password) Describe() string {
	return fmt.Sprintf("%s as %q", describe(m.cfg), m.cfg.Username)
}

func (m *password) Login(ctx context.Context, c *api.Client, p Prompter) (*api.Secret, error) {
	pw := &userpass.Password{FromFile: m.cfg.PasswordFile, FromEnv: m.cfg.PasswordEnv}
	if !m.Unattended() {
		if p == nil {
			return nil, ErrNeedsTerminal
		}
		s, err := p.Prompt(fmt.Sprintf("Password for %s (%s)", m.cfg.Username, m.cfg.Method), true)
		if err != nil {
			return nil, err
		}
		pw.FromString = s
	}

	switch m.cfg.Method {
	case "userpass":
		am, err := userpass.NewUserpassAuth(m.cfg.Username, pw, userpass.WithMountPath(m.cfg.Mount))
		if err != nil {
			return nil, err
		}
		return am.Login(ctx, c)
	case "ldap":
		am, err := ldap.NewLDAPAuth(m.cfg.Username,
			&ldap.Password{FromFile: pw.FromFile, FromEnv: pw.FromEnv, FromString: pw.FromString},
			ldap.WithMountPath(m.cfg.Mount))
		if err != nil {
			return nil, err
		}
		return am.Login(ctx, c)
	}

	// radius has no helper package. With RADIUS MFA (e.g. push) this call
	// blocks until the second factor is approved.
	secret := pw.FromString
	switch {
	case pw.FromFile != "":
		b, err := os.ReadFile(pw.FromFile)
		if err != nil {
			return nil, fmt.Errorf("reading password file: %w", err)
		}
		secret = strings.TrimSpace(string(b))
	case pw.FromEnv != "":
		secret = os.Getenv(pw.FromEnv)
	}
	if secret == "" {
		return nil, errors.New("empty password")
	}
	return c.Logical().WriteWithContext(ctx,
		fmt.Sprintf("auth/%s/login/%s", m.cfg.Mount, m.cfg.Username),
		map[string]any{"password": secret})
}

// --- approle ---

type appRole struct{ cfg config.Auth }

func (m *appRole) Unattended() bool { return true }
func (m *appRole) Describe() string { return describe(m.cfg) }

func (m *appRole) Login(ctx context.Context, c *api.Client, _ Prompter) (*api.Secret, error) {
	am, err := approle.NewAppRoleAuth(m.cfg.RoleID,
		&approle.SecretID{FromFile: m.cfg.SecretIDFile, FromEnv: m.cfg.SecretIDEnv},
		approle.WithMountPath(m.cfg.Mount))
	if err != nil {
		return nil, err
	}
	return am.Login(ctx, c)
}

// --- jwt ---

type jwt struct{ cfg config.Auth }

func (m *jwt) Unattended() bool { return true }
func (m *jwt) Describe() string { return describe(m.cfg) }

func (m *jwt) Login(ctx context.Context, c *api.Client, _ Prompter) (*api.Secret, error) {
	b, err := os.ReadFile(m.cfg.JWTFile)
	if err != nil {
		return nil, fmt.Errorf("reading jwt file: %w", err)
	}
	data := map[string]any{"jwt": strings.TrimSpace(string(b))}
	if m.cfg.Role != "" {
		data["role"] = m.cfg.Role
	}
	return c.Logical().WriteWithContext(ctx, fmt.Sprintf("auth/%s/login", m.cfg.Mount), data)
}

// --- aws (IAM) ---

type aws struct{ cfg config.Auth }

func (m *aws) Unattended() bool { return true }
func (m *aws) Describe() string { return fmt.Sprintf("%s role %q", describe(m.cfg), m.cfg.Role) }

func (m *aws) Login(ctx context.Context, c *api.Client, _ Prompter) (*api.Secret, error) {
	opts := []awsauth.LoginOption{
		awsauth.WithIAMAuth(),
		awsauth.WithRole(m.cfg.Role),
		awsauth.WithMountPath(m.cfg.Mount),
	}
	if m.cfg.Region != "" {
		opts = append(opts, awsauth.WithRegion(m.cfg.Region))
	}
	if m.cfg.IAMServerIDHeader != "" {
		opts = append(opts, awsauth.WithIAMServerIDHeader(m.cfg.IAMServerIDHeader))
	}
	am, err := awsauth.NewAWSAuth(opts...)
	if err != nil {
		return nil, err
	}
	return am.Login(ctx, c)
}

// --- token (pasted) ---

type token struct{}

func (m *token) Unattended() bool { return false }
func (m *token) Describe() string { return "token (entered manually)" }

func (m *token) Login(ctx context.Context, c *api.Client, p Prompter) (*api.Secret, error) {
	if p == nil {
		return nil, ErrNeedsTerminal
	}
	t, err := p.Prompt("Vault token", true)
	if err != nil {
		return nil, err
	}
	c.SetToken(strings.TrimSpace(t))
	sec, err := c.Auth().Token().LookupSelfWithContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("validating token: %w", err)
	}
	ttl, _ := sec.TokenTTL()
	renewable, _ := sec.TokenIsRenewable()
	policies, _ := sec.TokenPolicies()
	// Shape the lookup like a login response so callers handle it uniformly.
	return &api.Secret{Auth: &api.SecretAuth{
		ClientToken:   c.Token(),
		LeaseDuration: int(ttl.Seconds()),
		Renewable:     renewable,
		Policies:      policies,
	}}, nil
}
