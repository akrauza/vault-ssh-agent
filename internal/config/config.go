// Package config loads the vault-ssh-agent configuration file.
package config

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Names from Vault and the configuration end up in ssh_config, socket file
// names and dialogs, so only plain characters are accepted.
var (
	namePattern  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._@+-]*$`)
	mountPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._/-]*$`)
)

// ValidName reports whether s is acceptable as a principal, profile name or
// role name.
func ValidName(s string) bool { return namePattern.MatchString(s) }

// ValidMount reports whether s is acceptable as a secrets engine mount path.
func ValidMount(s string) bool { return mountPattern.MatchString(s) && !strings.Contains(s, "..") }

// secureAddress reports whether the Vault token would be protected on its
// way to address.
func secureAddress(address string) bool {
	u, err := url.Parse(address)
	if err != nil {
		return false
	}
	switch u.Scheme {
	case "https", "unix":
		return true
	case "http":
		ip := net.ParseIP(u.Hostname())
		return u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()
	}
	return false
}

// Config is the top-level configuration.
type Config struct {
	Vault Vault `yaml:"vault,omitempty"`

	// SocketDir holds forward.sock, agent.sock, which offers every profile plus the
	// upstream agent's keys, and <profile>.sock for each profile alone.
	// Defaults to HomeDir().
	SocketDir string `yaml:"socket_dir,omitempty"`
	// AuditLog records approvals and signatures, one JSON object per line.
	// Defaults to audit.log in SocketDir.
	AuditLog string `yaml:"audit_log,omitempty"`
	// UpstreamAgent is an existing ssh-agent whose keys are passed through.
	// Empty means $SSH_AUTH_SOCK at startup; "none" disables pass-through.
	UpstreamAgent string `yaml:"upstream_agent,omitempty"`
	// RefreshBefore is how long before expiry a certificate is re-signed.
	RefreshBefore Duration `yaml:"refresh_before,omitempty"`
	// AutoLogin opens the browser for OIDC login when no usable token exists.
	AutoLogin *bool `yaml:"auto_login,omitempty"`
	// Confirm asks on every connection before a Vault certificate is
	// offered: which account on agent.sock, Allow/Deny on the per-user and
	// per-profile sockets. Disable only where no dialog can be shown.
	Confirm *bool `yaml:"confirm,omitempty"`
	// MenuBar shows a menu bar item on macOS (token status, certificates,
	// recent logins, log in/out). Ignored elsewhere.
	MenuBar *bool `yaml:"menu_bar,omitempty"`

	// Discover records the SSH mounts 'vault-ssh-agent setup' searches;
	// empty means every SSH mount the token can see.
	Discover Discover `yaml:"discover,omitempty"`

	Profiles map[string]*Profile `yaml:"profiles,omitempty"`
}

// Discover configures profile discovery for 'vault-ssh-agent setup'.
type Discover struct {
	Mounts []string `yaml:"mounts,omitempty"`
	// Exclude lists roles ("<mount>/<role>") the person declined, so setup
	// doesn't add them back on the next run.
	Exclude []string `yaml:"exclude,omitempty"`
}

// Vault holds connection and authentication settings.
type Vault struct {
	// Address defaults to $VAULT_ADDR.
	Address string `yaml:"address,omitempty"`
	// CACert is an optional PEM bundle for verifying Vault's TLS certificate.
	CACert string `yaml:"ca_cert,omitempty"`
	// Namespace is an optional Vault Enterprise namespace.
	Namespace string `yaml:"namespace,omitempty"`
	Auth      Auth   `yaml:"auth,omitempty"`
}

// AuthMethods lists the supported values of Auth.Method.
var AuthMethods = []string{"oidc", "userpass", "ldap", "radius", "approle", "jwt", "aws", "token"}

// Auth configures how the agent obtains its own Vault token. Only the fields
// relevant to Method are used.
type Auth struct {
	Method string `yaml:"method,omitempty"`
	// Mount defaults to the method name.
	Mount string `yaml:"mount,omitempty"`
	// Role is used by oidc, jwt and aws; empty uses the mount's default_role.
	Role string `yaml:"role,omitempty"`

	// oidc: the callback listener address, and a redirect URI that must be
	// in the role's allowed_redirect_uris.
	ListenAddress string `yaml:"listen_address,omitempty"`
	RedirectURI   string `yaml:"redirect_uri,omitempty"`

	// userpass, ldap, radius: Username defaults to $USER. Without
	// PasswordFile or PasswordEnv the password is prompted for by
	// 'vault-ssh-agent login'.
	Username     string `yaml:"username,omitempty"`
	PasswordFile string `yaml:"password_file,omitempty"`
	PasswordEnv  string `yaml:"password_env,omitempty"`

	// approle
	RoleID       string `yaml:"role_id,omitempty"`
	SecretIDFile string `yaml:"secret_id_file,omitempty"`
	SecretIDEnv  string `yaml:"secret_id_env,omitempty"`

	// jwt
	JWTFile string `yaml:"jwt_file,omitempty"`

	// aws (IAM): credentials come from the standard AWS credential chain.
	Region            string `yaml:"region,omitempty"`
	IAMServerIDHeader string `yaml:"iam_server_id_header,omitempty"`
}

// Profile maps one agent identity to one Vault SSH signing role.
type Profile struct {
	Name  string `yaml:"-"`
	Mount string `yaml:"mount,omitempty"`
	Role  string `yaml:"role,omitempty"`
	// Principals requested on the certificate; empty lets Vault use the
	// role's default_user (which may be templated per person).
	Principals []string `yaml:"principals,omitempty"`
	// TTL of zero uses the Vault role's default.
	TTL Duration `yaml:"ttl,omitempty"`
	// Extensions requested on the certificate; nil uses the role defaults.
	Extensions []string `yaml:"extensions,omitempty"`
	// KeyType is ed25519 (default), ecdsa or rsa.
	KeyType string `yaml:"key_type,omitempty"`
}

// Duration is a time.Duration that unmarshals from strings like "15m".
type Duration time.Duration

func (d Duration) MarshalYAML() (any, error) { return time.Duration(d).String(), nil }

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*d = Duration(v)
	return nil
}

// HomeDir is where the agent keeps its configuration and sockets:
// $VAULT_SSH_AGENT_HOME, or ~/.vault-ssh-agent.
func HomeDir() string {
	if dir := os.Getenv("VAULT_SSH_AGENT_HOME"); dir != "" {
		return dir
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".vault-ssh-agent")
}

// DefaultPath returns the default configuration file location.
func DefaultPath() string { return filepath.Join(HomeDir(), "config.yaml") }

// Load reads, defaults and validates the configuration at path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Parse defaults and validates a configuration document.
func Parse(data []byte) (*Config, error) { return parse(data, true) }

// ParseForSetup is Parse without requiring any profiles, since setup is
// what discovers them.
func ParseForSetup(data []byte) (*Config, error) { return parse(data, false) }

func parse(data []byte, requireProfiles bool) (*Config, error) {
	c, err := decode(data)
	if err != nil {
		return nil, err
	}
	if err := c.setDefaults(); err != nil {
		return nil, err
	}
	if err := c.validate(requireProfiles); err != nil {
		return nil, err
	}
	return c, nil
}

func decode(data []byte) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	return &c, nil
}

// LoadRaw reads the file at path without applying defaults, so it can be
// edited and written back without baking defaults in. A missing file yields
// an empty Config.
func LoadRaw(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Config{}, nil
	}
	if err != nil {
		return nil, err
	}
	return decode(data)
}

// Marshal renders a raw (undefaulted) Config as YAML with a header.
func Marshal(c *Config, header string) ([]byte, error) {
	var b strings.Builder
	for _, line := range strings.Split(strings.TrimSpace(header), "\n") {
		b.WriteString("# " + line + "\n")
	}
	b.WriteString("\n")
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(c); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return []byte(b.String()), nil
}

func (c *Config) setDefaults() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	if c.Vault.Address == "" {
		c.Vault.Address = os.Getenv("VAULT_ADDR")
	}
	c.Vault.Address = strings.TrimRight(c.Vault.Address, "/")
	a := &c.Vault.Auth
	if a.Method == "" {
		a.Method = "oidc"
	}
	if a.Mount == "" && a.Method != "token" {
		a.Mount = a.Method
	}
	if a.Method == "oidc" {
		if a.ListenAddress == "" {
			a.ListenAddress = "localhost:8250"
		}
		if a.RedirectURI == "" {
			a.RedirectURI = "http://localhost:8250/oidc/callback"
		}
	}
	if a.Username == "" {
		a.Username = os.Getenv("USER")
	}
	a.PasswordFile = expandHome(a.PasswordFile, home)
	a.SecretIDFile = expandHome(a.SecretIDFile, home)
	a.JWTFile = expandHome(a.JWTFile, home)
	if c.SocketDir == "" {
		c.SocketDir = HomeDir()
	}
	if c.RefreshBefore == 0 {
		c.RefreshBefore = Duration(2 * time.Minute)
	}
	if c.AutoLogin == nil {
		t := true
		c.AutoLogin = &t
	}
	if c.Confirm == nil {
		t := true
		c.Confirm = &t
	}
	if c.MenuBar == nil {
		t := true
		c.MenuBar = &t
	}
	c.SocketDir = expandHome(c.SocketDir, home)
	if c.AuditLog == "" {
		c.AuditLog = filepath.Join(c.SocketDir, "audit.log")
	}
	c.AuditLog = expandHome(c.AuditLog, home)
	c.Vault.CACert = expandHome(c.Vault.CACert, home)
	c.UpstreamAgent = expandHome(c.UpstreamAgent, home)

	for name, p := range c.Profiles {
		if p == nil {
			return fmt.Errorf("profile %q is empty", name)
		}
		p.Name = name
		if p.Mount == "" {
			p.Mount = "ssh"
		}
		if p.Role == "" {
			p.Role = name
		}
		if p.KeyType == "" {
			p.KeyType = "ed25519"
		}
	}
	return nil
}

func (c *Config) validate(requireProfiles bool) error {
	var errs []error
	if c.Vault.Address == "" {
		errs = append(errs, errors.New("vault.address is required (or set VAULT_ADDR)"))
	} else if !secureAddress(c.Vault.Address) {
		errs = append(errs, fmt.Errorf("vault.address %q must use https:// (http:// only for localhost)", c.Vault.Address))
	}
	errs = append(errs, c.Vault.Auth.validate()...)
	if requireProfiles && len(c.Profiles) == 0 {
		errs = append(errs, errors.New("no profiles configured; run 'vault-ssh-agent setup'"))
	}
	// socket_dir is written into ssh_config, where quotes, control characters
	// and %-tokens change the meaning of the line.
	if strings.ContainsFunc(c.SocketDir, func(r rune) bool { return r < ' ' || r == 0x7f || r == '"' || r == '%' }) {
		errs = append(errs, fmt.Errorf("socket_dir %q contains characters ssh_config can't hold", c.SocketDir))
	}
	for _, p := range c.SortedProfiles() {
		if !ValidName(p.Name) {
			errs = append(errs, fmt.Errorf("profile %q: name may only use letters, digits and ._@+- (no path separators)", p.Name))
		}
		if p.Name == "agent" || p.Name == "forward" {
			errs = append(errs, fmt.Errorf("profile name %q is reserved for the agent's own socket", p.Name))
		}
		if !ValidName(p.Role) {
			errs = append(errs, fmt.Errorf("profile %q: invalid role %q", p.Name, p.Role))
		}
		if !ValidMount(p.Mount) {
			errs = append(errs, fmt.Errorf("profile %q: invalid mount %q", p.Name, p.Mount))
		}
		for _, u := range p.Principals {
			if !ValidName(u) {
				errs = append(errs, fmt.Errorf("profile %q: invalid principal %q", p.Name, u))
			}
		}
		switch p.KeyType {
		case "ed25519", "ecdsa", "rsa":
		default:
			errs = append(errs, fmt.Errorf("profile %q: key_type must be ed25519, ecdsa or rsa", p.Name))
		}
	}
	return errors.Join(errs...)
}

func (a *Auth) validate() []error {
	var errs []error
	switch a.Method {
	case "oidc", "token":
	case "userpass", "ldap", "radius":
		if a.Username == "" {
			errs = append(errs, fmt.Errorf("vault.auth.username is required for %s", a.Method))
		}
	case "approle":
		if a.RoleID == "" {
			errs = append(errs, errors.New("vault.auth.role_id is required for approle"))
		}
		if (a.SecretIDFile == "") == (a.SecretIDEnv == "") {
			errs = append(errs, errors.New("vault.auth: set exactly one of secret_id_file or secret_id_env for approle"))
		}
	case "jwt":
		if a.JWTFile == "" {
			errs = append(errs, errors.New("vault.auth.jwt_file is required for jwt"))
		}
	case "aws":
		if a.Role == "" {
			errs = append(errs, errors.New("vault.auth.role is required for aws"))
		}
	default:
		errs = append(errs, fmt.Errorf("vault.auth.method %q is not one of %s", a.Method, strings.Join(AuthMethods, ", ")))
	}
	if a.PasswordFile != "" && a.PasswordEnv != "" {
		errs = append(errs, errors.New("vault.auth: set at most one of password_file or password_env"))
	}
	return errs
}

// Socket returns the combined socket path.
func (c *Config) Socket() string { return filepath.Join(c.SocketDir, "agent.sock") }

// ProfileSocket returns the socket that offers only the named profile.
func (c *Config) ProfileSocket(name string) string {
	return filepath.Join(c.SocketDir, name+".sock")
}

// ForwardSocket is the only socket meant to be forwarded to other hosts: it
// offers the Vault certificates, asking each time, and nothing else.
func (c *Config) ForwardSocket() string { return filepath.Join(c.SocketDir, "forward.sock") }

// UserSocketDir holds one socket per login name, for
// IdentityAgent ~/.vault-ssh-agent/users/%r.sock in ssh_config(5).
func (c *Config) UserSocketDir() string { return filepath.Join(c.SocketDir, "users") }

// UserSocket returns the socket offering the certificates for user, or ""
// if user can't safely be used as a file name.
func (c *Config) UserSocket(user string) string {
	if !ValidName(user) {
		return ""
	}
	return filepath.Join(c.UserSocketDir(), user+".sock")
}

// UserProfiles groups profile names by the fixed principals they request.
// Profiles that defer to the role's default_user have no fixed principal
// and are absent.
func (c *Config) UserProfiles() map[string][]string {
	out := map[string][]string{}
	for _, p := range c.SortedProfiles() {
		for _, u := range p.Principals {
			out[u] = append(out[u], p.Name)
		}
	}
	return out
}

// SortedProfiles returns profiles ordered by name, which is also the order
// in which the agent offers them.
func (c *Config) SortedProfiles() []*Profile {
	out := make([]*Profile, 0, len(c.Profiles))
	for _, p := range c.Profiles {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func expandHome(p, home string) string {
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(home, p[2:])
	}
	return p
}
