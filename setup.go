package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/akrauza/vault-ssh-agent/internal/config"
	"github.com/akrauza/vault-ssh-agent/internal/discover"
	"github.com/akrauza/vault-ssh-agent/internal/prompt"
	"github.com/akrauza/vault-ssh-agent/internal/sshconfig"
	"github.com/akrauza/vault-ssh-agent/internal/tokenstore"
	"github.com/akrauza/vault-ssh-agent/internal/vault"
)

const setupHeader = `vault-ssh-agent configuration, written by 'vault-ssh-agent setup'.
Re-run setup to change settings or pick up roles you've been granted;
edits to existing profiles are kept.`

// newStore is replaceable so tests don't touch the real secret store.
var newStore = tokenstore.New

var authMethodHelp = map[string]string{
	"oidc":     "browser single sign-on",
	"userpass": "username and password",
	"ldap":     "LDAP username and password",
	"radius":   "RADIUS username and password (with MFA push, if configured)",
	"approle":  "AppRole role_id and secret_id (machines)",
	"jwt":      "a JWT from a file (CI and workloads)",
	"aws":      "AWS IAM credentials",
	"token":    "paste an existing Vault token",
}

// runSetup walks the person through configuration: Vault address, auth
// method, login, and which discovered signing roles to enable. With -yes
// it accepts every default without prompting.
func runSetup(ctx context.Context, cfgPath string, args []string) error {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	opts := setupFlags(fs)
	fs.Parse(args)

	if *opts.gui {
		return setupInDialogs(ctx, cfgPath, opts, prompt.Forms{})
	}

	u := &ui{w: os.Stdout, auto: *opts.yes}
	if !u.auto {
		tty, err := openTTY()
		if err != nil {
			return fmt.Errorf("setup is interactive and needs a terminal (or pass -yes): %w", err)
		}
		defer tty.Close()
		u.r, u.fd = newLineReader(tty), int(tty.Fd())
	}
	return setupWith(ctx, cfgPath, opts, u)
}

// setupInDialogs is setup without a terminal. It reports its own errors,
// since nothing else can show them.
func setupInDialogs(ctx context.Context, cfgPath string, o *setupOptions, d dialogs) error {
	u := newDialogUI(ctx, d)
	err := setupWith(ctx, cfgPath, o, u)
	switch {
	case errors.Is(err, prompt.ErrCancelled):
		return err
	case err != nil:
		_ = d.Info(ctx, "Setup didn't finish.\n\n"+err.Error())
		return err
	case *o.fromInstall:
		return nil // install has the last word
	}
	return u.done()
}

type setupOptions struct {
	address, method, authMount, authRole, username *string
	sshMounts                                      []string
	relogin, yes, fromInstall, gui                 *bool
}

func setupFlags(fs *flag.FlagSet) *setupOptions {
	o := &setupOptions{
		address:   fs.String("address", "", "Vault address (default: existing config, then $VAULT_ADDR)"),
		method:    fs.String("method", "", "auth method: "+strings.Join(config.AuthMethods, ", ")),
		authMount: fs.String("auth-mount", "", "auth mount path (default: the method name)"),
		authRole:  fs.String("auth-role", "", "auth role (oidc, jwt, aws)"),
		username:  fs.String("username", "", "username (userpass, ldap, radius)"),
		relogin:   fs.Bool("relogin", false, "log in again even if a valid token is stored"),
		yes:       fs.Bool("yes", false, "don't prompt; accept every default"),

		gui:         fs.Bool("gui", false, "ask in dialogs instead of the terminal (macOS)"),
		fromInstall: fs.Bool("from-install", false, "set by 'install', which starts the agent itself"),
	}
	fs.Func("ssh-mount", "SSH secrets engine mount to search (repeatable; default: all visible)", func(s string) error {
		o.sshMounts = append(o.sshMounts, strings.Trim(s, "/"))
		return nil
	})
	return o
}

func setupWith(ctx context.Context, cfgPath string, o *setupOptions, u *ui) error {
	raw, err := config.LoadRaw(cfgPath)
	if err != nil {
		return err
	}
	applySetupFlags(raw, o)

	u.printf("vault-ssh-agent setup — configuration: %s\n", cfgPath)

	// --- Vault ---
	u.section("Vault")
	addr := raw.Vault.Address
	if addr == "" {
		addr = os.Getenv("VAULT_ADDR")
	}
	if raw.Vault.Address, err = u.required("Vault address", addr); err != nil {
		return err
	}
	raw.Vault.Address = strings.TrimRight(raw.Vault.Address, "/")
	if raw.Vault.CACert, err = u.ask("CA certificate file (blank for the system trust store)", raw.Vault.CACert); err != nil {
		return err
	}

	// --- Authentication ---
	u.section("Authentication")
	current := raw.Vault.Auth.Method
	if current == "" {
		current = "oidc"
	}
	choices := make([]choice, 0, len(config.AuthMethods))
	for _, m := range config.AuthMethods {
		choices = append(choices, choice{m, authMethodHelp[m]})
	}
	method, err := u.choose("Auth method", choices, current)
	if err != nil {
		return err
	}
	if method != raw.Vault.Auth.Method {
		raw.Vault.Auth = config.Auth{Method: method}
	}
	if err := askAuth(u, &raw.Vault.Auth); err != nil {
		return err
	}

	// Default and validate what we have so far, without requiring profiles.
	draft, err := config.Marshal(raw, setupHeader)
	if err != nil {
		return err
	}
	cfg, err := config.ParseForSetup(draft)
	if err != nil {
		return err
	}
	store, err := newStore(cfg.Vault.Address)
	if err != nil {
		return err
	}
	vc, err := vault.New(cfg.Vault, store, quietLogger())
	if err != nil {
		return err
	}

	needLogin := *o.relogin
	if !needLogin {
		switch err := vc.KeepAlive(ctx); {
		case errors.Is(err, vault.ErrNoToken):
			needLogin = true
		case err != nil:
			return err
		}
	}
	if !needLogin && !u.auto {
		// A stored token from a different method or identity would make
		// discovery describe someone else's access.
		relog, err := u.confirm("A token is already stored. Log in again?", false)
		if err != nil {
			return err
		}
		needLogin = relog
	}
	if needLogin {
		u.printf("\nLogging in with %s...\n", vc.MethodName())
		if err := vc.Login(ctx, u); err != nil {
			return fmt.Errorf("login: %w", err)
		}
	}
	info, err := vc.Info(ctx)
	if err != nil {
		return err
	}
	u.printf("Logged in as %s (policies: %s). Token stored in %s.\n",
		info.DisplayName, strings.Join(info.Policies, ", "), vc.StoreName())

	// --- Profiles ---
	u.section("Profiles")
	mounts, err := u.ask("SSH mounts to search (comma-separated; blank for every mount you can see)",
		strings.Join(raw.Discover.Mounts, ","))
	if err != nil {
		return err
	}
	raw.Discover.Mounts = splitComma(mounts)

	client, err := vc.API(ctx)
	if err != nil {
		return err
	}
	res, err := discover.Run(ctx, client, raw.Discover.Mounts)
	if err != nil {
		return err
	}
	u.printf("Searched: %s\n", strings.Join(res.Mounts, ", "))
	for _, w := range res.Warnings {
		u.printf("warning: %s\n", w)
	}

	merged, changes := discover.Merge(raw.Profiles, res, raw.Discover.Exclude)
	if err := chooseProfiles(u, raw, res, merged, changes); err != nil {
		return err
	}
	printUnavailable(u, res, merged)
	if len(merged) == 0 {
		return errors.New("no profiles enabled; nothing written")
	}

	// --- Write ---
	raw.Profiles = merged
	out, err := config.Marshal(raw, setupHeader)
	if err != nil {
		return err
	}
	final, err := config.Parse(out)
	if err != nil {
		return fmt.Errorf("generated configuration is invalid: %w", err)
	}
	u.section("Summary")
	printProfiles(u, final)
	ok, err := u.confirm(fmt.Sprintf("Write %s?", cfgPath), true)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("aborted; nothing written")
	}
	if err := writeConfig(cfgPath, out); err != nil {
		return err
	}
	u.printf("Wrote %s\n", cfgPath)
	offerSSHConfig(u, final)
	printNextSteps(u, final, *o.fromInstall)
	return nil
}

func applySetupFlags(raw *config.Config, o *setupOptions) {
	if *o.address != "" {
		raw.Vault.Address = *o.address
	}
	if *o.method != "" && *o.method != raw.Vault.Auth.Method {
		// Switching methods: drop settings that belonged to the old one.
		raw.Vault.Auth = config.Auth{Method: *o.method}
	}
	if *o.authMount != "" {
		raw.Vault.Auth.Mount = *o.authMount
	}
	if *o.authRole != "" {
		raw.Vault.Auth.Role = *o.authRole
	}
	if *o.username != "" {
		raw.Vault.Auth.Username = *o.username
	}
	if len(o.sshMounts) > 0 {
		raw.Discover.Mounts = o.sshMounts
	}
}

// askAuth asks for the settings the chosen method needs.
func askAuth(u *ui, a *config.Auth) error {
	var err error
	mount := func(def string) error {
		if a.Mount == "" {
			a.Mount = def
		}
		a.Mount, err = u.required("Auth mount path", a.Mount)
		a.Mount = strings.Trim(a.Mount, "/")
		return err
	}
	switch a.Method {
	case "oidc":
		if err := mount("oidc"); err != nil {
			return err
		}
		a.Role, err = u.ask("OIDC role (blank for the mount's default_role)", a.Role)
	case "userpass", "ldap", "radius":
		if err := mount(a.Method); err != nil {
			return err
		}
		if a.Username == "" {
			a.Username = os.Getenv("USER")
		}
		a.Username, err = u.required("Username", a.Username)
	case "approle":
		if err := mount("approle"); err != nil {
			return err
		}
		if a.RoleID, err = u.required("role_id", a.RoleID); err != nil {
			return err
		}
		if a.SecretIDEnv == "" {
			if a.SecretIDFile == "" {
				a.SecretIDFile = "~/.vault-ssh-agent/secret-id"
			}
			a.SecretIDFile, err = u.required("File containing the secret_id", a.SecretIDFile)
		}
	case "jwt":
		if err := mount("jwt"); err != nil {
			return err
		}
		if a.Role, err = u.ask("JWT role (blank for the mount's default_role)", a.Role); err != nil {
			return err
		}
		a.JWTFile, err = u.required("File containing the JWT", a.JWTFile)
	case "aws":
		if err := mount("aws"); err != nil {
			return err
		}
		if a.Role, err = u.required("Vault AWS role", a.Role); err != nil {
			return err
		}
		a.Region, err = u.ask("AWS region (blank for the SDK default)", a.Region)
	case "token":
		u.printf("You'll be asked to paste a token when logging in.\n")
	}
	return err
}

// chooseProfiles asks about each discovered role, updating merged and the
// exclude list in raw. In -yes mode every answer is its default: enable
// everything except previously declined roles.
func chooseProfiles(u *ui, raw *config.Config, res *discover.Result, merged map[string]*config.Profile, changes []discover.Change) error {
	for _, c := range changes {
		if c.Role == nil {
			continue // removed, or kept on an unsearched mount
		}
		r := *c.Role
		principal := r.Principal
		if p := merged[c.Name]; p != nil && len(p.Principals) > 0 {
			principal = strings.Join(p.Principals, ",")
		}
		label := fmt.Sprintf("Enable %s/sign/%s (log in as %s)?", r.Mount, r.Name, principal)
		ok, err := u.confirm(label, c.Action != "excluded")
		if err != nil {
			return err
		}
		if !ok {
			delete(merged, c.Name)
			raw.Discover.Exclude = addUnique(raw.Discover.Exclude, r.Key())
			continue
		}
		raw.Discover.Exclude = slices.DeleteFunc(raw.Discover.Exclude, func(e string) bool { return e == r.Key() })
		if merged[c.Name] == nil && r.Profile != nil {
			p := *r.Profile
			if p.KeyType == "ed25519" {
				p.KeyType = ""
			}
			merged[c.Name] = &p
		}
	}

	// Roles that allow several users and have no default_user need the
	// person to say which principals to request.
	configured := map[string]bool{}
	for _, p := range merged {
		configured[p.Mount+"/"+p.Role] = true
	}
	for _, r := range res.Roles {
		if !r.NeedsPrincipals || configured[r.Key()] || slices.Contains(raw.Discover.Exclude, r.Key()) {
			continue
		}
		ans, err := u.ask(fmt.Sprintf("%s/sign/%s allows several users. Principals to request (comma-separated; blank to skip)", r.Mount, r.Name), "")
		if err != nil {
			return err
		}
		principals := splitComma(ans)
		if i := slices.IndexFunc(principals, func(p string) bool { return !config.ValidName(p) }); i >= 0 {
			u.printf("  Skipped: %q has characters this agent doesn't allow.\n", principals[i])
			continue
		}
		if len(principals) == 0 {
			continue
		}
		name := discover.ProfileName(r, func(n string) bool { return merged[n] != nil })
		merged[name] = &config.Profile{Mount: r.Mount, Role: r.Name, Principals: principals}
	}
	return nil
}

func printUnavailable(u *ui, res *discover.Result, merged map[string]*config.Profile) {
	configured := map[string]bool{}
	for _, p := range merged {
		configured[p.Mount+"/"+p.Role] = true
	}
	var lines []string
	for _, r := range res.Roles {
		if r.Profile == nil && !configured[r.Key()] && !r.NeedsPrincipals {
			name := r.Mount + "/sign/" + r.Name
			if !config.ValidMount(r.Mount) || !config.ValidName(r.Name) {
				name = strconv.Quote(name)
			}
			lines = append(lines, fmt.Sprintf("  %s: %s", name, r.Skipped))
		}
	}
	if len(lines) > 0 {
		u.printf("\nNot available to you:\n%s\n", strings.Join(lines, "\n"))
	}
}

func printProfiles(u *ui, cfg *config.Config) {
	tw := tabwriter.NewWriter(u.w, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "  PROFILE\tROLE\tPRINCIPALS")
	for _, p := range cfg.SortedProfiles() {
		principals := strings.Join(p.Principals, ",")
		if principals == "" {
			principals = "(role default_user)"
		}
		fmt.Fprintf(tw, "  %s\t%s/sign/%s\t%s\n", p.Name, p.Mount, p.Role, principals)
	}
	tw.Flush()
	if len(cfg.Discover.Exclude) > 0 {
		u.printf("  Declined (not offered again): %s\n", strings.Join(cfg.Discover.Exclude, ", "))
	}
}

// writeConfig writes atomically, keeping the previous file as .bak.
func writeConfig(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if old, err := os.ReadFile(path); err == nil {
		if err := os.WriteFile(path+".bak", old, 0o600); err != nil {
			return fmt.Errorf("backing up existing config: %w", err)
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// offerSSHConfig writes the agent's ssh_config fragment and offers to
// include it from ~/.ssh/config. Failures are warnings: setup itself is done.
func offerSSHConfig(u *ui, cfg *config.Config) {
	u.section("SSH config")
	frag, err := sshconfig.Write(cfg)
	if err != nil {
		u.printf("warning: writing %s: %v\n", sshconfig.Path(cfg), err)
		return
	}
	user := sshconfig.UserConfigPath()
	line := sshconfig.IncludeLine(frag)
	if sshconfig.Installed(user, frag) {
		u.printf("~/.ssh/config already includes %s.\n", frag)
		return
	}
	u.printf("Wrote %s. To use it, ~/.ssh/config needs this line at the top:\n\n    %s\n\n", frag, line)
	// Never edit ~/.ssh/config unattended (-yes).
	add, err := u.confirm("Add it now? (a backup is kept, and the change is undone if ssh rejects it)", !u.auto)
	if err != nil || !add {
		if err == nil {
			u.printf("Skipped; add the line yourself, or use the menu bar's SSH Config > Add to ~/.ssh/config.\n")
		}
		return
	}
	if err := sshconfig.Install(user, frag); err != nil {
		u.printf("warning: %v\n", err)
		return
	}
	u.printf("Added to ~/.ssh/config.\n")
}

func printNextSteps(u *ui, cfg *config.Config, installing bool) {
	home, _ := os.UserHomeDir()
	tilde := func(p string) string {
		if home != "" && strings.HasPrefix(p, home+"/") {
			return "~" + p[len(home):]
		}
		return p
	}

	u.printf("\nNext steps:\n")
	if c, err := net.DialTimeout("unix", cfg.Socket(), time.Second); err == nil {
		c.Close()
		u.printf("  - Restart the agent so it picks up the new profiles.\n")
	} else if !installing {
		u.printf("  - Start the agent: 'vault-ssh-agent serve', or 'vault-ssh-agent install' on macOS.\n")
	}
	if *cfg.Confirm {
		u.printf("  - To forward the agent to a host you trust, add under its 'Host' line:\n")
		u.printf("        ForwardAgent %s\n", tilde(cfg.ForwardSocket()))
	}
	u.printf("  - To jump through a bastion instead of forwarding, add to ~/.ssh/config:\n")
	u.printf("        Host <internal hosts>\n            ProxyJump <user>@<bastion>\n")
	u.printf("  - Tools that ignore ssh_config can use: export SSH_AUTH_SOCK=%s\n", tilde(cfg.Socket()))
}

func splitComma(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.Trim(strings.TrimSpace(f), "/"); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func addUnique(list []string, v string) []string {
	if slices.Contains(list, v) {
		return list
	}
	return append(list, v)
}
