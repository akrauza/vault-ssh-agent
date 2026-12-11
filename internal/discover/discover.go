// Package discover finds the SSH signing roles the current token may use and
// turns them into agent profiles.
package discover

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/hashicorp/vault/api"

	"github.com/akrauza/vault-ssh-agent/internal/config"
)

// Role is one signing role found in Vault.
type Role struct {
	Mount string
	Name  string
	// Profile is the profile derived from the role, or nil if Skipped.
	Profile *config.Profile
	// Principal describes how the certificate's principal is chosen.
	Principal string
	// Skipped explains why the role can't be used, when it can't.
	Skipped string
	// NeedsPrincipals marks a signable role that allows several users and
	// has no default_user: usable once someone chooses the principals.
	NeedsPrincipals bool
}

// Key identifies a role as "<mount>/<role>", the form used in
// discover.exclude.
func (r Role) Key() string { return r.Mount + "/" + r.Name }

// Result is the outcome of a discovery run.
type Result struct {
	Mounts []string
	// Listed holds the mounts whose roles were listed successfully.
	Listed map[string]bool
	Roles  []Role
	// Warnings are non-fatal problems, e.g. a mount whose roles can't be listed.
	Warnings []string
}

// Usable returns the roles that produced a profile.
func (r *Result) Usable() []Role {
	var out []Role
	for _, role := range r.Roles {
		if role.Profile != nil {
			out = append(out, role)
		}
	}
	return out
}

// Run discovers roles on mounts, or on every SSH mount visible to the token
// when mounts is empty.
func Run(ctx context.Context, c *api.Client, mounts []string) (*Result, error) {
	res := &Result{Listed: map[string]bool{}}
	if len(mounts) == 0 {
		found, err := sshMounts(ctx, c)
		if err != nil {
			return nil, err
		}
		if len(found) == 0 {
			return nil, errors.New("no SSH secrets engine mounts are visible to this token; pass -ssh-mount")
		}
		mounts = found
	}
	res.Mounts = mounts

	for _, mount := range mounts {
		if !config.ValidMount(mount) {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%q: mount path has characters this agent doesn't allow", mount))
			continue
		}
		names, err := listRoles(ctx, c, mount)
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s: cannot list roles (%v); needs 'list' on %s/roles", mount, err, mount))
			continue
		}
		res.Listed[mount] = true
		for _, name := range names {
			res.Roles = append(res.Roles, inspect(ctx, c, mount, name))
		}
	}
	return res, nil
}

// sshMounts uses sys/internal/ui/mounts, which any token may read and which
// lists only the mounts the token has some access to.
func sshMounts(ctx context.Context, c *api.Client) ([]string, error) {
	sec, err := c.Logical().ReadWithContext(ctx, "sys/internal/ui/mounts")
	if err != nil {
		return nil, fmt.Errorf("listing mounts: %w", err)
	}
	if sec == nil {
		return nil, nil
	}
	secret, _ := sec.Data["secret"].(map[string]any)
	var out []string
	for path, v := range secret {
		m, _ := v.(map[string]any)
		if m["type"] == "ssh" {
			out = append(out, strings.TrimSuffix(path, "/"))
		}
	}
	sort.Strings(out)
	return out, nil
}

func listRoles(ctx context.Context, c *api.Client, mount string) ([]string, error) {
	sec, err := c.Logical().ListWithContext(ctx, mount+"/roles")
	if err != nil {
		return nil, err
	}
	if sec == nil {
		return nil, nil // no roles
	}
	keys, _ := sec.Data["keys"].([]any)
	var out []string
	for _, k := range keys {
		if s, ok := k.(string); ok {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out, nil
}

func inspect(ctx context.Context, c *api.Client, mount, name string) Role {
	r := Role{Mount: mount, Name: name}

	if !config.ValidName(name) {
		r.Skipped = "role name has characters this agent doesn't allow"
		return r
	}

	signPath := mount + "/sign/" + name
	caps, err := c.Sys().CapabilitiesSelfWithContext(ctx, signPath)
	if err != nil {
		r.Skipped = fmt.Sprintf("checking capabilities: %v", err)
		return r
	}
	if !slices.Contains(caps, "update") && !slices.Contains(caps, "create") && !slices.Contains(caps, "root") {
		r.Skipped = "no permission to sign"
		return r
	}

	p := &config.Profile{Mount: mount, Role: name}
	r.Profile = p

	sec, err := c.Logical().ReadWithContext(ctx, mount+"/roles/"+name)
	if err != nil || sec == nil {
		// Signing is allowed but the role can't be read: let Vault pick the
		// principal from default_user.
		r.Principal = "role default_user (role not readable)"
		return r
	}
	d := sec.Data

	if kt, _ := d["key_type"].(string); kt != "" && kt != "ca" {
		r.Profile, r.Skipped = nil, fmt.Sprintf("key_type %q is not a CA role", kt)
		return r
	}
	if allow, ok := d["allow_user_certificates"].(bool); ok && !allow {
		r.Profile, r.Skipped = nil, "role does not issue user certificates"
		return r
	}

	allowed, _ := d["allowed_users"].(string)
	allowedTemplate, _ := d["allowed_users_template"].(bool)
	defaultUser, _ := d["default_user"].(string)
	defaultTemplate, _ := d["default_user_template"].(bool)
	users := splitList(allowed)

	switch {
	case !allowedTemplate && len(users) == 1 && users[0] != "*" && !config.ValidName(users[0]):
		r.Profile, r.Skipped = nil, fmt.Sprintf("allowed user %q has characters this agent doesn't allow", users[0])
		return r
	case !allowedTemplate && len(users) == 1 && users[0] != "*":
		p.Principals = users
		r.Principal = users[0]
	case defaultUser != "":
		r.Principal = "role default_user"
		if defaultTemplate {
			r.Principal += " (templated per person)"
		} else {
			// Quoted if odd, so it can't write to the terminal.
			if !config.ValidName(defaultUser) {
				defaultUser = strconv.Quote(defaultUser)
			}
			r.Principal += " (" + defaultUser + ")"
		}
	default:
		r.Profile = nil
		r.NeedsPrincipals = true
		r.Skipped = "role allows several users and has no default_user; choose principals"
		return r
	}

	p.KeyType = keyType(d["allowed_user_key_lengths"])
	if p.KeyType == "" {
		r.Profile, r.Skipped = nil, "role allows no key type this agent can generate"
	}
	return r
}

// keyType picks ed25519 unless the role restricts key types, in which case
// it picks the best type the role accepts ("" if none).
func keyType(v any) string {
	m, _ := v.(map[string]any)
	if len(m) == 0 {
		return "ed25519"
	}
	for _, want := range []struct{ vault, agent string }{
		{"ed25519", "ed25519"}, {"ssh-ed25519", "ed25519"},
		{"ec", "ecdsa"}, {"ecdsa", "ecdsa"}, {"ecdsa-sha2-nistp256", "ecdsa"},
		{"rsa", "rsa"}, {"ssh-rsa", "rsa"},
	} {
		if _, ok := m[want.vault]; ok {
			return want.agent
		}
	}
	return ""
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// ProfileName derives a profile name from a role, prefixing the mount when
// the role name is taken by another mount or reserved.
func ProfileName(r Role, taken func(string) bool) string {
	name := strings.NewReplacer("/", "_", `\`, "_").Replace(r.Name)
	if name == "agent" || name == "forward" || taken(name) {
		name = strings.ReplaceAll(r.Mount, "/", "_") + "_" + name
	}
	return name
}

// Change describes what Merge did with one profile.
type Change struct {
	Name   string
	Action string // "added", "kept", "removed", "excluded"
	Note   string
	Role   *Role
}

// Merge reconciles existing (raw, undefaulted) profiles with a discovery
// result. Existing profiles for still-usable roles are kept as written, so
// local edits survive; new roles are added unless excluded; profiles are
// removed only when their mount was listed and the role is gone or no
// longer signable.
func Merge(existing map[string]*config.Profile, res *Result, exclude []string) (map[string]*config.Profile, []Change) {
	out := map[string]*config.Profile{}
	var changes []Change
	key := func(mount, role string) string { return mount + "/" + role }
	excluded := map[string]bool{}
	for _, e := range exclude {
		excluded[e] = true
	}

	byRole := map[string]string{} // role key -> existing profile name
	for name, p := range existing {
		if p == nil {
			continue
		}
		mount, role := p.Mount, p.Role
		if mount == "" {
			mount = "ssh"
		}
		if role == "" {
			role = name
		}
		byRole[key(mount, role)] = name
	}

	matched := map[string]bool{}
	for _, r := range res.Usable() {
		r := r
		if name, ok := byRole[key(r.Mount, r.Name)]; ok {
			out[name] = existing[name]
			matched[name] = true
			changes = append(changes, Change{Name: name, Action: "kept", Role: &r})
			continue
		}
		name := ProfileName(r, func(n string) bool { _, ok := out[n]; _, ex := existing[n]; return ok || ex })
		if excluded[r.Key()] {
			changes = append(changes, Change{Name: name, Action: "excluded", Note: "declined earlier", Role: &r})
			continue
		}
		p := *r.Profile
		if p.KeyType == "ed25519" {
			p.KeyType = "" // the default; keep the file minimal
		}
		out[name] = &p
		changes = append(changes, Change{Name: name, Action: "added", Role: &r})
	}

	skipped := map[string]Role{}
	for _, r := range res.Roles {
		if r.Profile == nil {
			skipped[key(r.Mount, r.Name)] = r
		}
	}
	for name, p := range existing {
		if matched[name] || p == nil {
			continue
		}
		mount := p.Mount
		if mount == "" {
			mount = "ssh"
		}
		role := p.Role
		if role == "" {
			role = name
		}
		if !res.Listed[mount] {
			out[name] = p
			changes = append(changes, Change{Name: name, Action: "kept", Note: "mount " + mount + " not checked"})
			continue
		}
		note := "role no longer exists"
		if r, ok := skipped[key(mount, role)]; ok {
			// A profile with explicit principals is exactly what such a
			// role needs; keep it.
			if r.NeedsPrincipals && len(p.Principals) > 0 {
				out[name] = p
				changes = append(changes, Change{Name: name, Action: "kept", Role: &r})
				continue
			}
			note = r.Skipped
		}
		changes = append(changes, Change{Name: name, Action: "removed", Note: note})
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Name < changes[j].Name })
	return out, changes
}
