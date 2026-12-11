# vault-ssh-agent

An SSH agent that offers short-lived user certificates signed by HashiCorp
Vault's SSH secrets engine. Anything that speaks the agent protocol (`ssh`,
`git`, `scp`, `rsync`, Ansible, IDE remotes) gets Vault-signed certificates
without wrapping `ssh`.

Inspired by [vault-ssh-plus](https://github.com/isometry/vault-ssh-plus),
which wraps `ssh` per invocation; this is a long-running agent instead.

- **No long-lived keys on your servers or laptop.** Servers trust Vault's CA;
  your keys exist only in the agent's memory.
- **You approve each login.** A dialog names the server and the account first.
- **Uses your own Vault login** (OIDC, LDAP and others), and finds the signing
  roles you are allowed to use.

Runs on macOS (menu bar app) and Linux. It is a personal project, provided as
is under the [MIT license](#license), and was
[written largely by AI](#how-this-was-built).

## Requirements

- HashiCorp Vault with the
  [SSH secrets engine](https://developer.hashicorp.com/vault/docs/secrets/ssh/signed-ssh-certificates)
  signing user certificates, and an auth method you can log in with.
- Servers that trust that engine's CA.
- OpenSSH on your machine; 8.9 or newer lets the dialog name the server.
- Linux only: `zenity` or `$SSH_ASKPASS` for the approval dialog.

**Know before you use it:** the agent keeps the Vault token your login returns,
with all of that identity's policies. See [Next steps](#next-steps).

### Preparing Vault and your servers

A minimal setup for one account, `ubuntu`, for a Vault administrator to adapt:

```console
$ vault secrets enable -path=ssh-client-signer ssh
$ vault write ssh-client-signer/config/ca generate_signing_key=true
$ vault write ssh-client-signer/roles/ubuntu - <<'JSON'
{
  "key_type": "ca",
  "algorithm_signer": "rsa-sha2-256",
  "allow_user_certificates": true,
  "allowed_users": "ubuntu",
  "default_user": "ubuntu",
  "allowed_extensions": "permit-pty,permit-port-forwarding,permit-agent-forwarding",
  "default_extensions": {"permit-pty": ""},
  "ttl": "30m"
}
JSON
```

Give the people who log in this policy. The `list` and `read` rules let `setup`
find the role:

```hcl
path "ssh-client-signer/sign/ubuntu" { capabilities = ["create", "update"] }
path "ssh-client-signer/roles"       { capabilities = ["list"] }
path "ssh-client-signer/roles/*"     { capabilities = ["read"] }
```

On each server, trust the CA and reload `sshd`:

```console
# curl -o /etc/ssh/vault-user-ca.pub https://vault.example.com:8200/v1/ssh-client-signer/public_key
# echo 'TrustedUserCAKeys /etc/ssh/vault-user-ca.pub' >> /etc/ssh/sshd_config
# systemctl reload ssh      # 'sshd' on some distributions
```

For OIDC, the Vault role's `allowed_redirect_uris` must include
`http://localhost:8250/oidc/callback`.

## Install (macOS)

**From a [release](https://github.com/akrauza/vault-ssh-agent/releases):**
download `vault-ssh-agent-darwin-arm64.tar.gz` (`amd64` on
an Intel Mac), double-click it to extract, open **Vault SSH Agent** and choose
**Install**. Dialogs ask where to install it and, the first time, how to log in
to Vault and which roles to use. The download can be deleted afterwards.
Opening a newer download offers **Update**.

**From a checkout:** `make install` builds, signs and installs, asking in the
terminal. It needs Docker, or a local Go toolchain with `make install GO=go`.

Either way, installing:

- puts `Vault SSH Agent.app` in `~/Applications` (just you; Finder's sidebar
  "Applications" is a different folder) or `/Applications` (every user);
- links `~/.local/bin/vault-ssh-agent` to it;
- runs `setup` if there is no configuration yet, and offers the
  `~/.ssh/config` line;
- adds a LaunchAgent, so the agent starts now and at every login. After
  **Quit** in the menu, open the app to start it again.

In a terminal, `install -user` or `-global` (`make install GLOBAL=1`) answers
the location question in advance. Without either, and with no terminal, a new
install is per user and an upgrade stays where it is.

**For every user.** Installing in `/Applications` needs an administrator: the
app asks with the macOS password window, a terminal with `sudo`. Don't run the
whole command with `sudo`. The shared copy is owned by root, so any
administrator can upgrade it and nothing running as an ordinary user can change
it. Moving or uninstalling it asks first, since others may be running it. Each
other user opens the app once, or runs
`"/Applications/Vault SSH Agent.app/Contents/MacOS/Vault SSH Agent" install`,
for their own configuration and LaunchAgent.

**Uninstall** with `vault-ssh-agent uninstall` (or `make uninstall`). It revokes
the token and removes the app, link, LaunchAgent and the `~/.ssh/config` line
it added. The configuration and audit log are kept.

With the default ad-hoc signature of a local build, each upgrade makes the
Keychain ask once whether the new build may read the token (see Building).

## Install (Linux)

Download `vault-ssh-agent-linux-amd64` (or `arm64`) and `SHA256SUMS` from a
[release](https://github.com/akrauza/vault-ssh-agent/releases), then:

```console
$ sha256sum -c --ignore-missing SHA256SUMS
$ install -D -m 755 vault-ssh-agent-linux-amd64 ~/.local/bin/vault-ssh-agent
$ vault-ssh-agent setup
$ vault-ssh-agent serve
```

To start it with your session, use the sample
[systemd user unit](examples/vault-ssh-agent.service). The approval dialog
needs a graphical session.

## Setup

Everything lives in `~/.vault-ssh-agent/` (override with
`VAULT_SSH_AGENT_HOME`): `config.yaml`, its backup `config.yaml.bak`, and the
agent's sockets. `setup` runs as part of installing on macOS; on Linux run it
yourself. Run it again whenever your access changes, then restart the agent.
It is interactive (`-gui` asks in dialogs instead, on macOS) and every
question shows its current value as the default:

```console
$ vault-ssh-agent setup
vault-ssh-agent setup — configuration: /Users/someone/.vault-ssh-agent/config.yaml

== Vault ==
Vault address: https://vault.example.com:8200
CA certificate file (blank for the system trust store):

== Authentication ==
Auth method:
  * 1) oidc      browser single sign-on
    2) userpass  username and password
    3) ldap      LDAP username and password
    4) radius    RADIUS username and password (with MFA push, if configured)
    5) approle   AppRole role_id and secret_id (machines)
    6) jwt       a JWT from a file (CI and workloads)
    7) aws       AWS IAM credentials
    8) token     paste an existing Vault token
Choose [1]:
Auth mount path [oidc]:
OIDC role (blank for the mount's default_role):

Logging in with oidc at auth/oidc (browser)...
Logged in as oidc-someone@example.com (policies: default, ssh-users). Token stored in macOS Keychain (login).

== Profiles ==
SSH mounts to search (comma-separated; blank for every mount you can see):
Searched: ssh-client-signer
Enable ssh-client-signer/sign/app_centos (log in as centos)? [Y/n]:
Enable ssh-client-signer/sign/deploy (log in as svc-deploy)? [Y/n]: n

Not available to you:
  ssh-client-signer/sign/app_ubuntu: no permission to sign

== Summary ==
  PROFILE     ROLE                               PRINCIPALS
  app_centos  ssh-client-signer/sign/app_centos  centos
  Declined (not offered again): ssh-client-signer/deploy
Write /Users/someone/.vault-ssh-agent/config.yaml? [Y/n]:
```

What it does:

1. asks for the Vault address, the auth method and that method's settings
   (mount, role, username, AppRole `role_id`/`secret_id` file, JWT file,
   AWS role and region);
2. logs the person in with their own credentials and stores the agent's
   token in their secret store (it offers to log in again if a token is
   already stored);
3. finds SSH mounts the token can see (`sys/internal/ui/mounts`), lists each
   mount's roles, and keeps those `sys/capabilities-self` says the person
   can sign with;
4. reads each role to choose the principal (the single fixed
   `allowed_users` entry, otherwise the role's `default_user`, which may be
   templated per person) and a key type the role accepts; for roles that
   allow several users and have no `default_user`, it asks which principals
   to request;
5. asks which roles to enable. Declined roles are recorded in
   `discover.exclude` and default to "no" on later runs;
6. merges with the existing file: profiles for still-usable roles are kept
   exactly as the person edited them, and profiles are removed only when
   their mount was listed and the role is gone or no longer signable.

`setup -yes` accepts every default without prompting (for scripted
installs); flags `-address`, `-method`, `-auth-mount`, `-auth-role`,
`-username`, `-ssh-mount` and `-relogin` preset the answers.

Discovery needs `list` on `<mount>/roles` and `read` on `<mount>/roles/*`
(for example from a small discovery policy). Without them,
`setup` warns and keeps any profiles already in the file.

From a checkout on a Mac, `scripts/run` builds, runs `setup` the first time and
starts the agent (`-b` rebuilds, `-s` runs setup again).

## SSH config

The agent writes `~/.vault-ssh-agent/ssh_config` (on start and during
`setup`). It only needs to be included at the **top** of `~/.ssh/config`:

```
Include ~/.vault-ssh-agent/ssh_config
```

`setup` offers to add that line, and so does the menu bar (**SSH Config ›
Add to ~/.ssh/config…**, which asks first). Either way a backup is saved as
`~/.ssh/config.vault-ssh-agent.bak`, and the edit is undone if `ssh -G`
rejects the result. The fragment routes logins as your Vault accounts to
`users/%r.sock`; other logins (e.g. `git@github.com`) are unaffected. While
the agent isn't running, those accounts get no agent at all.

The agent is **never forwarded automatically**. To forward it to a host you
trust, add `ForwardAgent ~/.vault-ssh-agent/forward.sock` under that host in
your own config. `ProxyJump` avoids forwarding altogether (see
[examples/ssh_config](examples/ssh_config)).

A `ForwardAgent yes` of your own forwards whatever `IdentityAgent` points at.
For logins as your Vault accounts that is `users/<user>.sock`, so the host gets
only that account's certificate (asking each time), not your normal agent's
keys.

**Reaching a host behind another one.** If `ssh` on the first server asks for a
password, that is because it has no agent. Either jump from your machine, which
keeps the agent off the middle server:

```
Host app-01
    ProxyJump ubuntu@192.0.2.10
```

or forward to the first server, if you want to log in there and carry on:

```
Host 192.0.2.10
    ForwardAgent ~/.vault-ssh-agent/forward.sock
```

These go in `~/.ssh/config`, below the `Include`; the generated file is
overwritten.

If you used an earlier version: restart the agent so the file is rewritten,
and replace any `ForwardAgent .../agent.sock` of your own with `forward.sock`.

## How it works

- **Profiles.** Each profile maps to one Vault signing role
  (`<mount>/sign/<role>`). Principals are optional: empty means Vault picks
  the role's `default_user`. The agent generates a fresh in-memory key per
  profile at startup; private keys never leave the process and are never
  sent to Vault. Restart the agent after `setup` changes profiles.
- **Lazy certificates.** A certificate is signed only when a client asks the
  agent for identities, cached, and re-signed `refresh_before` its expiry
  (capped at a third of its lifetime). If Vault is unreachable, a still-valid
  certificate keeps being served; an expired one is never offered.
- **Sockets.** In `socket_dir` (default `~/.vault-ssh-agent`):
  - `users/<user>.sock` offers the certificate(s) whose principal is
    `<user>`. With `IdentityAgent ~/.vault-ssh-agent/users/%r.sock`, ssh
    picks the socket from the login name, so every direct and `ProxyJump`
    hop offers exactly one certificate.
  - `agent.sock` offers every profile plus your normal agent's keys
    (`upstream_agent`, default `$SSH_AUTH_SOCK` at startup). It is for tools
    on this machine; don't forward it. `ssh-add` adds to and removes from the
    upstream agent.
  - `forward.sock` is the one to forward. It offers only the Vault
    certificates, asking each time, and refuses to add, remove, lock or
    unlock. It exists only while `confirm` is on. A connection that ssh marks
    as forwarded (OpenSSH 8.9+) gets the same limits on any socket.
  - `<profile>.sock` offers only that profile.
- **Certificates are checked.** One naming a principal the profile didn't ask
  for, or outliving its `ttl`, is refused. `vault.address` must be `https://`
  (`http://` only for localhost). The Vault library's `VAULT_*` environment
  variables (e.g. `VAULT_AGENT_ADDR`) are honoured and can redirect the stored
  token; this is an accepted risk.
- **Certificates sign only SSH logins.** A signature is made only for a login
  as an account the dialog showed, to the server ssh announced, and one
  approval covers one SSH session. Anything else is refused, including
  `ssh-keygen -Y sign` and git commit signing with a Vault key. Keys from your
  normal agent are not restricted.
- **Every login asks you.** Before a Vault certificate is offered, the agent
  shows a dialog on your machine (macOS: native dialog; Linux: zenity or
  `$SSH_ASKPASS`):
  - on `users/` and `<profile>` sockets: *Allow SSH login to app-01 as
    ubuntu?* — Allow / Deny;
  - on `agent.sock` and `forward.sock`: *SSH login to app-01 via bastion-01 — which
    account?* — pick one, and only that certificate is offered, so the
    server sees a single attempt; Cancel offers none.

  The destination comes from OpenSSH's `session-bind@openssh.com` (8.9+),
  which carries the server's host key signed by the server; hostnames are
  looked up in `~/.ssh/known_hosts` (unhashed entries) and otherwise shown
  as fingerprints. Nothing is remembered: each connection asks again, an
  unanswered dialog is a refusal after 60 seconds, and a connection can only
  sign with the certificate approved on it. Keys from your normal agent are
  passed through without asking. Set `confirm: false` only where no dialog
  can be shown.
- **Menu bar (macOS).** `serve` shows a key icon (dimmed without a valid
  token) with token status, each certificate's expiry, recent approvals,
  SSH Config, Log In / Log Out, About (the running version), and Quit. It
  needs no app bundle: the agent
  runs AppKit's event loop on its main thread. Disable with `menu_bar: false`
  or `serve -no-menu-bar`.
- **Its own Vault token.** The agent never reads `~/.vault-token` or
  `VAULT_TOKEN` and never runs the `vault` CLI. It logs in itself with the
  configured auth method and keeps the token in the OS secret store:
  - **macOS:** login Keychain, via Security.framework (loaded at runtime with
    [purego](https://github.com/ebitengine/purego), no cgo). The item's ACL
    trusts only the agent's own signed program; other programs, including
    `/usr/bin/security`, trigger a Keychain prompt.
  - **Linux:** Secret Service (GNOME Keyring, KWallet, KeePassXC) when one is
    on the session bus, otherwise the kernel user keyring (`@u`), which keeps
    the token in kernel memory until reboot.
- **Token lifecycle.** Every 5 minutes the daemon renews the token once less
  than half its TTL remains. It **never logs in from that loop**: when the
  token expires or is revoked, the agent forgets it and logs in again only
  when a certificate is next needed.

## Audit log

`serve` writes its own log to standard output as JSON too; startup errors that
stop it go to standard error as plain text. On macOS that log also goes to the
unified log, without the login URL.

`serve` appends one JSON object per line to `~/.vault-ssh-agent/audit.log`
(`audit_log:` in the config), mode `0600`, synced as it is written. If a
signature can't be recorded, it isn't made.

| `msg` | Records |
|---|---|
| `agent_start` | version, process, whether logins are confirmed |
| `vault_login` | result, method, token lifetime, policies and accessor |
| `vault_token_loaded` | a stored token being used: its accessor and lifetime left |
| `vault_logout` | the revoked token's accessor |
| `certificate_issued` | profile, serial, key ID, principals, validity window and lifetime in seconds, the token's accessor and Vault's request ID |
| `approval` | allowed, refused, failed or abandoned; destination and hops |
| `signature` | account, destination, certificate serial, key ID and validity window |
| `upstream_signature` | a signature by one of your own keys |
| `sign_refused` | what was refused and why |
| `manage` | add, remove, lock and unlock requests |
| `session_bind_rejected` | a destination claim that failed verification |

Every record about a connection carries the same random `session` ID, the
socket, and the local program's PID and name. `ssh_session` groups signatures
for one SSH session. To match a login in the server's `sshd` log, use the
certificate `serial` and time.

A certificate is reused until it nears expiry, so `certificate_issued` carries
the `session` of the connection that caused it to be signed. Later connections
using it show the same `serial`.

```console
$ jq -c 'select(.session == "3f9c1a7be0d24c11")' ~/.vault-ssh-agent/audit.log
```

On macOS each record is also written to the unified log as a plain line. In
Console, press **Start** and search for `vault-ssh-agent`, or look back with:

```console
$ log show --last 1d --predicate 'process == "logger" AND eventMessage BEGINSWITH "vault-ssh-agent:"'
```

Programs running as you can't edit that copy, but they can add false entries,
administrators can read it, and macOS discards old entries. Lines over about
1 KiB are cut there.

Anything running as you can edit this file. For a trail that holds up after
the machine is compromised, ship it elsewhere as it is written. It is not
rotated; if you move it, the agent starts a new one.

## Auth methods

| method     | how                                     | daemon can log in on demand?         |
|------------|-----------------------------------------|--------------------------------------|
| `oidc`     | browser flow on `localhost:8250`        | yes (opens the browser)              |
| `approle`  | `role_id` + `secret_id_file`/`_env`     | yes                                  |
| `jwt`      | `jwt_file` (e.g. a CI or workload JWT)  | yes                                  |
| `aws`      | IAM, standard AWS credential chain      | yes                                  |
| `userpass` | password prompt                         | only with `password_file`/`_env`     |
| `ldap`     | password prompt                         | only with `password_file`/`_env`     |
| `radius`   | password prompt (MFA push blocks)       | only with `password_file`/`_env`     |
| `token`    | paste a token                           | no                                   |

`approle`, `userpass`, `ldap` and `aws` use HashiCorp's official
`github.com/hashicorp/vault/api/auth/*` packages; `oidc`, `radius` and `jwt`
call the documented endpoints through `github.com/hashicorp/vault/api`.
Methods that need a person run only from `vault-ssh-agent login`; the daemon
reports that a login is needed rather than prompting.

## Usage

```console
$ vault-ssh-agent setup             # log in, discover roles, write the config
$ vault-ssh-agent serve &           # Linux; on macOS 'install' starts it
$ vault-ssh-agent status
Vault:       https://vault.example.com:8200
Auth:        oidc at auth/oidc (browser)
Token store: macOS Keychain (login)
Token:       oidc-someone, expires in 767h59m, renewable=true
...
$ ssh some-ubuntu-host
$ vault-ssh-agent test-dialog       # preview the approval dialogs (no Vault, no login)
$ vault-ssh-agent login             # log in again without re-running discovery
$ vault-ssh-agent logout            # revoke the token and delete it
$ vault-ssh-agent --version         # also in the menu, under About
```

[examples/config.yaml](examples/config.yaml) documents every setting for
hand-editing.

`status` uses a private agent extension (`status@vault-ssh-agent`) that
reports cached state; it never signs a certificate or logs in.

Service definitions: [launchd](examples/com.krauza.apps.vault-ssh-agent.plist),
[systemd --user](examples/vault-ssh-agent.service).

## Building

All Go commands run in a Go container through `scripts/go`, with module and
build caches in Docker volumes. Nothing is written to the host's Go paths. The
image is `golang:latest`; to use another, such as a registry mirror, copy
[.env.example](.env.example) to `.env` and set `GO_IMAGE`.

```console
$ make test        # unit tests (linux, in the container)
$ make vet         # vet for linux and darwin
$ make build       # bin/vault-ssh-agent-{darwin,linux}-{arm64,amd64}
$ make sign        # macOS host: codesign the darwin binaries
```

macOS-only tests are compiled in the container and run on the host:

```console
$ GOOS=darwin GOARCH=arm64 ./scripts/go test -c -o bin/tokenstore.test ./internal/tokenstore
$ VAULT_SSH_AGENT_KEYCHAIN_TEST=1 bin/tokenstore.test -test.v      # real login Keychain
$ GOOS=darwin GOARCH=arm64 ./scripts/go test -c -o bin/agent.test ./internal/agent
$ VAULT_SSH_AGENT_OPENSSH_TEST=1 bin/agent.test -test.v            # real ssh(1) client
```

**Code signing.** The Keychain ACL is tied to the binary's code signature.
With the default ad-hoc signature (`CODESIGN_IDENTITY=-`), every rebuild is a
"new" app and macOS asks again. Create a self-signed code-signing
certificate in Keychain Access (Certificate Assistant → Create a
Certificate → type "Code Signing") and run
`make install CODESIGN_IDENTITY="<its name>"` so "Always Allow" survives
rebuilds.

## Releases

Add a section for the version to [RELEASE_NOTES.md](RELEASE_NOTES.md) before
tagging it. Releases are built by GitLab CI. A tag such as `v0.1.0` builds all four
binaries, scans them with Trivy (a CRITICAL finding blocks the release unless
the pipeline sets `ALLOW_SCAN_FAIL=yes`), and wraps each macOS one in
`Vault SSH Agent.app`. The whole app is signed with a Developer ID Application
certificate, notarized by Apple, stapled with the ticket and published as a
`.tar.gz`, alongside the Linux binaries and `SHA256SUMS`, as a GitLab Release
and a GitHub release.

The GitHub repository gets one commit per release, without the CI
configuration. It is overwritten each time, so a pull request accepted there
has to be applied to the GitLab repository too.

Signing runs on Linux with
[`rcodesign`](https://github.com/indygreg/apple-platform-rs), a third-party
tool pinned by version and SHA-256. To set it up:

1. Create a **Developer ID Application** certificate and export it from
   Keychain Access as a password-protected `.p12`. (OpenSSL's newer default
   `.p12` encryption is not readable by `rcodesign`.)
2. Create an App Store Connect API key and encode it with `rcodesign`:
   ```console
   $ rcodesign encode-app-store-connect-api-key -o key.json <issuer-id> <key-id> AuthKey_<key-id>.p8
   ```
3. Store them in Vault, then delete the local copies:
   ```console
   $ base64 -i developer-id.p12 > p12.b64
   $ vault kv put secret/vault-ssh-agent/apple-signing \
       developer_id_p12=@p12.b64 p12_password=@password.txt notary_api_key=@key.json
   ```
4. Make sure the Vault role the job logs in with can read that secret, and
   set the path and role in `.gitlab-ci.yml`.
5. In GitLab, protect the `v*` tags.

The macOS-only tests and the AppleScript dialog check don't run in CI; run
them on a Mac before tagging (see Building).

## Next steps

- **Scoped agent token.** The stored token carries all your identity's
  policies, which can be far more than signing needs. The plan is to exchange
  the login token for a periodic token from a dedicated `ssh-agent` token role
  limited to signing, then revoke the login token. It needs a Vault policy and
  token role, and verification that the child token doesn't inherit identity
  policies.
- **Per-person role.** A `self` role with `allowed_users_template` and a
  templated `default_user` (e.g. the OIDC alias's `upn`) would give each
  person a certificate for their own account; `setup` already handles it.

## How this was built

Most of the code, tests and documentation here were written by AI (Anthropic's
Claude, through [Claude Code](https://claude.com/claude-code)) at my direction.
It has automated tests, but it has not had an independent security audit. It
handles your SSH access, so review it before you rely on it.

## License

[MIT](LICENSE)
