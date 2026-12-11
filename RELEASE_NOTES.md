# Release notes

Add a `## vX.Y.Z` section before tagging that version. It becomes the text of
the GitHub and GitLab releases.

## v1.0.0

First stable release: an SSH agent that offers short-lived certificates signed
by HashiCorp Vault.

- Works with `ssh`, `git`, `scp` and anything else that speaks the agent
  protocol.
- Asks on your machine before every certificate login, and records each one in
  an audit log.
- Finds the Vault signing roles you can use, and logs in with OIDC, userpass,
  LDAP, RADIUS, AppRole, JWT, AWS or a token.
- Keeps its own Vault token in the macOS Keychain, or the Linux Secret Service
  or kernel keyring.
- **macOS:** a signed and notarized app with a menu bar item. Open it to
  install, for yourself or every user of the Mac; it starts at login.
- **Linux:** amd64 and arm64 binaries, with a sample systemd user unit.

Upgrading from a 0.x build: the Keychain asks once whether the new app may read
the stored token.
