# Details

The rationale behind the code. Each code comment points to a section here.

## Environment

These settings are needed before the database opens: listen address, database URL, base URL, encryption key, trusted proxies and log level. They come only from the environment. Everything else is a runtime [setting](#settings). `SAM_BASE_URL` is required because emailed links and the OIDC redirect URI must not be derived from request headers, which a client can forge.

## Secrets

Nothing secret is stored in clear text:

| What | How it is stored |
|---|---|
| Settings of kind *secret* (LDAP bind password, OIDC client secret, Mailjet key/secret, SMTP password) | AES-256-GCM with `SAM_ENCRYPTION_KEY`; the setting name is the additional data, so a ciphertext cannot be moved to another setting |
| Queued emails (they can contain reset links) | sealed the same way; the body is dropped once sent |
| One-time tokens (verify, reset, email change, admin link) and session ids | SHA-256 hash only; the clear token exists only in the email or cookie |
| A pending new email address | sealed, bound to the username |
| OIDC state/nonce/PKCE verifier | sealed in a short-lived cookie |

Secrets set through `SAM_*` variables are held in memory only. `NAME_FILE=/path` reads a value from a mounted secret file. The admin page never shows a secret back: a blank field keeps the stored value, and "clear" removes it. The activity log records which settings changed, never their values.

Losing the encryption key means re-entering the secret settings. Everything else keeps working: sessions, tokens and requests don't depend on it. Mail that is still queued is lost. SAM refuses to start with a key that doesn't match the database (see [Key rotation](#key-rotation)) instead of silently losing the secrets; to start over with a new key, delete the `key_check` row from the `meta` table.

## Key rotation

An administrator changes the key on the admin page (*Encryption key*) by pasting a new 32-byte key twice (`sam gen-key`). SAM then:

1. turns new requests away (503) and waits for running ones to finish, so nothing is sealed with the old key mid-way;
2. writes the new key to `SAM_DATA_DIR/encryption.key.new` (mode 0600);
3. in one database transaction, opens every sealed value with the old key and seals it with the new one: secret settings, queued mail, pending email changes, and the key check (below). Writers are blocked meanwhile (SQLite has one connection; on Postgres the tables are locked);
4. renames the file to `encryption.key` and restarts in-process: the HTTP server shuts down gracefully, the database is reopened and everything is rebuilt with the new key. The process (and the container) keeps running.

**Which key is used.** The database holds a *key check*: a known value sealed with the current key (`meta.key_check`). At startup SAM tries `encryption.key`, then `encryption.key.new`, then `SAM_ENCRYPTION_KEY`, and uses the first one that opens the check. So a rotated key keeps working after a container restart even though the deployment still passes the old `SAM_ENCRYPTION_KEY` (a warning is logged until it is updated). A crash at any step leaves a key that opens the database: before the commit the old key still matches and the `.new` file is discarded; after it, `.new` matches and is renamed into place. A database without a check (new, or from an older version) takes the first key found and gets one.

The rotated key has to live somewhere SAM can write, which is the data directory: the deployment's secret file (`SAM_ENCRYPTION_KEY_FILE`) is normally read-only. On SQLite that puts the key next to the database file, so protect `/data` as you would the key. To move the key back into the deployment's secret store, set `SAM_ENCRYPTION_KEY` to the new key and delete `encryption.key`.

Values the old key can't open (left over from an earlier lost key) are cleared and counted in the activity log. The columns that hold sealed values are listed once, in `keystore.sealedColumns`; rotation and backups depend on that list being complete.

## Backups

A backup is one file, `sam-backup-<UTC time>-<random>.sambak` (`sam-backup-auto-...` when the scheduler made it). Inside is a zip of:

| File | Contents |
|---|---|
| `manifest.json` | name, time, who made it, automatic or not, SAM version, database kind, schema version, row count, the RSA key pair's id, the data key's fingerprint, file list |
| `database.json` | every table except sign-in sessions and the backup key pairs, as columns + rows (portable: a SQLite backup restores into Postgres and back) |
| `encryption-key.txt` | `SAM_ENCRYPTION_KEY=<key>` for this backup's copy of the data |
| `files/...` | every file in `SAM_DATA_DIR` except the live database and the live key |

**A data key per backup** (user requirement 2026-12-02). Each backup makes a fresh random key and re-seals its copy of the data with it. The key in `encryption-key.txt` opens only that backup and is never the production key, so an exposed backup doesn't expose production. Making a backup doesn't change the live database or its key.

**The file is encrypted to an RSA key pair.** File layout: `SAMBAK2` and a newline, a 2-byte big-endian length and the key pair's id (SHA-256 of the public key's DER, hex), a 2-byte length and the RSA-OAEP-SHA-256 encryption (label `sam-backup`) of a random 32-byte file key, a 12-byte nonce, then the zip encrypted with AES-256-GCM under that file key. Everything before the nonce is the GCM additional data, so the header can't be swapped.

**Key pairs.** SAM makes an RSA-4096 pair with the first backup or the scheduler's first check, and a new one when it expires (`backup_key_days`, default 182, about six months). *Replace key pair now* forces one early. Private keys are stored in `backup_keys`, sealed with the production key (a key rotation re-seals them too). Old pairs are kept, so every earlier backup still restores. The `backup_keys` table is never part of a backup, and a restore leaves it alone: restoring an old backup can't remove the keys of newer ones. When a pair is made:

- if S3 is on, both halves are written to `keys/sam-backup-key-<date>-<short id>.pub.pem` and `.key.pem`;
- if `backup_key_email` is on (default), each member of `backup_manager_group` (default `sam-backup-manager`, reserved like the role groups) gets their own email with only the public key, its short id and its expiry date. No site name or footer (user request).

The admin page shows the current pair and has buttons for each half. With S3 off they download the PEM file; with S3 on they write it to `keys/`, and the admin fetches it from the bucket. Private keys are PKCS#8 PEM, unencrypted: anyone holding one, plus the backup, has the data. Every export is in the activity log.

**Off-site copy.** The private key is what makes a backup usable without SAM's database. Keep a copy of every pair outside SAM: download it, or let S3 hold it. With S3, `keys/` sits in the same bucket as `backups/`, so whoever can read the bucket can read the backups. Give the bucket's credentials accordingly, or copy `keys/` somewhere else.

**S3** (*Backups* settings: endpoint, region, bucket, path-style, access key, secret key). It is any S3 API: AWS, Linode/Akamai Object Storage, Cloudflare R2 (region `auto`), MinIO and others. `internal/s3` is a small Signature V4 client (put, ListObjectsV2, delete) on the standard library, so no SDK dependency. It goes through `HTTPS_PROXY` like every other outbound call. *Test S3 bucket* writes and deletes `keys/.sam-write-test` and lists `backups/`. When S3 is on, the backup button writes `backups/<name>.sambak` instead of downloading.

**Automatic backups** need S3 and `backup_auto_enabled`. Every minute SAM checks whether the last automatic backup is older than `backup_interval` (`6h`, `24h`, `7d`; at least 1h). If so it writes one, then deletes the oldest automatic backups beyond `backup_keep`. Manual backups are never pruned. A failure is shown on the admin page, logged to the activity log, and retried after an hour (or the interval, if shorter). The schedule lives in `meta`, so it survives restarts.

**Restore.** Upload the backup file and tick the confirmation; add the private key when this installation doesn't have the pair, for example a server rebuilt from nothing and reached with `sam admin-link`. A public key is optional and only checked, against the private key and against the file. SAM decrypts the file and refuses one from a newer schema. Then, with the same maintenance hold as a key rotation, it:

1. replaces the tables in one transaction with the backup's rows, re-sealed with the running site's production key;
2. writes the backup's files into the data directory;
3. keeps an uploaded private key (stored as expired, so it opens old backups but new ones never use it);
4. records the restore and restarts.

Current sign-in sessions survive and the backup's are never restored. The directory (users, groups, memberships) is not part of a backup: it is the source of truth and is backed up with the directory server. Restores are rate-limited and failed attempts are logged.

Uploads up to 30 MiB are accepted, and only from signed-in admins on that one form; every other request body stays capped at 256 KiB. The limit keeps the whole upload in memory, because the `scratch` image has no `/tmp`.

## Database

SQLite (pure Go, no cgo) by default; Postgres when `SAM_DATABASE_URL` starts with `postgres://`. The SQL is kept portable: text ids, integer unix timestamps, `?` placeholders rewritten to `$n` for Postgres, and `ON CONFLICT` upserts. SQLite runs in WAL mode with one connection, which is plenty for the expected load and avoids `SQLITE_BUSY`. Migrations are an ordered list in `store.go`, applied once each, and a newer schema refuses to start an older binary.

SAM's own tables hold only what the directory can't: requests, sessions, tokens, group ownership, the activity log, the mail outbox and settings. Users and group memberships are always read live from LDAP.

## Settings

Effective value, in order of precedence: `SAM_<NAME>` env (locked in the UI) > value saved on the admin page > built-in default. Every change bumps a version number so cached clients (the LDAP config and the OIDC provider) are rebuilt. All settings:

General: `site_name`, `support_email`, `account_requests_enabled`, `username_pattern`, `group_name_pattern`, `password_min_length`, `session_hours`, `audit_retention_days`.
Home page: `home_motd_enabled`, `home_motd_group`, `home_links`, `home_certs_enabled`.
Roles: `moderator_group`, `admin_group` (also owns the infra-groups), `published_group` (the group library; see §Group ownership). `group_admin_group` was removed (2026-12-02); a stale value is ignored.
OIDC: `oidc_issuer`, `oidc_client_id`, `oidc_client_secret`, `oidc_scopes`, `oidc_username_claim`, `oidc_match_attribute` (`username`|`email`), `oidc_strip_domain`.
LDAP: `ldap_profile` (`freeipa`|`openldap`), `ldap_url`, `ldap_starttls`, `ldap_ca_cert`, `ldap_insecure_skip_verify`, `ldap_bind_dn`, `ldap_bind_password`, `ldap_base_dn`, `ldap_user_base`, `ldap_group_base`, `ldap_fas_groups`, `ldap_kerberos_realm`, `ldap_ssh_key_attribute`, `ldap_id_min`, `ldap_home_prefix`, `ldap_login_shell`, `ldap_timeout_seconds`.
Notifications: `notify_provider` (`mailjet`|`smtp`|`log`|`none`), `mail_from_address`, `mail_from_name`, `mailjet_api_key`, `mailjet_api_secret`, `mailjet_api_url`, `smtp_host`, `smtp_port`, `smtp_security` (`starttls`|`tls`|`none`), `smtp_username`, `smtp_password`.
Backups: `backup_manager_group`, `backup_key_email`, `backup_key_days`, `backup_s3_enabled`, `backup_s3_endpoint`, `backup_s3_region`, `backup_s3_bucket`, `backup_s3_path_style`, `backup_s3_access_key`, `backup_s3_secret_key`, `backup_auto_enabled`, `backup_interval`, `backup_keep` (see [Backups](#backups)).
Profile: `editable_fields`, `ssh_key_types`, `ssh_rsa_min_bits`, `ssh_max_keys`, `gravatar_enabled`, `gravatar_default`.

## Directory

One interface (`directory.Directory`) and one LDAP implementation with two schema profiles. SAM opens a connection per operation: there is no pool to go stale, and the load is small. It binds as the service account, except when changing a user's own password, where it binds as that user.

- Users: `posixAccount` entries under the user base, looked up by `uid` (or `mail`).
- Groups: `groupOfNames` with DN-valued `member`. Only direct members are shown and changed. Member DNs that are groups under the group base are read as `Subgroups` (used only for the group library) and never changed.
- Roles: a user is a moderator or admin if they are a **direct** member of the configured group. Roles are re-read from LDAP every 5 minutes during a session, and a user who is removed or disabled in LDAP is signed out at that point.
- **Managed groups**: SAM only touches groups registered in its `managed_groups` table, either created through an approved request or adopted by a moderator. Owners are stored in SAM, not in LDAP, so ownership works the same on any directory. The moderator group, the admin group, the message-of-the-day group and the group library group can never be managed: the first two keep role assignment out of reach of moderators and group owners, the last two keep the MOTD and what is published in the directory admins' hands.
- **FAS groups only** (`ldap_fas_groups`, FreeIPA with the freeipa-fas plugin): SAM manages only groups with the `fasGroup` object class. Moderators' group search lists only FAS groups, adopting a non-FAS group is refused, and groups created from requests get `fasGroup`. The directory decides on every request: if `fasGroup` is removed from a managed group, it disappears from SAM's lists and its pages return 404, but stays registered, so adding `fasGroup` back restores it with its owners. This replaced the `protected_groups` list (removed): to keep SAM away from a group, leave it, or make it, a non-FAS group. freeipa-fas's `--fasgroup` flag only adds the class; to remove it, clear any `fas*` attributes and then run `ipa group-mod <group> --delattr=objectclass=fasgroup`. Ignored on the OpenLDAP profile.
- OpenLDAP profile: new users get `inetOrgPerson`+`posixAccount`, with `uidNumber` = `gidNumber` = highest number in use ≥ `ldap_id_min`, plus one. No per-user group is created. New groups are plain `groupOfNames`, so they need at least one member; the requester is the first one. SSH keys use `sshPublicKey` from the openssh-lpk schema, and SAM adds `ldapPublicKey` to the user when needed.

## Group ownership

Groups come in three kinds (user request, 2026-12-02; replaces the admin-owned groups and deletion approval of 2026-12-01):

- **native-group** (red): a directory group SAM doesn't manage (not registered here, or not a FAS group when `ldap_fas_groups` is on).
- **infrastructure-group** (blue, "infra"): owned by the organisation, that is by the admin group (`admin_group`, default `sam-admins`). It has no user owners.
- **managed-group** (green): a FAS-enabled group owned and managed by one or more users (SAM's `group_owners`).

**Owned** (yellow) is layered on top of the kind. It marks a group you have ownership control over: a managed-group you own, or, for members of the admin group, every infra-group.

| | Managed-group | Infra-group |
|---|---|---|
| Owner | One or more users | The admin group |
| Members, join requests, description | Owners and moderators | Moderators and admins |
| Owners (add, remove, transfer) | Moderators directly; an owner by an offer the new owner accepts | Admins, by handing it back to one user owner |
| Delete | Owners only | Admins only |
| Stop managing (directory group kept) | Moderators | Admins only |
| Join requests decided from | The group page (owners); pending requests if it has no owner | Pending requests (moderators and admins) |

- **Deleting:** only the owner deletes, with no approval step. That is enough: a group that matters should be handed to the organisation as an infra-group. Deletion approval was removed. The `delete_approval` column is ignored, and open delete requests were cancelled by a migration.
- **Becoming an infra-group:**
  - At creation, through the request form's *Make infrastructure-group* checkbox. The moderator approves it as usual, and the requester becomes the first member, not the owner.
  - From a moderator adopting an existing group with the same checkbox.
  - Later, from the group page: an owner sends a request (`infra_requests`, optional reason). Moderators and admins are emailed, and either can approve or deny it on access-management's pending requests. Approval drops all user owners. It is refused if the requester no longer owns the group (ownership may have moved since). The requester can cancel and is emailed the decision. There is one request per group at a time.
- **Transfer between users (managed-groups only):** an owner offers their ownership to another user from the group page (`ownership_offers`). No moderator or admin is involved, but nothing changes until the recipient accepts, from my-access (*Ownership offers*) or the group page. Accepting makes the recipient an owner and removes the offering owner; other co-owners keep their ownership.
  - The recipient can decline and the offering owner can cancel. Each owner has one open offer at a time, and the offering owner is emailed the outcome.
  - An offer can only be accepted while its maker still owns the group and it is still a managed-group. Becoming an infra-group, being released or being deleted voids open offers.
- **Back to a managed-group:** only admins, from the group page's *Convert to managed-group*, naming the new owner (required, so the group always has an owner who can delete it).
- **Where it's stored:** like owners, this lives in SAM's database, not in LDAP (column `admin_owned` = infra; FreeIPA's `membermanager` isn't used). Admins and moderators are **direct** members of their groups, re-read every 5 minutes.

### Group library

The my-access tab lists **published** groups: managed- and infra-groups nested in the library group (`published_group`, default `sam-published-groups`), read live from the directory. Publish a group in the directory, e.g. `ipa group-add-member sam-published-groups --groups=<group>`. Unpublished managed groups don't appear in the list but are found by the library's name search. A missing library group publishes nothing. The list shows 15 rows and scrolls beyond that. The library group is reserved: SAM never manages it, so owners can't publish their own groups.

## FreeIPA

SAM writes to IPA over LDAP and relies on IPA's 389-DS plugins to do what `ipa user-add` would:
- `uidNumber`/`gidNumber: -1` → the DNA plugin allocates IDs
- `ipaUniqueID: autogenerate` → the UUID plugin
- `mepOriginEntry` → the managed-entries plugin creates the user private group
- `krbPrincipalName` is `uid@REALM` (realm from `ldap_kerberos_realm` or the base DN)
- new users are also added to `ipausers`

New groups get `ipausergroup`, `posixgroup` and `gidNumber: -1`.

Service account password: IPA user passwords expire (90 days by default). Either give `svc-sam` a far-future `krbPasswordExpiration` (as an admin: `ipa user-mod svc-sam --setattr krbPasswordExpiration=20991231000000Z`) or rotate it on schedule in the admin page.

**Not yet verified against a live IPA server**: the LDAP-only user creation and the [password](#passwords) sequence are tested against OpenLDAP, and the IPA attribute set follows IPA's own schema. Test both on a staging IPA before production use.

## Passwords

- **Change** (signed in): SAM binds as the user with their current password and sends an RFC 3062 password-modify as them. To the directory this is a normal self-service change.
- **Reset** (emailed link, new-account setup): an administrative set would leave an IPA password already expired, so the user would be forced to change it again at their next login. On the `freeipa` profile SAM therefore (1) sets a random throwaway password as the service account and then (2) changes it to the user's choice while bound as the user. On OpenLDAP it is a single administrative set. If your IPA has `svc-sam` in `passSyncManagersDNs`, administrative sets don't expire passwords, and the two steps still work.
- **Forced reset** (moderator): sets a random password, so the old one stops working right away. It also ends the user's SAM sessions and emails a 72-hour reset link.

The directory's own password policy always applies. SAM checks only a minimum length, matching confirmation, and that the password doesn't contain the username, then shows the directory's message if it rejects the password.

## Tokens

| Link | Lifetime | Use |
|---|---|---|
| Verify account request | 24 h | single |
| Forgot-password reset | 1 h | single; a new request replaces older links |
| New-account setup / forced reset | 72 h | single |
| Email change | 24 h | single |
| Admin setup link | 15 min (`-ttl`) | single |

Links that change something when opened (verify, confirm email, admin link) show a confirmation button and act on the POST. Mail scanners that pre-fetch links would otherwise use them up. Unconfirmed account requests expire after 48 hours.

## Sign-in

Authorization code flow with PKCE (S256), `state` and `nonce`. All three live in a sealed cookie valid for 10 minutes. The ID token is verified with the issuer's JWKS (go-oidc). The configured claim is matched to a directory account. If none matches, the user sees "no account" with a link to request one. Disabled accounts (`nsAccountLock`) can't sign in. Sessions are server-side: the cookie holds a random token and the table holds its hash. Sign-out ends the SAM session only, not the provider's.

## Bootstrap

`sam admin-link` writes a hashed single-use token straight into the database and prints a link. The link gives a one-hour session with only the admin role and no directory identity, so the first administrator can configure OIDC and LDAP before either works. Run it inside the container (`docker exec sam /sam admin-link`); it needs the same environment as the server.

## Notifications

Events are rendered from `internal/notify/templates/*.txt` (the first line is `Subject: ...`) into plain-text emails. Each recipient gets a separate, sealed outbox row. A background worker delivers them with exponential backoff and gives up after 8 attempts. Failures never block the action that caused the email, and the admin page shows queue counts and the last error. Providers: Mailjet Send API v3.1 (basic auth with the API key and secret), SMTP (STARTTLS, implicit TLS, or plain; credentials are refused over plain), `log` (logs only the subject: bodies may hold links) and `none`. Moderator notifications go to the email addresses of the moderator group's members.

## Gravatar

`https://gravatar.com/avatar/<sha256(lowercased email)>?s=..&d=<fallback>&r=g`. The browser loads the image directly. The CSP allows only the Gravatar hosts, and `Referrer-Policy: no-referrer` keeps page URLs, which may contain tokens, from leaking to Gravatar. Admins can turn it off.

## Web

Server-rendered `html/template` pages and one stylesheet, with no JavaScript. That lets the CSP be `default-src 'none'`. Every POST needs a CSRF token: the session's token, or a per-browser cookie before sign-in. A POST with an `Origin` header from another site is rejected. Cookies are `HttpOnly`, `SameSite=Lax`, and `Secure` with the `__Host-` prefix when the base URL is https. `X-Forwarded-For` is honoured only from `SAM_TRUSTED_PROXIES`, and the client IP is used for rate limits (account requests, password resets, password changes) and the activity log. Request bodies are capped at 256 KiB, except backup uploads (see [Backups](#backups)). `/healthz` is liveness and `/readyz` also checks the database.

Tabs (user request 2026-12-02): **home**; **my-account** (`/account`: a security block with password and SSH keys, then the profile; `/profile`, `/password` and `/keys` redirect there and their forms still post to those paths); **my-access** (`/access`: current memberships, owned groups, group library, your requests; `/groups` redirects there, group pages stay at `/groups/<name>`); **access-management** (`/mod/requests`, moderators and admins: one *pending-requests* list with new accounts first, in red, then group, infra and join requests tagged by kind; moderators also get *groups* and *users*; `/mod/accounts` and `/mod/group-requests` redirect there); **activity**; **admin-panel** (`/admin`). The membership filter on my-access is CSS-only (radio buttons and sibling selectors), so the page still needs no JavaScript. Checkbox labels stay short; longer explanations are tooltips (`title`).

## Home page

`/home` is where signed-in users land (`/` redirects there). Three sections, in this order, each switched on the admin page (*Home page*):

- **Message of the day** (`home_motd_enabled`): the `description` of the directory group `home_motd_group` (default `sam-motd`), read on every page view, so a change shows at once. On FreeIPA: `ipa group-add sam-motd --nonposix --desc="..."` once, then `ipa group-mod sam-motd --desc="..."` or the IPA web UI (Groups → sam-motd). Plain text; line breaks are kept. A group description was picked because IPA has no free-text setting of its own, every IPA admin can already edit one, and who else may is ordinary IPA delegation. Empty shows nothing; a missing group is pointed out to SAM admins only. SAM never manages the group.
- **Links** (`home_links`): one per line, `label | https://url | optional description`. Only http(s) URLs are accepted.
- **CA certificates** (`home_certs_enabled`): on FreeIPA, every CA in `cn=certificates,cn=ipa,cn=etc,<base>` (what `ipa-cacert-manage install` adds: the IPA CA, an external root and its intermediates), skipping ones marked distrusted, read live. On OpenLDAP, or if that store is empty, the certificates in `ldap_ca_cert`. A self-signed certificate is shown as *root*, any other as *intermediate*, and the table lists each one's issuer DN (the full DN, since FreeIPA's CA is just `CN=Certificate Authority` plus `O=<REALM>`). Roots are marked self-signed. Each downloads as PEM from `/certs/<first 16 hex of SHA-256>.crt`, all of them from `/certs/ca-bundle.pem`; signed-in users only.

## Theme

The specnet phosphor-green terminal look, the same as the authentik login (its brand files) and the noggin theme: `static/logo.svg` in the header, `static/icon.svg` as favicon, `static/background.svg` (dark grid) behind every page, monospace system fonts (no web fonts, so the CSP stays `img-src 'self'`-only for local files), lowercase page titles, site name and tabs, square corners, outlined `[ button ]`s, and `[ OK ]`/`[FAIL]` flashes. Dark only. Scanlines and the blinking footer cursor are CSS; the cursor stops with `prefers-reduced-motion`. To rebrand, replace the three SVGs and the colour variables at the top of `static/app.css`.

## Container

Multi-stage build to a `scratch` image: the static binary, CA certificates and zoneinfo. It runs as uid 65532. `/data` must be writable by that uid, which a named volume is by default; for a bind mount, `chown 65532:65532` it. The healthcheck is `sam healthcheck`, since the image has no shell or curl.

## Testing

- `go test ./...`: unit tests, plus end-to-end tests of the whole web app with an in-memory directory, a recording mail sender and a fake OIDC provider that signs real RS256 ID tokens and checks PKCE.
- `test/integration.sh`: starts OpenLDAP (`osixia/openldap`, with the openssh-lpk schema loaded) and Postgres in containers. It runs the LDAP backend tests over LDAPS and over StartTLS, the store tests against Postgres, and the S3 client against versitygw (an S3 gateway that checks Signature V4). The signer is also checked against AWS's own test vector in the unit tests. CI runs both on every pull request and before every release.
