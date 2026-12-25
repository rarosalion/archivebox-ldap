# archivebox-ldap

[ArchiveBox](https://github.com/ArchiveBox/ArchiveBox) with LDAP login and group-based roles. The upstream image has no LDAP libraries, and its `LDAP_CREATE_SUPERUSER` option promotes every LDAP user, so this image adds python-ldap and django-auth-ldap plus a small settings hook.

The image contains no site-specific configuration. Everything is set through environment variables at run time.

## Image

`ghcr.io/rarosalion/archivebox-ldap`, tagged `X.Y.Z`, `latest` and `archivebox-{upstream version}`. Releases follow semantic versioning from conventional commit messages, and the Renovate GitHub App (configured in `.github/renovate.json`) opens a PR when a new ArchiveBox version is released.

## Configuration

Set the standard ArchiveBox LDAP options (`LDAP_ENABLED`, `LDAP_SERVER_URI`, `LDAP_BIND_DN`, `LDAP_BIND_PASSWORD`, `LDAP_USER_BASE`, `LDAP_USER_FILTER`, `LDAP_USERNAME_ATTR`), and leave `LDAP_CREATE_SUPERUSER` off. This image adds:

| Variable | Meaning |
|---|---|
| `LDAP_GROUP_BASE` | Search base for groups. |
| `LDAP_ADMIN_GROUP_DN` | Members get staff and superuser. |
| `LDAP_USER_GROUP_DN` | Members can browse all snapshots, including private ones, and add new URLs. They get staff but not superuser, and cannot change or delete existing items. |
| `LDAP_CA_CERT_FILE` | Optional CA bundle used to verify the LDAPS server. |

A user must be in one of the two groups to sign in. Group membership is checked at sign-in, so removing a user from a group takes effect at their next login.

ArchiveBox shows a first-run setup form instead of the login page until a local superuser exists, so create one (`archivebox manage createsuperuser`) before anyone signs in with LDAP.

## Tests

`python3 integration/run.py` builds the image, starts it against a throwaway OpenLDAP server with Docker Compose, and checks who can sign in and what each role can do. CI runs it on every pull request.
