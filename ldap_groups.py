"""Group-based access control for ArchiveBox's LDAP login, configured from environment variables."""

import os

import ldap
from django_auth_ldap.config import GroupOfNamesType, LDAPGroupQuery, LDAPSearch


class SearchOnlyGroupOfNamesType(GroupOfNamesType):
    """Group type that resolves membership by group search, because the Authentik LDAP outpost rejects LDAP compare."""

    def is_member(self, ldap_user, group_dn):
        return None


def configure(settings):
    """Apply group settings to the Django settings dict when LDAP is enabled."""
    group_base = os.environ.get("LDAP_GROUP_BASE")
    admin_group = os.environ.get("LDAP_ADMIN_GROUP_DN")
    user_group = os.environ.get("LDAP_USER_GROUP_DN")
    if not settings.get("AUTH_LDAP_SERVER_URI") or not (group_base and admin_group and user_group):
        return

    settings["AUTH_LDAP_GROUP_SEARCH"] = LDAPSearch(group_base, ldap.SCOPE_SUBTREE, "(objectClass=group)")
    settings["AUTH_LDAP_GROUP_TYPE"] = SearchOnlyGroupOfNamesType(name_attr="cn")
    settings["AUTH_LDAP_REQUIRE_GROUP"] = LDAPGroupQuery(admin_group) | LDAPGroupQuery(user_group)
    settings["AUTH_LDAP_USER_FLAGS_BY_GROUP"] = {"is_staff": admin_group, "is_superuser": admin_group}
    settings["AUTH_LDAP_ALWAYS_UPDATE_USER"] = True

    ca_file = os.environ.get("LDAP_CA_CERT_FILE")
    if ca_file:
        settings["AUTH_LDAP_GLOBAL_OPTIONS"] = {ldap.OPT_X_TLS_CACERTFILE: ca_file}
