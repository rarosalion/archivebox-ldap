"""Group-based access control for ArchiveBox's LDAP login, configured from environment variables."""

import os

import ldap
from django_auth_ldap.config import GroupOfNamesType, LDAPGroupQuery, LDAPSearch


class SearchOnlyGroupOfNamesType(GroupOfNamesType):
    """Group type that resolves membership by group search, because the Authentik LDAP outpost rejects LDAP compare."""

    def is_member(self, ldap_user, group_dn):
        return None


class StaffViewBackend:
    """Permission backend that lets active staff browse snapshots and crawls without granting any write access."""

    PERMISSIONS = frozenset({"core.view_snapshot", "core.view_archiveresult", "core.view_tag", "crawls.view_crawl"})

    def authenticate(self, request, **credentials):
        return None

    def get_user(self, user_id):
        return None

    def has_perm(self, user_obj, perm, obj=None):
        return user_obj.is_active and user_obj.is_staff and perm in self.PERMISSIONS

    def has_module_perms(self, user_obj, app_label):
        return user_obj.is_active and user_obj.is_staff and app_label in {"core", "crawls"}


class ReadOnlyAdminMiddleware:
    """Reject admin writes from non-superusers, because ArchiveBox lets any staff user delete and publish snapshots."""

    SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
    ALLOWED_PATHS = frozenset({"/admin/login/", "/admin/logout/"})

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        path = request.path_info
        if (
            request.method not in self.SAFE_METHODS
            and path.startswith("/admin/")
            and path not in self.ALLOWED_PATHS
            and request.user.is_authenticated
            and not request.user.is_superuser
        ):
            # Django is imported here because this module is loaded while the settings are still being built.
            from django.http import HttpResponseForbidden

            return HttpResponseForbidden("Only administrators can change existing items.")
        return self.get_response(request)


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
    settings["AUTH_LDAP_USER_FLAGS_BY_GROUP"] = {
        "is_staff": LDAPGroupQuery(admin_group) | LDAPGroupQuery(user_group),
        "is_superuser": admin_group,
    }
    settings["AUTH_LDAP_ALWAYS_UPDATE_USER"] = True

    ca_file = os.environ.get("LDAP_CA_CERT_FILE")
    if ca_file:
        settings["AUTH_LDAP_GLOBAL_OPTIONS"] = {ldap.OPT_X_TLS_CACERTFILE: ca_file}

    settings["AUTHENTICATION_BACKENDS"] = [*settings.get("AUTHENTICATION_BACKENDS", []), f"{__name__}.StaffViewBackend"]
    # The middleware goes last so that request.user is already set.
    settings["MIDDLEWARE"] = [*settings.get("MIDDLEWARE", []), f"{__name__}.ReadOnlyAdminMiddleware"]
