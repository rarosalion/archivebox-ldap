"""Tests for ldap_groups.configure, run inside the built image."""

import os
import unittest
from unittest import mock

from archivebox.core import ldap_groups

ENV = {
    "LDAP_GROUP_BASE": "ou=groups,dc=example,dc=com",
    "LDAP_ADMIN_GROUP_DN": "cn=admins,ou=groups,dc=example,dc=com",
    "LDAP_USER_GROUP_DN": "cn=users,ou=groups,dc=example,dc=com",
}


class ConfigureTest(unittest.TestCase):
    def test_sets_group_settings(self):
        settings = {"AUTH_LDAP_SERVER_URI": "ldaps://ldap.example.com"}
        with mock.patch.dict(os.environ, ENV, clear=True):
            ldap_groups.configure(settings)
        flags = settings["AUTH_LDAP_USER_FLAGS_BY_GROUP"]
        self.assertEqual(flags["is_superuser"], ENV["LDAP_ADMIN_GROUP_DN"])
        self.assertEqual(str(flags["is_staff"]), str(settings["AUTH_LDAP_REQUIRE_GROUP"]))
        self.assertEqual(settings["AUTHENTICATION_BACKENDS"], ["archivebox.core.ldap_groups.StaffViewBackend"])
        self.assertEqual(settings["MIDDLEWARE"], ["archivebox.core.ldap_groups.ReadOnlyAdminMiddleware"])
        self.assertIn("AUTH_LDAP_REQUIRE_GROUP", settings)
        self.assertNotIn("AUTH_LDAP_GLOBAL_OPTIONS", settings)

    def test_membership_does_not_use_ldap_compare(self):
        settings = {"AUTH_LDAP_SERVER_URI": "ldaps://ldap.example.com"}
        with mock.patch.dict(os.environ, ENV, clear=True):
            ldap_groups.configure(settings)
        ldap_user = mock.Mock()
        self.assertIsNone(settings["AUTH_LDAP_GROUP_TYPE"].is_member(ldap_user, ENV["LDAP_ADMIN_GROUP_DN"]))
        ldap_user.connection.compare_s.assert_not_called()

    def test_ca_file_sets_tls_option(self):
        settings = {"AUTH_LDAP_SERVER_URI": "ldaps://ldap.example.com"}
        with mock.patch.dict(os.environ, {**ENV, "LDAP_CA_CERT_FILE": "/ca.pem"}, clear=True):
            ldap_groups.configure(settings)
        self.assertEqual(list(settings["AUTH_LDAP_GLOBAL_OPTIONS"].values()), ["/ca.pem"])

    def test_noop_when_ldap_disabled(self):
        settings = {}
        with mock.patch.dict(os.environ, ENV, clear=True):
            ldap_groups.configure(settings)
        self.assertEqual(settings, {})

    def test_noop_without_groups(self):
        settings = {"AUTH_LDAP_SERVER_URI": "ldaps://ldap.example.com"}
        with mock.patch.dict(os.environ, {}, clear=True):
            ldap_groups.configure(settings)
        self.assertEqual(settings, {"AUTH_LDAP_SERVER_URI": "ldaps://ldap.example.com"})


class StaffViewBackendTest(unittest.TestCase):
    def test_only_active_staff_get_view_permissions(self):
        backend = ldap_groups.StaffViewBackend()
        staff = mock.Mock(is_active=True, is_staff=True)
        self.assertTrue(backend.has_perm(staff, "core.view_snapshot"))
        self.assertFalse(backend.has_perm(staff, "core.delete_snapshot"))
        self.assertFalse(backend.has_perm(mock.Mock(is_active=True, is_staff=False), "core.view_snapshot"))
        self.assertFalse(backend.has_perm(mock.Mock(is_active=False, is_staff=True), "core.view_snapshot"))


class ReadOnlyAdminMiddlewareTest(unittest.TestCase):
    def status(self, method, path, superuser=False):
        request = mock.Mock(method=method, path_info=path)
        request.user = mock.Mock(is_authenticated=True, is_superuser=superuser)
        response = ldap_groups.ReadOnlyAdminMiddleware(lambda _: mock.Mock(status_code=200))(request)
        return response.status_code

    def test_blocks_admin_writes_from_non_superusers(self):
        from django.conf import settings

        if not settings.configured:
            settings.configure()
        self.assertEqual(self.status("POST", "/admin/core/snapshot/"), 403)
        self.assertEqual(self.status("GET", "/admin/core/snapshot/"), 200)
        self.assertEqual(self.status("POST", "/add/"), 200)
        self.assertEqual(self.status("POST", "/admin/logout/"), 200)
        self.assertEqual(self.status("POST", "/admin/core/snapshot/", superuser=True), 200)


if __name__ == "__main__":
    unittest.main()
