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
        self.assertEqual(
            settings["AUTH_LDAP_USER_FLAGS_BY_GROUP"],
            {"is_staff": ENV["LDAP_ADMIN_GROUP_DN"], "is_superuser": ENV["LDAP_ADMIN_GROUP_DN"]},
        )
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


if __name__ == "__main__":
    unittest.main()
