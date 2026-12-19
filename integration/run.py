#!/usr/bin/env python3
"""Start the image against a test LDAP server and check what each role can do."""

import http.cookiejar
import json
import subprocess
import sys
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

COMPOSE = ["docker", "compose", "-f", str(Path(__file__).with_name("compose.yaml"))]

SEED = """
from django.contrib.auth.models import User
from archivebox.core.models import Snapshot
from archivebox.crawls.models import Crawl
# ArchiveBox serves a setup form instead of the login page until a local superuser exists.
owner = User.objects.create(username="seed-owner", is_staff=True, is_superuser=True)
owner.set_unusable_password()
owner.save()
private = {"PERMISSIONS": "private"}
urls = ["https://a.invalid/page", "https://b.invalid/page"]
crawl = Crawl.objects.create(urls="\\n".join(urls), created_by=owner, config=private, status="sealed", retry_at=None)
ids = [str(Snapshot.objects.create(url=url, crawl=crawl, config=private, status="sealed", retry_at=None).pk) for url in urls]
print("RESULT", crawl.pk, *ids)
"""


def compose(*args, check=True, **kwargs):
    return subprocess.run([*COMPOSE, *args], check=check, text=True, **kwargs)


def shell(code):
    """Run Python in the ArchiveBox Django shell and return the words of its RESULT line."""
    done = compose("exec", "-T", "archivebox", "archivebox", "manage", "shell", input=code, capture_output=True)
    for line in done.stdout.splitlines():
        if line.startswith("RESULT "):
            return line.split()[1:]
    raise RuntimeError(f"The Django shell printed no result:\n{done.stdout}\n{done.stderr}")


def exists(model, **filters):
    module = "crawls" if model == "Crawl" else "core"
    code = f"from archivebox.{module}.models import {model}\nprint('RESULT', {model}.objects.filter(**{filters!r}).exists())"
    return shell(code) == ["True"]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Client:
    def __init__(self, base):
        self.base = base
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cookies), NoRedirect)

    def cookie(self, prefix):
        return next((c.value for c in self.cookies if c.name.startswith(prefix)), "")

    def request(self, path, data=None, json_body=None):
        headers = {"X-CSRFToken": self.cookie("archivebox_csrftoken")}
        body = None
        if data is not None:
            body = urllib.parse.urlencode(data).encode()
        elif json_body is not None:
            body = json.dumps(json_body).encode()
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(self.base + path, data=body, headers=headers)
        try:
            with self.opener.open(request, timeout=30) as response:
                return response.status, response.read().decode(errors="replace")
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode(errors="replace")

    def status(self, path, data=None):
        return self.request(path, data)[0]

    def login(self, username, password=None):
        """Sign in through the admin login form and return whether it worked."""
        self.request("/admin/login/")
        form = {"username": username, "password": password or f"{username}-test-password", "next": "/admin/"}
        status = self.status("/admin/login/", form)
        if status not in (200, 302):
            raise AssertionError(f"Login returned HTTP {status}.")
        return status == 302


class RoleTests(unittest.TestCase):
    """The methods run in name order, and the admin's destructive checks run last."""

    base = crawl = first = second = None

    def signed_in(self, username):
        client = Client(self.base)
        self.assertTrue(client.login(username), f"{username} could not sign in.")
        return client

    def read_paths(self):
        return [
            "/admin/core/snapshot/",
            "/admin/core/snapshot/grid/",
            f"/admin/core/snapshot/{self.first}/change/",
            "/admin/crawls/crawl/",
            f"/snapshot/{self.first}/index.html",
        ]

    def change_requests(self):
        crawl = f"/admin/crawls/crawl/{self.crawl}/snapshot"
        return [
            (f"/admin/core/snapshot/{self.first}/set-permissions/", {"permissions": "public"}),
            (f"/admin/core/snapshot/{self.first}/change/", {"url": "https://changed.invalid/"}),
            ("/admin/core/snapshot/", {"action": "delete_snapshots", "_selected_action": self.first}),
            (f"{crawl}/{self.second}/exclude-domain/", {}),
            (f"{crawl}/{self.first}/delete/", {}),
        ]

    def test_1_ldap_rejects_compare(self):
        done = compose(
            "exec", "-T", "ldap", "ldapcompare", "-x", "-D", "cn=bind,ou=users,dc=test", "-w", "bind-test-password",
            "cn=archivebox-users,ou=groups,dc=test", "member:cn=bob,ou=users,dc=test",
            check=False, capture_output=True,
        )  # fmt: skip
        self.assertEqual(done.returncode, 50, done.stdout + done.stderr)

    def test_2_refused_logins(self):
        for username, password in (("mallory", None), ("bob", "wrong-password"), ("nobody", None)):
            with self.subTest(username=username):
                client = Client(self.base)
                self.assertFalse(client.login(username, password))
                self.assertNotEqual(client.status("/admin/core/snapshot/"), 200)

    def test_3_anonymous_cannot_read_private_pages(self):
        client = Client(self.base)
        for path in self.read_paths():
            with self.subTest(path=path):
                self.assertNotEqual(client.status(path), 200)

    def test_4_user_reads_every_page_and_adds_urls(self):
        client = self.signed_in("bob")
        for path in [*self.read_paths(), "/add/"]:
            with self.subTest(path=path):
                self.assertEqual(client.status(path), 200)
        form = {
            "url": "https://added.invalid/new", "depth": "0", "max_urls": "0", "crawl_max_size": "0",
            "snapshot_max_size": "0", "tag": "", "permissions": "private",
        }  # fmt: skip
        self.assertIn(client.status("/add/", form), (200, 302))
        self.assertTrue(exists("Crawl", urls__contains="added.invalid/new"))

    def test_5_user_cannot_change_or_administer(self):
        client = self.signed_in("bob")
        for path, data in self.change_requests():
            with self.subTest(path=path):
                self.assertEqual(client.status(path, data), 403)
        for path in ("/admin/auth/user/", "/admin/api/apitoken/"):
            with self.subTest(path=path):
                self.assertEqual(client.status(path), 403)
        credentials = {"username": "bob", "password": "bob-test-password"}
        status, body = client.request("/api/v1/auth/get_api_token", json_body=credentials)
        self.assertFalse(status == 200 and json.loads(body).get("token"), "A user got an API token.")
        for pk in (self.first, self.second):
            self.assertTrue(exists("Snapshot", pk=pk, url__endswith=".invalid/page"))

    def test_6_admin_can_change_and_administer(self):
        client = self.signed_in("alice")
        for path in [*self.read_paths(), "/add/", "/admin/auth/user/", "/admin/api/apitoken/"]:
            with self.subTest(path=path):
                self.assertEqual(client.status(path), 200)
        permissions, _, _, _, delete = self.change_requests()
        for path, data in (permissions, delete):
            with self.subTest(path=path):
                self.assertIn(client.status(path, data), (200, 302))
        self.assertFalse(exists("Snapshot", pk=self.first))


def wait_until_healthy(base):
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        try:
            if Client(base).status("/health/") == 200:
                return
        except OSError:
            pass
        time.sleep(2)
    raise RuntimeError("ArchiveBox did not become healthy.")


def main():
    passed = False
    try:
        compose("up", "--detach", "--build", "--quiet-pull")
        address = compose("port", "archivebox", "5797", capture_output=True).stdout.strip()
        RoleTests.base = f"http://{address}"
        wait_until_healthy(RoleTests.base)
        RoleTests.crawl, RoleTests.first, RoleTests.second = shell(SEED)
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(RoleTests)
        passed = unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful()
    finally:
        if not passed:
            compose("logs", "--no-color", "--tail", "80", check=False)
        compose("down", "--volumes", "--rmi", "local", check=False)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
