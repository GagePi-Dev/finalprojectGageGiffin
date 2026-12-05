# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

import ipaddress
import json
import tempfile
from datetime import date, timedelta
from io import StringIO
from types import SimpleNamespace
from unittest.mock import patch

import dns.exception
import dns.flags
import dns.message
import dns.resolver
import httpx
from django.contrib.auth import get_user_model
from django.core.management import CommandError, call_command
from django.db import IntegrityError, OperationalError, transaction
from django.template.loader import render_to_string
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.authtoken.models import Token

from . import api_urls
from .changes import (
    changes_since,
    compare,
    exploited_cves,
    finding_set,
    latest_changes,
    sort_key,
)
from .checks import MAX_ADDRESSES, REUSE_FOR, CheckError, check_asset
from .clients import ClientError, fetch_internetdb, fetch_kev
from .forms import AssetEditForm, AssetForm
from .models import CVE, Asset, Finding, Snapshot
from .ports import RISKY_PORTS, SERVICES, is_risky, service_name
from .ratings import rate
from .sample import DEMO_USERNAME, LABEL, SAMPLES, demo_asset, demo_assets, is_sample
from .verification import (
    MAX_NAMESERVERS,
    VerificationError,
    authoritative_resolver,
    domain_has_token,
    hash_code,
)

User = get_user_model()


class HomePageTests(TestCase):
    def test_home_page_loads(self):
        response = self.client.get(reverse("home"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "exposure/home.html")
        self.assertContains(response, "Attack Surface Monitor")


class ModelTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("gage")
        self.asset = Asset.objects.create(
            owner=self.user, kind=Asset.Kind.IP, value="203.0.113.5"
        )

    def test_same_asset_twice_is_refused(self):
        # atomic() lets the test keep using the database after the error
        with self.assertRaises(IntegrityError), transaction.atomic():
            Asset.objects.create(
                owner=self.user, kind=Asset.Kind.IP, value="203.0.113.5"
            )
        self.assertEqual(Asset.objects.count(), 1)

    def test_same_domain_in_different_case_is_refused(self):
        Asset.objects.create(
            owner=self.user, kind=Asset.Kind.DOMAIN, value="Example.com"
        )
        with self.assertRaises(IntegrityError), transaction.atomic():
            Asset.objects.create(
                owner=self.user, kind=Asset.Kind.DOMAIN, value="example.com"
            )

    def test_two_users_can_add_the_same_address(self):
        other = User.objects.create_user("other")
        Asset.objects.create(owner=other, kind=Asset.Kind.IP, value="203.0.113.5")
        self.assertEqual(Asset.objects.count(), 2)

    def test_deleting_an_asset_deletes_its_snapshots_and_findings(self):
        snapshot = Snapshot.objects.create(asset=self.asset)
        Finding.objects.create(
            snapshot=snapshot, ip="203.0.113.5", kind=Finding.Kind.PORT, value="443"
        )
        self.asset.delete()
        self.assertEqual(Snapshot.objects.count(), 0)
        self.assertEqual(Finding.objects.count(), 0)


class AssetFormTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("gage")

    def make_form(self, value):
        return AssetForm({"value": value}, owner=self.user)

    def test_bad_addresses_are_refused(self):
        bad_values = [
            "192.168.1.5",  # private
            "127.0.0.1",  # loopback
            "169.254.1.1",  # link-local
            "100.64.0.1",  # carrier-grade NAT
            "203.0.113.5",  # reserved for documentation
            "224.0.0.1",  # multicast
            "192.88.99.1",  # retired range
            "0.0.0.0",
            "2001:4860:4860::8888",  # IPv6
            "999.1.1.1",
            "localhost",
            "127.0.0.0x1",  # another way to write 127.0.0.1
            "192.168.0.0x5",  # another way to write 192.168.0.5
            "example.com...",
            "http://example.com",
            "not a domain",
            "",
        ]
        for value in bad_values:
            with self.subTest(value=value):
                self.assertIn("value", self.make_form(value).errors)

    def test_ip_kind_is_detected(self):
        form = self.make_form("8.8.8.8")
        self.assertTrue(form.is_valid())
        self.assertEqual(form.instance.kind, Asset.Kind.IP)

    def test_domain_kind_is_detected(self):
        form = self.make_form("example.com")
        self.assertTrue(form.is_valid())
        self.assertEqual(form.instance.kind, Asset.Kind.DOMAIN)

    def test_domain_is_cleaned(self):
        form = self.make_form(" Example.COM. ")
        self.assertTrue(form.is_valid())
        self.assertEqual(form.cleaned_data["value"], "example.com")

    def test_domain_too_long_to_verify_is_refused(self):
        # "_attack-surface." takes 16 of the 253 characters
        longest = ".".join(["a" * 63, "a" * 63, "a" * 63, "a" * 41, "com"])
        too_long = ".".join(["a" * 63, "a" * 63, "a" * 63, "a" * 42, "com"])
        self.assertEqual(len(longest), 237)
        self.assertTrue(self.make_form(longest).is_valid())
        self.assertIn("value", self.make_form(too_long).errors)

    def test_duplicate_shows_an_error(self):
        Asset.objects.create(
            owner=self.user, kind=Asset.Kind.DOMAIN, value="example.com"
        )
        self.assertIn("value", self.make_form("EXAMPLE.com.").errors)


class AssetPageTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("gage")
        self.other = User.objects.create_user("other")
        self.asset = Asset.objects.create(
            owner=self.user, kind=Asset.Kind.IP, value="8.8.8.8"
        )
        self.other_asset = Asset.objects.create(
            owner=self.other, kind=Asset.Kind.IP, value="9.9.9.9"
        )
        self.client.force_login(self.user)

    def test_pages_require_login(self):
        self.client.logout()
        urls = [
            reverse("asset_list"),
            reverse("asset_create"),
            reverse("asset_detail", args=[self.asset.pk]),
            reverse("asset_edit", args=[self.asset.pk]),
            reverse("asset_delete", args=[self.asset.pk]),
        ]
        for url in urls:
            with self.subTest(url=url):
                response = self.client.post(url)
                self.assertRedirects(response, f"{reverse('login')}?next={url}")
        self.assertEqual(Asset.objects.count(), 2)

    def test_list_shows_only_own_assets(self):
        response = self.client.get(reverse("asset_list"))
        self.assertContains(response, "8.8.8.8")
        self.assertNotContains(response, "9.9.9.9")

    def test_add_sets_the_owner(self):
        self.client.post(
            reverse("asset_create"), {"value": "example.com", "owner": self.other.pk}
        )
        self.assertEqual(Asset.objects.get(value="example.com").owner, self.user)

    def test_edit_changes_the_label_but_not_the_address(self):
        self.client.post(
            reverse("asset_edit", args=[self.asset.pk]),
            {"label": "DNS", "value": "1.1.1.1", "owner": self.other.pk},
        )
        self.asset.refresh_from_db()
        self.assertEqual(self.asset.label, "DNS")
        self.assertEqual(self.asset.value, "8.8.8.8")
        self.assertEqual(self.asset.owner, self.user)

    def test_detail_page_loads(self):
        response = self.client.get(reverse("asset_detail", args=[self.asset.pk]))
        self.assertContains(response, "8.8.8.8")

    def test_delete_by_post(self):
        self.client.post(reverse("asset_delete", args=[self.asset.pk]))
        self.assertFalse(Asset.objects.filter(pk=self.asset.pk).exists())

    def test_delete_by_get_is_refused(self):
        response = self.client.get(reverse("asset_delete", args=[self.asset.pk]))
        self.assertEqual(response.status_code, 405)
        self.assertTrue(Asset.objects.filter(pk=self.asset.pk).exists())

    def test_another_users_asset_is_404(self):
        pk = self.other_asset.pk
        self.assertEqual(self.client.get(reverse("asset_detail", args=[pk])).status_code, 404)
        self.assertEqual(self.client.get(reverse("asset_edit", args=[pk])).status_code, 404)
        self.assertEqual(
            self.client.post(reverse("asset_edit", args=[pk]), {"label": "x"}).status_code, 404
        )
        self.assertEqual(self.client.post(reverse("asset_delete", args=[pk])).status_code, 404)
        self.other_asset.refresh_from_db()
        self.assertEqual(self.other_asset.label, "")


class FakeAnswer(list):
    """A list of records that also has the reply's flags, like a real answer."""

    def __init__(self, records, flags=dns.flags.AA):
        super().__init__(records)
        self.response = SimpleNamespace(flags=flags)


class DomainTokenTests(TestCase):
    """domain_has_token() with a fake DNS answer, so no internet is needed."""

    def lookup(self, **resolve):
        with patch("exposure.verification.authoritative_resolver") as resolver:
            resolver.return_value.resolve.configure_mock(**resolve)
            return domain_has_token("example.com", "the-token")

    def test_correct_token(self):
        record = SimpleNamespace(strings=[b"the-token"])
        self.assertTrue(self.lookup(return_value=FakeAnswer([record])))

    def test_token_in_pieces_among_other_records(self):
        other = SimpleNamespace(strings=[b"v=spf1 -all"])
        record = SimpleNamespace(strings=[b"the-", b"token"])
        self.assertTrue(self.lookup(return_value=FakeAnswer([other, record])))

    def test_wrong_token(self):
        record = SimpleNamespace(strings=[b"another-token"])
        self.assertFalse(self.lookup(return_value=FakeAnswer([record])))

    def test_answer_that_is_not_authoritative_is_an_error(self):
        record = SimpleNamespace(strings=[b"the-token"])
        with self.assertRaises(VerificationError):
            self.lookup(return_value=FakeAnswer([record], flags=0))

    def test_no_record(self):
        self.assertFalse(self.lookup(side_effect=dns.resolver.NXDOMAIN))

    def test_timeout_is_an_error(self):
        with self.assertRaises(VerificationError):
            self.lookup(side_effect=dns.exception.Timeout)


class AuthoritativeResolverTests(TestCase):
    def build(self, addresses):
        """Build a resolver for a domain with one nameserver at these addresses."""
        nameservers = [SimpleNamespace(target="ns.example.com")]
        records = [SimpleNamespace(address=address) for address in addresses]
        with (
            patch("exposure.verification.dns.resolver.zone_for_name"),
            patch(
                "exposure.verification.dns.resolver.resolve",
                side_effect=[nameservers, records],
            ),
        ):
            return authoritative_resolver("example.com")

    def test_private_nameservers_are_skipped(self):
        resolver = self.build(["192.168.1.5", "8.8.8.8", "127.0.0.1"])
        self.assertEqual(resolver.nameservers, ["8.8.8.8"])

    def test_recursion_is_off(self):
        self.assertEqual(self.build(["8.8.8.8"]).flags, 0)

    def test_multicast_nameservers_are_skipped(self):
        resolver = self.build(["224.0.0.251", "8.8.8.8"])
        self.assertEqual(resolver.nameservers, ["8.8.8.8"])

    def test_only_a_few_nameservers_are_looked_up(self):
        nameservers = [SimpleNamespace(target=f"ns{n}.example.com") for n in range(40)]
        timeouts = [dns.exception.Timeout] * 40
        with (
            patch("exposure.verification.dns.resolver.zone_for_name"),
            patch(
                "exposure.verification.dns.resolver.resolve",
                side_effect=[nameservers] + timeouts,
            ) as resolve,
        ):
            with self.assertRaises(VerificationError):
                authoritative_resolver("example.com")
        self.assertEqual(resolve.call_count, 1 + MAX_NAMESERVERS)

    def test_only_private_nameservers_is_an_error(self):
        with self.assertRaises(VerificationError):
            self.build(["192.168.1.5"])


class VerifyPageTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("gage")
        self.asset = Asset.objects.create(
            owner=self.user, kind=Asset.Kind.DOMAIN, value="example.com"
        )
        self.url = reverse("asset_verify", args=[self.asset.pk])
        self.client.force_login(self.user)

    def verify(self, **result):
        with patch("exposure.views.domain_has_token", **result) as lookup:
            response = self.client.post(self.url)
        self.asset.refresh_from_db()
        return response, lookup

    def test_found_token_verifies_the_asset(self):
        response, lookup = self.verify(return_value=True)
        lookup.assert_called_once_with("example.com", self.asset.verify_token)
        self.assertTrue(self.asset.is_verified)

    def test_missing_token_does_not_verify(self):
        self.verify(return_value=False)
        self.assertFalse(self.asset.is_verified)

    def test_failed_lookup_does_not_verify(self):
        response, lookup = self.verify(side_effect=VerificationError("Failed."))
        self.assertEqual(response.status_code, 302)
        self.assertFalse(self.asset.is_verified)

    def test_asset_deleted_during_the_lookup_stays_deleted(self):
        def delete_then_find(domain, token):
            Asset.objects.filter(pk=self.asset.pk).delete()
            return True

        with patch("exposure.views.domain_has_token", side_effect=delete_then_find):
            self.client.post(self.url)
        self.assertEqual(Asset.objects.count(), 0)

    def test_edit_during_the_lookup_is_kept(self):
        def edit_then_find(domain, token):
            Asset.objects.filter(pk=self.asset.pk).update(label="new label")
            return True

        self.verify(side_effect=edit_then_find)
        self.assertEqual(self.asset.label, "new label")
        self.assertTrue(self.asset.is_verified)

    def test_ip_assets_are_refused(self):
        self.asset.kind = Asset.Kind.IP
        self.asset.save()
        response, lookup = self.verify(return_value=True)
        lookup.assert_not_called()
        self.assertFalse(self.asset.is_verified)

    def test_another_users_asset_is_404(self):
        self.client.force_login(User.objects.create_user("other"))
        response, lookup = self.verify(return_value=True)
        self.assertEqual(response.status_code, 404)
        lookup.assert_not_called()
        self.assertFalse(self.asset.is_verified)

    def test_login_is_required(self):
        self.client.logout()
        response, lookup = self.verify(return_value=True)
        self.assertRedirects(response, f"{reverse('login')}?next={self.url}")
        self.assertFalse(self.asset.is_verified)

    def test_get_is_refused(self):
        self.assertEqual(self.client.get(self.url).status_code, 405)

    def test_editing_cannot_verify(self):
        self.client.post(
            reverse("asset_edit", args=[self.asset.pk]),
            {"label": "x", "verified_at": "2026-12-02 12:00"},
        )
        self.asset.refresh_from_db()
        self.assertEqual(self.asset.label, "x")
        self.assertFalse(self.asset.is_verified)

    def test_each_asset_gets_its_own_token(self):
        other = Asset.objects.create(
            owner=self.user, kind=Asset.Kind.DOMAIN, value="example.org"
        )
        self.assertNotEqual(self.asset.verify_token, other.verify_token)

    def test_detail_page_shows_the_record(self):
        response = self.client.get(reverse("asset_detail", args=[self.asset.pk]))
        self.assertContains(response, "_attack-surface.example.com")
        self.assertContains(response, self.asset.verify_token)


class IpVerificationTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("gage")
        self.asset = Asset.objects.create(
            owner=self.user, kind=Asset.Kind.IP, value="8.8.8.8"
        )
        self.start_url = reverse("ip_verify_start", args=[self.asset.pk])
        self.client.force_login(self.user)
        # Like curl: not logged in, and CSRF checks are on
        self.curl = Client(enforce_csrf_checks=True)

    def set_code(self, code, lifetime=timedelta(minutes=15)):
        self.asset.callback_hash = hash_code(code)
        self.asset.callback_expires_at = timezone.now() + lifetime
        self.asset.save()

    def call(self, code, ip="8.8.8.8", **headers):
        response = self.curl.post(
            reverse("ip_callback"), {"code": code}, REMOTE_ADDR=ip, **headers
        )
        self.asset.refresh_from_db()
        return response

    def test_start_shows_a_working_command(self):
        response = self.client.post(self.start_url)
        url = response.context["callback_url"]
        code = response.context["code"]
        self.assertContains(response, f"curl -4 -d code={code} {url}")
        self.assertNotIn(code, url)
        self.assertIn("no-store", response["Cache-Control"])
        self.asset.refresh_from_db()
        self.assertEqual(self.asset.callback_hash, hash_code(code))
        self.assertEqual(self.call(code).status_code, 200)
        self.assertTrue(self.asset.is_verified)

    def test_start_refuses_get_domains_and_other_users(self):
        self.assertEqual(self.client.get(self.start_url).status_code, 405)
        self.asset.kind = Asset.Kind.DOMAIN
        self.asset.save()
        self.client.post(self.start_url)
        self.client.force_login(User.objects.create_user("other"))
        self.assertEqual(self.client.post(self.start_url).status_code, 404)
        self.asset.refresh_from_db()
        self.assertEqual(self.asset.callback_hash, "")

    def test_start_requires_login(self):
        self.client.logout()
        response = self.client.post(self.start_url)
        self.assertRedirects(response, f"{reverse('login')}?next={self.start_url}")

    def test_wrong_ip_is_refused_and_the_code_still_works(self):
        self.set_code("code")
        self.assertEqual(self.call("code", ip="9.9.9.9").status_code, 403)
        self.assertFalse(self.asset.is_verified)
        self.assertEqual(self.call("code").status_code, 200)

    def test_used_code_is_404(self):
        self.set_code("code")
        self.call("code")
        self.assertEqual(self.call("code").status_code, 404)

    def test_expired_code_is_404(self):
        self.set_code("code", lifetime=timedelta(minutes=-1))
        self.assertEqual(self.call("code").status_code, 404)
        self.assertFalse(self.asset.is_verified)

    def test_unknown_code_is_404(self):
        self.assertEqual(self.call("nonsense").status_code, 404)

    def test_callback_refuses_get(self):
        self.set_code("code")
        response = self.curl.get(reverse("ip_callback"), {"code": "code"})
        self.assertEqual(response.status_code, 405)

    def test_forwarded_headers_are_ignored(self):
        self.set_code("code")
        response = self.call(
            "code",
            ip="9.9.9.9",
            HTTP_X_FORWARDED_FOR="8.8.8.8",
            HTTP_CF_CONNECTING_IP="8.8.8.8",
        )
        self.assertEqual(response.status_code, 403)

    def test_ip_verification_expires_but_domain_does_not(self):
        self.asset.verified_at = timezone.now() - timedelta(days=29)
        self.assertTrue(self.asset.is_verified)
        self.asset.verified_at = timezone.now() - timedelta(days=31)
        self.assertFalse(self.asset.is_verified)
        self.asset.kind = Asset.Kind.DOMAIN
        self.assertTrue(self.asset.is_verified)

    def test_future_verified_at_does_not_count(self):
        self.asset.verified_at = timezone.now() + timedelta(days=1)
        self.assertFalse(self.asset.is_verified)
        self.asset.kind = Asset.Kind.DOMAIN
        self.assertFalse(self.asset.is_verified)

    def test_code_on_a_domain_is_404(self):
        self.asset.kind = Asset.Kind.DOMAIN
        self.set_code("code")
        self.assertEqual(self.call("code").status_code, 404)

    def test_missing_code_is_404(self):
        response = self.curl.post(reverse("ip_callback"), REMOTE_ADDR="8.8.8.8")
        self.assertEqual(response.status_code, 404)

    def call_while(self, action):
        """Use the code while action() happens in the middle of the request."""
        self.set_code("code")

        def act_then_return_ip(request):
            action()
            return "8.8.8.8"

        with patch("exposure.views.client_ip", act_then_return_ip):
            return self.curl.post(reverse("ip_callback"), {"code": "code"})

    def test_code_replaced_during_the_callback_is_404(self):
        response = self.call_while(lambda: self.set_code("new"))
        self.assertEqual(response.status_code, 404)
        self.asset.refresh_from_db()
        self.assertFalse(self.asset.is_verified)
        self.assertEqual(self.asset.callback_hash, hash_code("new"))

    def test_asset_deleted_during_the_callback_is_404(self):
        response = self.call_while(Asset.objects.all().delete)
        self.assertEqual(response.status_code, 404)

    def edit_while(self, action):
        """Save an edit while action() happens in the middle of the request."""
        real_is_valid = AssetEditForm.is_valid

        def check_then_act(form):
            valid = real_is_valid(form)
            action()
            return valid

        with patch.object(AssetEditForm, "is_valid", check_then_act):
            self.client.post(
                reverse("asset_edit", args=[self.asset.pk]), {"label": "x"}
            )

    def test_edit_does_not_undo_a_verification(self):
        self.set_code("code")
        self.edit_while(lambda: self.call("code"))
        self.asset.refresh_from_db()
        self.assertEqual(self.asset.label, "x")
        self.assertTrue(self.asset.is_verified)
        self.assertEqual(self.call("code").status_code, 404)

    def test_edit_does_not_bring_back_a_deleted_asset(self):
        self.edit_while(Asset.objects.all().delete)
        self.assertFalse(Asset.objects.exists())


def fake_get(*args, **kwargs):
    """Replace httpx.get with a made-up response, so tests never use the network."""
    return patch("exposure.clients.httpx.get", return_value=httpx.Response(*args, **kwargs))


class InternetDbTests(TestCase):
    answer = {
        "ip": "8.8.8.8",
        "ports": [53, 443],
        "cpes": ["cpe:/a:openbsd:openssh"],
        "hostnames": ["dns.google"],
        "tags": [],
        "vulns": ["CVE-2024-6387"],
    }

    def test_normal_answer(self):
        with fake_get(200, json=self.answer) as get:
            data = fetch_internetdb("8.8.8.8")
        self.assertEqual(get.call_args.args, ("https://internetdb.shodan.io/8.8.8.8",))
        self.assertIn("timeout", get.call_args.kwargs)
        self.assertEqual(data["ports"], [53, 443])
        self.assertEqual(data["cpes"], ["cpe:/a:openbsd:openssh"])
        self.assertEqual(data["vulns"], ["CVE-2024-6387"])

    def test_404_means_nothing_known(self):
        with fake_get(404, json={"detail": "No information available"}):
            self.assertIsNone(fetch_internetdb("8.8.8.8"))

    def test_network_problem_is_an_error(self):
        for problem in (httpx.ReadTimeout("slow"), httpx.ConnectError("down")):
            with patch("exposure.clients.httpx.get", side_effect=problem):
                with self.assertRaises(ClientError):
                    fetch_internetdb("8.8.8.8")

    def test_bad_answers_are_errors(self):
        bad_answers = [
            {"status_code": 500},
            {"status_code": 302},
            {"status_code": 200, "text": "not json"},
            {"status_code": 200, "json": []},
            {"status_code": 200, "json": {"detail": "hello"}},
            {"status_code": 200, "json": {**self.answer, "ports": ["443"]}},
            {"status_code": 200, "json": {**self.answer, "vulns": None}},
            {"status_code": 200, "json": {**self.answer, "cpes": [1]}},
            {"status_code": 200, "json": {**self.answer, "ip": "9.9.9.9"}},
            {"status_code": 200, "json": {**self.answer, "ports": [0]}},
            {"status_code": 200, "json": {**self.answer, "ports": [65536]}},
            {"status_code": 200, "json": {**self.answer, "cpes": [""]}},
            # json.dumps writes the bad character as an escape, as a server could
            {"status_code": 200, "text": json.dumps({**self.answer, "vulns": ["\ud800"]})},
        ]
        for bad in bad_answers:
            with self.subTest(bad), fake_get(**bad):
                with self.assertRaises(ClientError):
                    fetch_internetdb("8.8.8.8")


class KevTests(TestCase):
    def entry(self, cve_id, **changes):
        entry = {
            "cveID": cve_id,
            "vulnerabilityName": "Example Vulnerability",
            "dateAdded": "2026-11-30",
            "dueDate": "2026-12-14",
        }
        return {**entry, **changes}

    def update(self, *entries):
        with fake_get(200, json={"vulnerabilities": list(entries)}):
            call_command("update_kev", stdout=StringIO())

    def test_fetch_reads_the_fields(self):
        with fake_get(200, json={"vulnerabilities": [self.entry("CVE-2026-1")]}):
            entries = fetch_kev()
        self.assertEqual(entries[0]["cve_id"], "CVE-2026-1")
        self.assertEqual(entries[0]["due_date"], date(2026, 12, 14))

    def test_bad_lists_are_errors(self):
        bad_lists = [
            {},
            {"vulnerabilities": []},
            {"vulnerabilities": None},
            {"vulnerabilities": [{"cveID": "CVE-2026-1"}]},
            {"vulnerabilities": [self.entry("CVE-2026-1", dueDate="soon")]},
            {"vulnerabilities": [self.entry(None)]},
        ]
        for bad in bad_lists:
            with self.subTest(bad), fake_get(200, json=bad):
                with self.assertRaises(ClientError):
                    fetch_kev()

    def test_update_saves_the_list(self):
        self.update(self.entry("CVE-2026-1"))
        cve = CVE.objects.get(cve_id="CVE-2026-1")
        self.assertTrue(cve.in_kev)
        self.assertEqual(cve.name, "Example Vulnerability")
        self.assertEqual(cve.date_added, date(2026, 11, 30))
        self.assertEqual(cve.due_date, date(2026, 12, 14))

    def test_updating_twice_changes_rows_instead_of_adding(self):
        self.update(self.entry("CVE-2026-1"))
        self.update(self.entry("CVE-2026-1", vulnerabilityName="New name"))
        self.assertEqual(CVE.objects.get().name, "New name")

    def test_cve_that_left_the_list_loses_its_flag(self):
        self.update(self.entry("CVE-2026-1"), self.entry("CVE-2026-2"))
        self.update(self.entry("CVE-2026-2"))
        self.assertFalse(CVE.objects.get(cve_id="CVE-2026-1").in_kev)
        self.assertTrue(CVE.objects.get(cve_id="CVE-2026-2").in_kev)

    def test_failed_download_keeps_the_old_data(self):
        self.update(self.entry("CVE-2026-1"))
        with self.assertRaises(CommandError):
            self.update()
        self.assertTrue(CVE.objects.get().in_kev)

    def test_error_part_way_keeps_the_old_data(self):
        self.update(self.entry("CVE-2026-1"))
        with patch.object(CVE.objects, "update_or_create", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.update(self.entry("CVE-2026-2"))
        self.assertTrue(CVE.objects.get().in_kev)


class CheckTests(TestCase):
    answer = {
        "ports": [80, 443, 443],
        "cpes": ["cpe:/a:openbsd:openssh"],
        "vulns": ["CVE-2024-6387"],
    }

    def setUp(self):
        self.user = User.objects.create_user("gage")
        self.asset = Asset.objects.create(
            owner=self.user,
            kind=Asset.Kind.IP,
            value="8.8.8.8",
            verified_at=timezone.now(),
        )
        self.url = reverse("asset_check", args=[self.asset.pk])
        self.client.force_login(self.user)
        # No test may reach the network: every lookup is replaced
        fetch = patch("exposure.checks.fetch_internetdb", return_value=self.answer)
        resolve = patch("exposure.checks.dns.resolver.resolve")
        self.fetch = fetch.start()
        self.resolve = resolve.start()
        self.addCleanup(fetch.stop)
        self.addCleanup(resolve.stop)

    def make_domain(self, *addresses):
        self.asset.kind = Asset.Kind.DOMAIN
        self.asset.value = "example.com"
        self.asset.save()
        self.resolve.return_value = [SimpleNamespace(address=a) for a in addresses]

    def assert_refused(self):
        with self.assertRaises(CheckError):
            check_asset(self.asset)
        self.assertFalse(Snapshot.objects.exists())

    def test_check_saves_a_snapshot_without_duplicates(self):
        snapshot, created = check_asset(self.asset)
        self.assertTrue(created)
        found = set(snapshot.findings.values_list("ip", "kind", "value"))
        self.assertEqual(
            found,
            {
                ("8.8.8.8", "port", "80"),
                ("8.8.8.8", "port", "443"),
                ("8.8.8.8", "software", "cpe:/a:openbsd:openssh"),
                ("8.8.8.8", "cve", "CVE-2024-6387"),
            },
        )
        self.assertEqual(snapshot.findings.count(), 4)

    def test_unverified_asset_is_refused_before_any_lookup(self):
        for value in ("8.8.8.8", "example.com"):
            self.asset.verified_at = None
            self.asset.kind = Asset.Kind.IP
            if value == "example.com":
                self.make_domain("8.8.8.8")
            self.assert_refused()
        self.fetch.assert_not_called()
        self.resolve.assert_not_called()

    def test_expired_ip_verification_is_refused(self):
        self.asset.verified_at = timezone.now() - timedelta(days=31)
        self.assert_refused()
        self.fetch.assert_not_called()

    def test_unverified_asset_cannot_reuse_a_snapshot(self):
        check_asset(self.asset)
        self.asset.verified_at = None
        with self.assertRaises(CheckError):
            check_asset(self.asset)

    def test_domain_checks_every_address(self):
        self.make_domain("8.8.4.4", "8.8.8.8")
        snapshot, created = check_asset(self.asset)
        ips = set(snapshot.findings.values_list("ip", flat=True))
        self.assertEqual(ips, {"8.8.4.4", "8.8.8.8"})

    def test_one_address_that_is_not_public_refuses_the_check(self):
        for address in (
            "192.168.1.5",
            "127.0.0.1",
            "169.254.1.1",
            "224.0.0.1",
            "192.88.99.1",
        ):
            with self.subTest(address):
                self.make_domain("8.8.8.8", address)
                self.assert_refused()
        self.fetch.assert_not_called()

    def test_ip_value_that_skipped_the_form_is_refused(self):
        for value in ("10.0.0.1", "not an ip", "2001:4860:4860::8888"):
            with self.subTest(value):
                self.asset.value = value
                self.assert_refused()
        self.fetch.assert_not_called()

    def test_too_many_addresses_are_refused(self):
        self.make_domain(*[f"8.8.8.{n}" for n in range(MAX_ADDRESSES + 1)])
        self.assert_refused()
        self.fetch.assert_not_called()

    def test_dns_problems_are_refused(self):
        self.make_domain()
        problems = (
            dns.resolver.NXDOMAIN(),
            dns.resolver.NoAnswer(response=dns.message.make_query("example.com", "A")),
            dns.exception.Timeout(),
        )
        for problem in problems:
            with self.subTest(problem):
                self.resolve.side_effect = problem
                self.assert_refused()

    def test_one_failed_lookup_saves_nothing(self):
        self.make_domain("8.8.4.4", "8.8.8.8")
        self.fetch.side_effect = [self.answer, ClientError("down")]
        self.assert_refused()

    def test_nothing_known_saves_an_empty_snapshot(self):
        self.fetch.return_value = None
        snapshot, created = check_asset(self.asset)
        self.assertTrue(created)
        self.assertEqual(snapshot.findings.count(), 0)

    def test_asset_deleted_during_the_check(self):
        def delete_then_answer(ip):
            Asset.objects.all().delete()
            return self.answer

        self.fetch.side_effect = delete_then_answer
        self.assert_refused()

    def test_recent_snapshot_is_reused_until_it_is_an_hour_old(self):
        first, created = check_asset(self.asset)
        again, created = check_asset(self.asset)
        self.assertFalse(created)
        self.assertEqual(again, first)
        Snapshot.objects.update(
            taken_at=timezone.now() - REUSE_FOR + timedelta(minutes=1)
        )
        again, created = check_asset(self.asset)
        self.assertFalse(created)
        self.assertEqual(self.fetch.call_count, 1)

        Snapshot.objects.update(taken_at=timezone.now() - REUSE_FOR)
        newer, created = check_asset(self.asset)
        self.assertTrue(created)
        self.assertEqual(Snapshot.objects.count(), 2)

    def test_page_checks_and_shows_the_result(self):
        response = self.client.post(self.url, follow=True)
        self.assertContains(response, "Checked 8.8.8.8.")
        self.assertContains(response, "CVE-2024-6387")
        response = self.client.post(self.url, follow=True)
        self.assertContains(response, "Already checked in the last hour.")

    def test_page_refuses_an_unverified_asset(self):
        Asset.objects.update(verified_at=None)
        response = self.client.post(self.url, follow=True)
        self.assertContains(response, "Verify that you control this asset first.")
        self.assertNotContains(response, f'action="{self.url}"')
        self.assertContains(
            response,
            '<button type="button" class="btn btn-primary" disabled>Check now</button>',
            html=True,
        )
        self.assertFalse(Snapshot.objects.exists())

    def test_page_refuses_get_other_users_and_logged_out(self):
        self.assertEqual(self.client.get(self.url).status_code, 405)
        self.client.force_login(User.objects.create_user("other"))
        self.assertEqual(self.client.post(self.url).status_code, 404)
        self.client.logout()
        response = self.client.post(self.url)
        self.assertRedirects(response, f"{reverse('login')}?next={self.url}")
        self.fetch.assert_not_called()

    def test_asset_changed_during_the_check(self):
        other = User.objects.create_user("other")
        changes = (
            {"verified_at": None},
            {"verified_at": timezone.now() - timedelta(days=31)},
            {"owner": other},
            {"kind": Asset.Kind.DOMAIN},
            {"value": "1.1.1.1"},
        )
        for change in changes:
            with self.subTest(change):

                def change_then_answer(ip):
                    Asset.objects.update(**change)
                    return self.answer

                self.fetch.side_effect = change_then_answer
                self.assert_refused()
                self.asset.save()  # put the original values back

    def test_database_problem_is_a_check_error(self):
        for problem in (OperationalError("locked"), IntegrityError("gone")):
            with self.subTest(problem):
                with patch.object(Finding.objects, "bulk_create", side_effect=problem):
                    with self.assertLogs("exposure.checks", "ERROR"):
                        self.assert_refused()

    def test_admin_cannot_change_what_was_verified(self):
        admin = User.objects.create_superuser("admin")
        self.client.force_login(admin)
        response = self.client.post(
            reverse("admin:exposure_asset_change", args=[self.asset.pk]),
            {
                "owner": admin.pk,
                "kind": "domain",
                "value": "1.1.1.1",
                "label": "changed",
                "verified_at_0": "2026-12-01",
                "verified_at_1": "12:00:00",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.asset.refresh_from_db()
        self.assertEqual(self.asset.label, "changed")
        self.assertEqual(self.asset.verified_at.date(), date(2026, 12, 1))
        self.assertEqual(self.asset.owner, self.user)
        self.assertEqual(self.asset.kind, Asset.Kind.IP)
        self.assertEqual(self.asset.value, "8.8.8.8")


class ChangeTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("gage")
        self.asset = Asset.objects.create(
            owner=self.user, kind=Asset.Kind.IP, value="8.8.8.8"
        )
        self.url = reverse("asset_detail", args=[self.asset.pk])
        self.client.force_login(self.user)

    def add_check(self, days_ago, *findings):
        """Save a check. Each finding is (ip, kind, value)."""
        snapshot = Snapshot.objects.create(asset=self.asset)
        for ip, kind, value in findings:
            snapshot.findings.create(ip=ip, kind=kind, value=value)
        # taken_at is filled in automatically, so change it afterwards
        Snapshot.objects.filter(pk=snapshot.pk).update(
            taken_at=timezone.now() - timedelta(days=days_ago)
        )
        snapshot.refresh_from_db()
        return snapshot

    def test_compare_finds_new_and_gone(self):
        older = self.add_check(2, ("8.8.8.8", "port", "80"), ("8.8.8.8", "port", "443"))
        newer = self.add_check(1, ("8.8.8.8", "port", "443"), ("8.8.8.8", "port", "22"))
        changes = compare(older, newer)
        self.assertEqual(changes["new"], [("8.8.8.8", "port", "22")])
        self.assertEqual(changes["gone"], [("8.8.8.8", "port", "80")])

    def test_same_findings_are_no_change(self):
        older = self.add_check(2, ("8.8.8.8", "port", "80"))
        newer = self.add_check(1, ("8.8.8.8", "port", "80"))
        changes = compare(older, newer)
        self.assertEqual((changes["new"], changes["gone"]), ([], []))

    def test_same_port_on_another_address_is_a_change(self):
        older = self.add_check(2, ("8.8.8.8", "port", "80"))
        newer = self.add_check(1, ("8.8.4.4", "port", "80"))
        changes = compare(older, newer)
        self.assertEqual(changes["new"], [("8.8.4.4", "port", "80")])
        self.assertEqual(changes["gone"], [("8.8.8.8", "port", "80")])

    def test_check_with_no_findings_means_everything_is_gone(self):
        older = self.add_check(2, ("8.8.8.8", "port", "80"))
        changes = compare(older, self.add_check(1))
        self.assertEqual(changes["gone"], [("8.8.8.8", "port", "80")])

    def test_ports_sort_by_number(self):
        snapshot = self.add_check(
            1, ("8.8.8.8", "port", "443"), ("8.8.8.8", "port", "80")
        )
        ports = [value for ip, kind, value in sorted(finding_set(snapshot), key=sort_key)]
        self.assertEqual(ports, ["80", "443"])

    def test_port_that_is_not_a_number_does_not_crash_the_page(self):
        self.add_check(1, ("8.8.8.8", "port", "80"), ("8.8.8.8", "port", "http"))
        self.assertContains(self.client.get(self.url), "http")

    def test_latest_changes_uses_the_last_two_checks(self):
        self.assertIsNone(latest_changes(self.asset))
        self.add_check(3, ("8.8.8.8", "port", "21"))
        self.assertIsNone(latest_changes(self.asset))
        middle = self.add_check(2)
        newest = self.add_check(1)
        changes = latest_changes(self.asset)
        self.assertEqual((changes["older"], changes["newer"]), (middle, newest))

    def test_changes_since_picks_the_last_check_before_the_date(self):
        self.add_check(20)
        before = self.add_check(8)
        self.add_check(3)
        newest = self.add_check(1)
        changes = changes_since(self.asset, timezone.now() - timedelta(days=7))
        self.assertEqual((changes["older"], changes["newer"]), (before, newest))

    def test_changes_since_falls_back_to_the_earliest_check(self):
        earliest = self.add_check(3)
        self.add_check(2)
        self.add_check(1)
        changes = changes_since(self.asset, timezone.now() - timedelta(days=7))
        self.assertEqual(changes["older"], earliest)

    def test_changes_since_with_nothing_to_compare(self):
        week_ago = timezone.now() - timedelta(days=7)
        self.assertIsNone(changes_since(self.asset, week_ago))
        self.add_check(9)
        self.assertIsNone(changes_since(self.asset, week_ago))
        self.add_check(8)  # both checks are older than a week
        self.assertIsNone(changes_since(self.asset, week_ago))

    def test_checks_of_other_assets_are_ignored(self):
        other = Asset.objects.create(
            owner=self.user, kind=Asset.Kind.IP, value="1.1.1.1"
        )
        Snapshot.objects.create(asset=other)
        self.add_check(1)
        self.assertIsNone(latest_changes(self.asset))

    def test_exploited_cves_needs_kev_and_the_finding(self):
        CVE.objects.create(cve_id="CVE-2026-1", in_kev=True)
        CVE.objects.create(cve_id="CVE-2026-2", in_kev=False)
        CVE.objects.create(cve_id="CVE-2026-3", in_kev=True)  # not found here
        snapshot = self.add_check(
            1,
            ("8.8.8.8", "cve", "CVE-2026-1"),
            ("8.8.8.8", "cve", "CVE-2026-2"),
            ("8.8.8.8", "software", "CVE-2026-3"),
        )
        ids = [cve.cve_id for cve in exploited_cves(snapshot)]
        self.assertEqual(ids, ["CVE-2026-1"])

    def test_page_shows_changes_and_exploited_cves(self):
        CVE.objects.create(cve_id="CVE-2026-1", in_kev=True, name="Example Bug")
        self.add_check(2, ("8.8.8.8", "port", "80"))
        self.add_check(1, ("8.8.8.8", "cve", "CVE-2026-1"))
        response = self.client.get(self.url)
        self.assertContains(response, "Actively exploited")
        self.assertContains(response, "Example Bug")
        self.assertContains(response, "8.8.8.8: CVE CVE-2026-1")
        self.assertContains(response, "8.8.8.8: Open port 80")
        self.assertContains(response, "table-danger", count=1)

    def test_page_for_a_first_check(self):
        self.add_check(1, ("8.8.8.8", "port", "80"))
        response = self.client.get(self.url)
        self.assertContains(response, "There is nothing to compare yet.")
        self.assertNotContains(response, "Actively exploited")

    def test_page_lists_the_ten_newest_checks_newest_first(self):
        # Oldest first, like real checks, so the order can't come from the id
        for days in range(11, -1, -1):
            self.add_check(days, *[("8.8.8.8", "port", "80")] * (days == 0))
        response = self.client.get(self.url)
        rows = response.context["history"]
        dates = [row["snapshot"].taken_at for row in rows]
        self.assertEqual(len(rows), 10)
        self.assertEqual(dates, sorted(dates, reverse=True))
        self.assertEqual(dates[0], self.asset.snapshots.first().taken_at)
        self.assertEqual(rows[0]["snapshot"].total, 1)
        self.assertEqual([row["rating"] for row in rows[:2]], ["Low", "None seen"])

    def test_page_is_404_for_other_users(self):
        self.add_check(1)
        self.client.force_login(User.objects.create_user("other"))
        self.assertEqual(self.client.get(self.url).status_code, 404)


class RatingTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("gage")
        self.client.force_login(self.user)
        CVE.objects.create(cve_id="CVE-2026-1", in_kev=True)
        CVE.objects.create(cve_id="CVE-2026-2", in_kev=False)

    def add_asset(self, value, *findings, owner=None):
        """Save an asset with one check. Each finding is (kind, value)."""
        asset = Asset.objects.create(
            owner=owner or self.user, kind=Asset.Kind.IP, value=value
        )
        snapshot = Snapshot.objects.create(asset=asset)
        for kind, found in findings:
            snapshot.findings.create(ip=value, kind=kind, value=found)
        return asset

    def rating(self, *findings):
        asset = self.add_asset("8.8.8.8", *findings)
        return rate(asset.snapshots.first())[0]

    def reason(self, *findings):
        asset = self.add_asset("8.8.8.8", *findings)
        return rate(asset.snapshots.first())[1]

    def test_not_checked(self):
        self.assertEqual(rate(None), ("Not checked", "No check yet"))

    def test_none_seen(self):
        self.assertEqual(self.rating(), "None seen")

    def test_open_port_is_low(self):
        self.assertEqual(self.rating(("port", "443")), "Low")

    def test_software_is_low(self):
        self.assertEqual(self.rating(("software", "cpe:/a:x:y")), "Low")

    def test_cve_outside_kev_is_high(self):
        self.assertEqual(self.rating(("port", "443"), ("cve", "CVE-2026-2")), "High")

    def test_cve_not_in_the_table_is_high(self):
        self.assertEqual(self.rating(("cve", "CVE-2026-9")), "High")

    def test_exploited_cve_is_critical(self):
        found = (("cve", "CVE-2026-1"), ("cve", "CVE-2026-2"))
        self.assertEqual(self.rating(*found), "Critical")

    def test_overview_is_riskiest_first_then_by_name(self):
        Asset.objects.create(owner=self.user, kind=Asset.Kind.IP, value="1.1.1.1")
        self.add_asset("1.1.1.2")
        self.add_asset("1.1.1.4", ("port", "80"))
        self.add_asset("1.1.1.3", ("port", "80"))
        self.add_asset("8.8.4.4", ("cve", "CVE-2026-2"))
        self.add_asset("1.0.0.1", ("port", "23"))
        self.add_asset("9.9.9.9", ("cve", "CVE-2026-1"))
        response = self.client.get(reverse("asset_list"))
        shown = [(row["asset"].value, row["rating"]) for row in response.context["rows"]]
        self.assertEqual(
            shown,
            [
                ("9.9.9.9", "Critical"),
                ("8.8.4.4", "High"),
                ("1.0.0.1", "Medium"),
                ("1.1.1.3", "Low"),
                ("1.1.1.4", "Low"),
                ("1.1.1.2", "None seen"),
                ("1.1.1.1", "Not checked"),
            ],
        )

    def test_overview_shows_the_last_check_and_changes(self):
        asset = Asset.objects.create(
            owner=self.user, kind=Asset.Kind.IP, value="1.1.1.1"
        )
        url = reverse("asset_list")
        self.assertContains(self.client.get(url), "Never")
        Snapshot.objects.create(asset=asset)
        self.assertContains(self.client.get(url), "Nothing to compare")
        newer = Snapshot.objects.create(asset=asset)
        newer.findings.create(ip="1.1.1.1", kind="port", value="22")
        response = self.client.get(url)
        self.assertEqual(response.context["rows"][0]["change_count"], 1)
        self.assertNotContains(response, "Nothing to compare")

    def test_overview_hides_other_users_assets(self):
        other = User.objects.create_user("other")
        self.add_asset("9.9.9.9", ("cve", "CVE-2026-1"), owner=other)
        response = self.client.get(reverse("asset_list"))
        self.assertEqual(response.context["rows"], [])
        self.assertNotContains(response, "9.9.9.9")

    def test_asset_page_shows_the_rating(self):
        asset = self.add_asset("8.8.8.8", ("cve", "CVE-2026-1"))
        response = self.client.get(reverse("asset_detail", args=[asset.pk]))
        self.assertContains(response, "Critical")
        self.assertContains(response, "Actively exploited: CVE-2026-1")

    def test_risky_port_is_medium(self):
        self.assertEqual(self.rating(("port", "443"), ("port", "3389")), "Medium")

    def test_cve_beats_a_risky_port(self):
        self.assertEqual(self.rating(("port", "23"), ("cve", "CVE-2026-2")), "High")

    def test_software_named_like_a_risky_port_is_low(self):
        self.assertEqual(self.rating(("software", "3389")), "Low")

    def test_critical_reason_lists_three_cves(self):
        found = [("cve", "CVE-2026-1")]
        for number in (3, 4, 5, 6):
            CVE.objects.create(cve_id=f"CVE-2026-{number}", in_kev=True)
            found.append(("cve", f"CVE-2026-{number}"))
        self.assertEqual(
            self.reason(*found),
            "Actively exploited: CVE-2026-1, CVE-2026-3, CVE-2026-4 and 2 more",
        )

    def test_high_reason_counts_each_cve_once(self):
        asset = self.add_asset("8.8.8.8", ("cve", "CVE-2026-2"))
        snapshot = asset.snapshots.first()
        snapshot.findings.create(ip="8.8.4.4", kind="cve", value="CVE-2026-2")
        self.assertEqual(
            rate(snapshot)[1], "CVEs reported: 1, none known to be exploited"
        )

    def test_medium_reason_names_ports_in_number_order(self):
        self.assertEqual(
            self.reason(("port", "1433"), ("port", "389"), ("port", "80")),
            "Risky ports open: 389 (LDAP), 1433 (Microsoft SQL Server)",
        )

    def test_low_and_none_seen_reasons(self):
        low = self.reason(("port", "80"))
        self.assertEqual(low, "Open ports or software, no CVEs reported")
        asset = self.add_asset("8.8.4.4")
        self.assertEqual(rate(asset.snapshots.first())[1], "Nothing is known")

    def test_overview_shows_the_reason(self):
        self.add_asset("8.8.8.8", ("port", "23"))
        response = self.client.get(reverse("asset_list"))
        self.assertContains(response, "Risky ports open: 23 (Telnet)")


class PortTests(TestCase):
    def test_common_ports_have_names(self):
        for port, name in (("22", "SSH"), ("80", "HTTP"), ("443", "HTTPS")):
            self.assertEqual(service_name(port), name)

    def test_other_values_have_no_name(self):
        for value in ("41234", "http", "", "-22"):
            with self.subTest(value):
                self.assertEqual(service_name(value), "")

    def test_risky_ports(self):
        for value in ("23", "445", "3389", "6379"):
            self.assertTrue(is_risky(value))
        for value in ("22", "21", "443", "41234", "http", ""):
            self.assertFalse(is_risky(value))

    def test_every_risky_port_has_a_name(self):
        self.assertEqual(RISKY_PORTS - set(SERVICES), set())

    def test_page_names_ports_only(self):
        user = User.objects.create_user("gage")
        self.client.force_login(user)
        asset = Asset.objects.create(owner=user, kind=Asset.Kind.IP, value="8.8.8.8")
        older = Snapshot.objects.create(asset=asset)
        older.findings.create(ip="8.8.8.8", kind="port", value="23")
        newer = Snapshot.objects.create(asset=asset)
        for kind, value in (
            ("port", "22"),
            ("port", "41234"),
            ("software", "443"),  # a number, but not a port
            ("cve", "CVE-2026-1"),
        ):
            newer.findings.create(ip="8.8.8.8", kind=kind, value=value)
        response = self.client.get(reverse("asset_detail", args=[asset.pk]))
        services = {row["value"]: row["service"] for row in response.context["findings"]}
        self.assertEqual(
            services, {"22": "SSH", "41234": "Unknown", "443": "", "CVE-2026-1": ""}
        )
        self.assertContains(response, "Open port 22 (SSH)")
        self.assertContains(response, "Open port 23 (Telnet)")
        ports = response.context["groups"][0]["ports"]
        self.assertEqual([(p["value"], p["service"]) for p in ports], [("22", "SSH"), ("41234", "Unknown")])
        self.assertContains(response, '<span class="data">22</span><span class="text-body-secondary">SSH</span>')
        self.assertEqual(response.context["groups"][0]["software"][0]["value"], "443")


class ApiTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("gage")
        self.other = User.objects.create_user("other")
        self.token = Token.objects.create(user=self.user).key
        self.client = Client(headers={"authorization": f"Token {self.token}"})
        self.asset = self.add_asset(self.user, "8.8.8.8")
        self.theirs = self.add_asset(self.other, "9.9.9.9")

    def add_asset(self, owner, value):
        return Asset.objects.create(
            owner=owner, kind=Asset.Kind.IP, value=value, verified_at=timezone.now()
        )

    def add_check(self, asset, days_ago, *findings):
        snapshot = Snapshot.objects.create(asset=asset)
        for kind, value in findings:
            snapshot.findings.create(ip=asset.value, kind=kind, value=value)
        Snapshot.objects.filter(pk=snapshot.pk).update(
            taken_at=timezone.now() - timedelta(days=days_ago)
        )
        return snapshot

    def url(self, name, asset=None):
        return reverse(name, args=[asset.pk] if asset else [])

    def put(self, asset, data):
        return self.client.put(
            self.url("api_asset_detail", asset), data, content_type="application/json"
        )

    def test_every_endpoint_needs_a_token(self):
        for client in (Client(), Client(headers={"authorization": "Token wrong"})):
            for name in ("api_asset_list", "api_findings"):
                self.assertEqual(client.get(self.url(name)).status_code, 401)
            for name in ("api_asset_detail", "api_snapshots", "api_changes"):
                url = self.url(name, self.asset)
                self.assertEqual(client.get(url).status_code, 401)
            url = self.url("api_check", self.asset)
            self.assertEqual(client.post(url).status_code, 401)

    def test_website_login_is_not_accepted(self):
        browser = Client()
        browser.force_login(self.user)
        self.assertEqual(browser.get(self.url("api_asset_list")).status_code, 401)

    def test_deleted_token_stops_working(self):
        Token.objects.all().delete()
        self.assertEqual(self.client.get(self.url("api_asset_list")).status_code, 401)

    def test_other_users_assets_are_404(self):
        detail = self.url("api_asset_detail", self.theirs)
        self.assertEqual(self.client.get(detail).status_code, 404)
        self.assertEqual(self.put(self.theirs, {"label": "x"}).status_code, 404)
        self.assertEqual(self.client.delete(detail).status_code, 404)
        for name in ("api_snapshots", "api_changes"):
            response = self.client.get(self.url(name, self.theirs))
            self.assertEqual(response.status_code, 404)
        response = self.client.post(self.url("api_check", self.theirs))
        self.assertEqual(response.status_code, 404)
        self.assertTrue(Asset.objects.filter(pk=self.theirs.pk).exists())

    def test_lists_hold_only_your_own(self):
        self.add_check(self.asset, 1, ("port", "22"))
        self.add_check(self.theirs, 1, ("port", "23"))
        assets = self.client.get(self.url("api_asset_list")).json()
        self.assertEqual([asset["value"] for asset in assets], ["8.8.8.8"])
        findings = self.client.get(self.url("api_findings")).json()
        self.assertEqual([finding["value"] for finding in findings], ["22"])

    def test_list_shows_the_rating(self):
        self.add_check(self.asset, 1, ("port", "23"))
        asset = self.client.get(self.url("api_asset_list")).json()[0]
        self.assertEqual(asset["rating"], "Medium")
        self.assertEqual(asset["reason"], "Risky ports open: 23 (Telnet)")
        self.assertTrue(asset["verified"])
        self.assertNotIn("verify_token", asset)

    def test_create_uses_the_form_rules(self):
        url = self.url("api_asset_list")
        response = self.client.post(url, {"value": "Example.com"})
        self.assertEqual(response.status_code, 201)
        asset = Asset.objects.get(value="example.com")
        self.assertEqual((asset.owner, asset.is_verified), (self.user, False))
        for value in ("10.0.0.1", "example.com", ""):
            with self.subTest(value):
                response = self.client.post(url, {"value": value})
                self.assertEqual(response.status_code, 400)
                self.assertIn("value", response.json()["errors"])

    def test_create_cannot_set_owner_or_verification(self):
        self.client.post(
            self.url("api_asset_list"),
            {
                "value": "example.com",
                "owner": self.other.pk,
                "verified_at": "2026-12-02",
                "kind": "ip",
            },
        )
        asset = Asset.objects.get(value="example.com")
        self.assertEqual((asset.owner, asset.kind), (self.user, "domain"))
        self.assertFalse(asset.is_verified)

    def test_body_that_is_not_an_object_is_400(self):
        for method in (self.client.post, self.client.put):
            name = "api_asset_list" if method == self.client.post else "api_asset_detail"
            url = self.url(name, None if method == self.client.post else self.asset)
            response = method(url, "[1]", content_type="application/json")
            self.assertEqual(response.status_code, 400)

    def test_values_must_be_text(self):
        for value in (5, True, None, ["x"], {"a": "b"}):
            with self.subTest(value):
                data = {"value": "example.com", "label": value}
                response = self.client.post(
                    self.url("api_asset_list"), data, content_type="application/json"
                )
                self.assertEqual(response.status_code, 400)
                self.assertEqual(self.put(self.asset, data).status_code, 400)
        self.assertFalse(Asset.objects.filter(value="example.com").exists())

    def test_deeply_nested_json_is_400(self):
        body = '{"label": ' + "[" * 20000 + "]" * 20000 + "}"
        for method, url in (
            (self.client.post, self.url("api_asset_list")),
            (self.client.put, self.url("api_asset_detail", self.asset)),
        ):
            response = method(url, body, content_type="application/json")
            self.assertEqual(response.status_code, 400)

    def test_broken_unicode_is_400(self):
        for field in ("label", "notes"):
            # json.dumps writes the bad character as an escape
            body = json.dumps({"value": "example.com", field: "\ud800"})
            with self.subTest(field):
                response = self.client.post(
                    self.url("api_asset_list"), body, content_type="application/json"
                )
                self.assertIn(field, response.json()["errors"])
                response = self.put(self.asset, body)
                self.assertIn(field, response.json()["errors"])

    def test_domain_ending_in_two_dots_is_400(self):
        response = self.client.post(
            self.url("api_asset_list"), {"value": "example.org.."}
        )
        self.assertEqual(response.status_code, 400)

    def test_detail_shows_findings_and_services(self):
        self.add_check(self.asset, 1, ("port", "443"), ("port", "22"))
        data = self.client.get(self.url("api_asset_detail", self.asset)).json()
        found = [(f["value"], f["service"]) for f in data["findings"]]
        self.assertEqual(found, [("22", "SSH"), ("443", "HTTPS")])

    def test_put_changes_only_label_and_notes(self):
        response = self.put(
            self.asset,
            {
                "label": "web",
                "notes": "n",
                "value": "1.1.1.1",
                "kind": "domain",
                "owner": str(self.other.pk),
                "verified_at": "",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["label"], "web")
        self.asset.refresh_from_db()
        self.assertEqual((self.asset.label, self.asset.notes), ("web", "n"))
        self.assertEqual((self.asset.value, self.asset.kind), ("8.8.8.8", "ip"))
        self.assertEqual(self.asset.owner, self.user)
        self.assertTrue(self.asset.is_verified)

    def test_delete(self):
        response = self.client.delete(self.url("api_asset_detail", self.asset))
        self.assertEqual(response.status_code, 204)
        self.assertFalse(Asset.objects.filter(pk=self.asset.pk).exists())

    def test_snapshots(self):
        self.add_check(self.asset, 2)
        newest = self.add_check(self.asset, 1)
        data = self.client.get(self.url("api_snapshots", self.asset)).json()
        self.assertEqual(len(data), 2)
        self.assertEqual(data[0]["id"], newest.pk)

    def test_changes(self):
        url = self.url("api_changes", self.asset)
        self.assertFalse(self.client.get(url).json()["compared"])
        self.add_check(self.asset, 8, ("port", "80"))
        self.add_check(self.asset, 1, ("port", "22"))
        data = self.client.get(url).json()
        self.assertTrue(data["compared"])
        self.assertEqual([f["value"] for f in data["new"]], ["22"])
        self.assertEqual([f["value"] for f in data["gone"]], ["80"])

    def test_changes_uses_days(self):
        self.add_check(self.asset, 20, ("port", "80"))
        self.add_check(self.asset, 8, ("port", "80"), ("port", "443"))
        self.add_check(self.asset, 1, ("port", "443"))
        url = self.url("api_changes", self.asset)
        week = self.client.get(url, {"days": 7}).json()
        month = self.client.get(url, {"days": 30}).json()
        self.assertEqual([f["value"] for f in week["new"]], [])
        self.assertEqual([f["value"] for f in month["new"]], ["443"])

    def test_bad_days_is_400(self):
        for days in ("0", "-1", "366", "week", "", "1.5"):
            with self.subTest(days):
                response = self.client.get(
                    self.url("api_changes", self.asset), {"days": days}
                )
                self.assertEqual(response.status_code, 400)

    def test_check_saves_a_snapshot(self):
        answer = {"ports": [22], "cpes": [], "vulns": []}
        url = self.url("api_check", self.asset)
        with patch("exposure.checks.fetch_internetdb", return_value=answer):
            response = self.client.post(url)
            again = self.client.post(url)
        self.assertTrue(response.json()["created"])
        self.assertEqual(response.json()["rating"], "Low")
        self.assertFalse(again.json()["created"])
        self.assertEqual(self.asset.snapshots.count(), 1)

    def test_check_refuses_an_unverified_asset(self):
        Asset.objects.update(verified_at=None)
        with patch("exposure.checks.fetch_internetdb") as fetch:
            response = self.client.post(self.url("api_check", self.asset))
        self.assertEqual(response.status_code, 400)
        self.assertIn("Verify", response.json()["error"])
        fetch.assert_not_called()

    def test_check_refuses_get(self):
        response = self.client.get(self.url("api_check", self.asset))
        self.assertEqual(response.status_code, 405)

    def test_findings_can_show_only_exploited_cves(self):
        CVE.objects.create(cve_id="CVE-2026-1", in_kev=True, name="Example Bug")
        self.add_check(
            self.asset, 1, ("port", "22"), ("cve", "CVE-2026-1"), ("cve", "CVE-2026-2")
        )
        url = self.url("api_findings")
        self.assertEqual(len(self.client.get(url).json()), 3)
        found = self.client.get(url, {"kev": "true"}).json()
        self.assertEqual([f["value"] for f in found], ["CVE-2026-1"])
        self.assertEqual(found[0]["kev_name"], "Example Bug")
        self.assertEqual(found[0]["asset"], "8.8.8.8")

    def test_findings_use_only_the_latest_check(self):
        self.add_check(self.asset, 2, ("port", "80"))
        self.add_check(self.asset, 1, ("port", "22"))
        found = self.client.get(self.url("api_findings")).json()
        self.assertEqual([f["value"] for f in found], ["22"])

    def test_docs_list_every_endpoint_without_login(self):
        response = Client().get(reverse("api_docs"))
        for pattern in api_urls.urlpatterns:
            address = str(pattern.pattern).replace("<int:pk>", "&lt;id&gt;")
            if address != "docs/":
                self.assertContains(response, f"/api/{address}<")
        self.assertNotContains(response, self.token)


class SampleDataTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("gage")
        CVE.objects.create(cve_id="CVE-2021-41773", in_kev=True)

    def run_command(self, *args):
        call_command("add_sample_data", *args, stdout=StringIO())

    def sample(self):
        return Asset.objects.get(owner=self.user, value="203.0.113.10")

    def test_sample_is_labelled_and_critical(self):
        self.run_command("gage")
        asset = self.sample()
        self.assertIn("SAMPLE DATA", asset.label)
        self.assertIn("Made-up", asset.notes)
        self.assertFalse(asset.is_verified)
        rating, reason = rate(asset.snapshots.first())
        self.assertEqual(rating, "Critical")
        self.assertEqual(reason, "Actively exploited: CVE-2021-41773")

    def test_changes_over_a_week(self):
        self.run_command("gage")
        week_ago = timezone.now() - timedelta(days=7)
        changes = changes_since(self.sample(), week_ago)
        self.assertLess(changes["older"].taken_at, week_ago)
        self.assertGreater(changes["newer"].taken_at, week_ago)
        self.assertEqual(
            {value for ip, kind, value in changes["new"]},
            {
                "443",
                "3389",
                "cpe:/a:apache:http_server:2.4.49",
                "CVE-2021-44790",
                "CVE-2021-41773",
            },
        )
        self.assertEqual([value for ip, kind, value in changes["gone"]], ["22"])

    def test_check_now_refuses_the_sample(self):
        self.run_command("gage")
        with patch("exposure.checks.fetch_internetdb") as fetch:
            for verified_at in (None, timezone.now()):  # even if an admin verifies it
                Asset.objects.update(verified_at=verified_at)
                Snapshot.objects.update(taken_at=timezone.now() - timedelta(days=1))
                with self.assertRaises(CheckError):
                    check_asset(self.sample())
        fetch.assert_not_called()

    def test_running_twice_replaces_the_sample(self):
        self.run_command("gage")
        self.run_command("gage")
        self.assertEqual(self.sample().snapshots.count(), 2)
        self.assertEqual(Asset.objects.count(), len(SAMPLES))

    def test_remove_deletes_only_the_sample(self):
        other = User.objects.create_user("other")
        self.run_command("gage")
        self.run_command("other")
        Asset.objects.create(owner=self.user, kind=Asset.Kind.IP, value="8.8.8.8")
        self.run_command("gage", "--remove")
        self.assertEqual(
            list(self.user.assets.values_list("value", flat=True)), ["8.8.8.8"]
        )
        self.assertEqual(other.assets.count(), len(SAMPLES))
        self.assertEqual(other.assets.get(value="203.0.113.10").snapshots.count(), 2)

    def test_every_sample_is_labelled_and_reserved(self):
        self.run_command("gage")
        for asset in self.user.assets.all():
            with self.subTest(asset=asset.value):
                self.assertTrue(asset.label.endswith(LABEL))
                if asset.kind == Asset.Kind.DOMAIN:
                    self.assertTrue(asset.value.endswith(".example"))
                ips = {asset.value} if asset.kind == Asset.Kind.IP else set()
                ips |= set(Finding.objects.filter(snapshot__asset=asset).values_list("ip", flat=True))
                documentation = [
                    ipaddress.ip_network(net)
                    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
                ]
                for ip in ips:
                    address = ipaddress.ip_address(ip)
                    self.assertTrue(any(address in net for net in documentation), ip)

    def test_check_now_refuses_a_renamed_sample(self):
        self.run_command("gage")
        shop = self.user.assets.get(value="shop.example")
        self.client.force_login(self.user)
        self.client.post(reverse("asset_edit", args=[shop.pk]), {"label": "Mine", "notes": ""})
        shop.refresh_from_db()
        self.assertEqual(shop.label, "Mine")
        self.assertTrue(shop.is_verified)
        with patch("exposure.checks.dns.resolver.resolve") as resolve, patch(
            "exposure.checks.fetch_internetdb"
        ) as fetch:
            with self.assertRaisesMessage(CheckError, "Sample data is made up"):
                check_asset(shop)
        resolve.assert_not_called()
        fetch.assert_not_called()

    def test_a_sample_label_on_a_real_address_changes_nothing(self):
        real = [
            Asset.objects.create(owner=self.user, kind=Asset.Kind.IP, value="8.8.8.8", label=f"Mine {LABEL}"),
            Asset.objects.create(owner=self.user, kind=Asset.Kind.IP, value="1.1.1.1", label="lab: sample data (made up)"),
        ]
        Snapshot.objects.create(asset=real[0])
        self.run_command("gage")
        self.run_command("gage", "--remove")
        self.assertEqual(set(self.user.assets.values_list("value", flat=True)), {"8.8.8.8", "1.1.1.1"})
        self.assertEqual(real[0].snapshots.count(), 1)
        self.assertFalse(is_sample(real[0]))

    def test_capitals_in_a_real_address_are_refused_cleanly(self):
        Asset.objects.create(owner=self.user, kind=Asset.Kind.DOMAIN, value="MAIL.EXAMPLE", label="mine")
        with self.assertRaisesMessage(CommandError, "MAIL.EXAMPLE exists but isn't a sample"):
            self.run_command("gage")
        self.assertEqual(Asset.objects.get().label, "mine")

    def test_running_it_leaves_other_assets_alone(self):
        asset = Asset.objects.create(
            owner=self.user, kind=Asset.Kind.IP, value="8.8.8.8"
        )
        Snapshot.objects.create(asset=asset)
        self.run_command("gage")
        self.assertEqual(asset.snapshots.count(), 1)

    def test_same_address_without_the_label_is_left_alone(self):
        for value in ("203.0.113.10", "mail.example"):
            with self.subTest(value=value):
                Asset.objects.all().delete()
                Asset.objects.create(owner=self.user, kind=Asset.Kind.IP, value=value, label="mine")
                for args in (("gage",), ("gage", "--remove")):
                    with self.assertRaises(CommandError):
                        self.run_command(*args)
                self.assertEqual(Asset.objects.get().label, "mine")

    def test_problems_change_nothing(self):
        for args in (("nobody",), ("gage", "--remove")):
            with self.assertRaises(CommandError):
                self.run_command(*args)
        CVE.objects.update(in_kev=False)
        with self.assertRaises(CommandError):
            self.run_command("gage")
        self.assertFalse(Asset.objects.exists())
        self.assertFalse(CVE.objects.filter(in_kev=True).exists())

    def test_failed_replace_keeps_the_old_sample(self):
        self.run_command("gage")
        with patch.object(Finding.objects, "create", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.run_command("gage")
        self.assertEqual(self.sample().snapshots.first().findings.count(), 6)
        self.assertEqual(Asset.objects.count(), len(SAMPLES))
        self.assertTrue(all(is_sample(asset) for asset in Asset.objects.all()))


class DemoTests(TestCase):
    def setUp(self):
        CVE.objects.create(cve_id="CVE-2021-41773", in_kev=True)

    def start(self):
        return self.client.post(reverse("demo_start"), follow=True)

    def test_button_is_only_for_visitors(self):
        self.assertContains(self.client.get(reverse("home")), "View demo")
        self.client.force_login(User.objects.create_user("gage"))
        self.assertNotContains(self.client.get(reverse("home")), "View demo")

    def test_start_loads_the_demo_without_logging_in(self):
        response = self.start()
        self.assertContains(response, "203.0.113.10")
        self.assertContains(response, "This data is made up")
        self.assertContains(response, "Critical")
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_start_refuses_get_and_needs_csrf(self):
        self.assertEqual(self.client.get(reverse("demo_start")).status_code, 405)
        browser = Client(enforce_csrf_checks=True)
        self.assertEqual(browser.post(reverse("demo_start")).status_code, 403)
        self.assertFalse(Asset.objects.exists())

    def test_fresh_data_is_kept_and_old_data_is_replaced(self):
        self.start()
        first = demo_asset().pk
        self.start()
        self.assertEqual(demo_asset().pk, first)
        Asset.objects.update(created_at=timezone.now() - timedelta(days=2))
        self.start()
        self.assertNotEqual(demo_asset().pk, first)
        self.assertEqual(Asset.objects.count(), len(SAMPLES))

    def test_missing_samples_are_reloaded(self):
        self.start()
        first = demo_asset().pk
        demo_assets().exclude(pk=first).first().delete()
        self.start()
        self.assertNotEqual(demo_asset().pk, first)
        self.assertEqual(demo_assets().count(), len(SAMPLES))

    def test_two_visitors_at_once(self):
        # The other visitor's copy may or may not be saved when this one fails
        for problem in (IntegrityError("twice"), OperationalError("locked")):
            with self.subTest(problem):
                Asset.objects.all().delete()
                with patch("exposure.views.load_sample", side_effect=problem) as load:
                    response = self.start()
                load.assert_called_once()
                self.assertRedirects(response, reverse("home"))
                self.assertContains(response, "The demo isn&#x27;t available right now")

                self.start()
                Asset.objects.update(created_at=timezone.now() - timedelta(days=2))
                with patch("exposure.views.load_sample", side_effect=problem) as load:
                    response = self.start()
                load.assert_called_once()
                self.assertRedirects(response, reverse("demo"))
                self.assertContains(response, "203.0.113.10")

    def test_pages_go_home_if_nothing_is_loaded(self):
        for url in (reverse("demo"), reverse("demo_detail", args=[1])):
            self.assertRedirects(self.client.get(url), reverse("home"))
        self.assertFalse(Asset.objects.exists())

    def test_pages_have_greyed_out_buttons_and_no_way_to_change_anything(self):
        self.start()
        pages = [(self.client.get(reverse("demo")), ("Add Asset",))]
        for asset in demo_assets():
            detail = self.client.get(reverse("demo_detail", args=[asset.pk]))
            self.assertNotContains(detail, "Start verification")
            pages.append((detail, ("Edit", "Delete", "Check now")))
        self.assertEqual(len(pages), 1 + len(SAMPLES))
        for response, labels in pages:
            for label in labels:
                self.assertContains(
                    response,
                    f'<button type="button" class="btn btn-secondary" disabled>{label}</button>',
                    html=True,
                )
            # The filters are a GET form. Nothing can be sent that changes data
            self.assertNotContains(response, 'method="post"')
            # No links to the logged-in pages
            self.assertNotContains(response, '"/assets/')

    def test_visitors_still_cannot_change_the_demo_asset(self):
        self.start()
        asset = demo_asset()
        for name in (
            "asset_edit",
            "asset_delete",
            "asset_check",
            "asset_verify",
            "ip_verify_start",
        ):
            url = reverse(name, args=[asset.pk])
            response = self.client.post(url, {"label": "x"})
            self.assertRedirects(response, f"{reverse('login')}?next={url}")
        self.assertEqual(demo_asset().pk, asset.pk)

    def test_demo_shows_only_the_sample(self):
        self.start()
        owner = User.objects.get(username=DEMO_USERNAME)
        Asset.objects.create(owner=owner, kind=Asset.Kind.IP, value="8.8.8.8")
        gage = User.objects.create_user("gage")
        Asset.objects.create(owner=gage, kind=Asset.Kind.IP, value="9.9.9.9")
        pages = [reverse("demo")]
        pages += [reverse("demo_detail", args=[asset.pk]) for asset in demo_assets()]
        self.assertEqual(len(pages), 1 + len(SAMPLES))
        for url in pages:
            response = self.client.get(url)
            self.assertEqual(response.status_code, 200)
            self.assertNotContains(response, "8.8.8.8")
            self.assertNotContains(response, "9.9.9.9")

    def test_another_users_sample_is_not_the_demo(self):
        call_command("add_sample_data", User.objects.create_user("gage"), stdout=StringIO())
        self.assertIsNone(demo_asset())
        self.assertRedirects(self.client.get(reverse("demo")), reverse("home"))

    def test_relabelled_asset_is_not_shown_or_deleted(self):
        self.start()
        Asset.objects.update(label="mine")
        self.assertRedirects(self.client.get(reverse("demo")), reverse("home"))
        self.assertContains(self.start(), "The demo isn&#x27;t available right now")
        self.assertEqual(set(Asset.objects.values_list("label", flat=True)), {"mine"})
        self.assertEqual(Asset.objects.count(), len(SAMPLES))

    def test_nobody_can_log_in_to_or_register_the_demo_account(self):
        self.start()
        user = User.objects.get(username=DEMO_USERNAME)
        self.assertFalse(user.has_usable_password())
        self.assertFalse(user.is_staff or user.is_superuser)
        self.assertFalse(Token.objects.filter(user=user).exists())
        user.delete()
        password = "correct-horse-battery-9"
        self.client.post(
            reverse("register"),
            {
                "username": DEMO_USERNAME,
                "password1": password,
                "password2": password,
            },
        )
        self.assertFalse(User.objects.filter(username=DEMO_USERNAME).exists())

    def test_other_assets_are_not_found_in_the_demo(self):
        self.start()
        owner = User.objects.get(username=DEMO_USERNAME)
        # A real address in the demo account, even with a sample-like label
        hidden = [
            Asset.objects.create(owner=owner, kind=Asset.Kind.IP, value="8.8.8.8", notes="secret"),
            Asset.objects.create(owner=owner, kind=Asset.Kind.IP, value="8.8.4.4", label=f"Router - {LABEL}", notes="secret"),
            Asset.objects.create(owner=owner, kind=Asset.Kind.IP, value="1.1.1.1", label="x - sample data (made up)", notes="secret"),
        ]
        gage = User.objects.create_user("gage")
        call_command("add_sample_data", "gage", stdout=StringIO())
        listing = self.client.get(reverse("demo"))
        for asset in (*hidden, *gage.assets.all()):
            with self.subTest(asset=asset.value):
                response = self.client.get(reverse("demo_detail", args=[asset.pk]))
                self.assertRedirects(response, reverse("demo"))
                if asset in hidden:
                    self.assertNotContains(listing, asset.value)

    def test_old_links_go_back_to_the_list_after_a_reload(self):
        self.start()
        old = demo_asset().pk
        Asset.objects.update(created_at=timezone.now() - timedelta(days=2))
        self.start()
        response = self.client.get(reverse("demo_detail", args=[old]))
        self.assertRedirects(response, reverse("demo"))

    def test_demo_has_every_rating_and_filters(self):
        self.start()
        response = self.client.get(reverse("demo"))
        counts = dict(response.context["counts"])
        self.assertTrue(all(counts.values()), counts)
        self.assertContains(response, 'href="/demo/?rating=Critical"')
        response = self.client.get(reverse("demo"), {"changed": "1"})
        shown = {row["asset"].value for row in response.context["rows"]}
        self.assertEqual(shown, {"203.0.113.10", "shop.example", "198.51.100.20"})
        response = self.client.get(reverse("demo"), {"q": "router"})
        self.assertEqual([row["asset"].value for row in response.context["rows"]], ["198.51.100.20"])
        self.assertContains(response, 'href="/demo/"')
        self.assertNotContains(response, 'href="/assets/"')

    def test_demo_without_kev_says_so(self):
        CVE.objects.update(in_kev=False)
        response = self.start()
        self.assertContains(response, "The KEV list isn't loaded")
        badge = '<span class="sev sev-high">High</span>'
        self.assertContains(response, badge, html=True)


class PageShellTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("gage")
        self.client.force_login(self.user)

    def test_theme_and_script_are_loaded(self):
        response = self.client.get(reverse("home"))
        self.assertContains(response, "css/theme.css")
        self.assertContains(response, "js/app.js")
        self.assertContains(response, "data-theme-toggle")

    def test_the_current_page_is_marked_in_the_menu(self):
        asset = Asset.objects.create(owner=self.user, kind=Asset.Kind.IP, value="8.8.8.8")
        for url in (reverse("asset_list"), reverse("asset_detail", args=[asset.pk])):
            response = self.client.get(url)
            self.assertContains(response, 'nav-link active" href="/assets/"')
            self.assertNotContains(response, 'nav-link active" href="/"')
        response = self.client.get(reverse("api_docs"))
        self.assertContains(response, 'nav-link active" href="/api/docs/"')

    def test_menu_has_the_token_page_and_logout(self):
        response = self.client.get(reverse("home"))
        self.assertContains(response, reverse("api_token"))
        self.assertContains(response, f'action="{reverse("logout")}"')

    def test_fields_with_errors_are_outlined(self):
        response = self.client.post(reverse("asset_create"), {"value": "192.168.1.10"})
        form = response.context["form"]
        self.assertIn("is-invalid", form.fields["value"].widget.attrs["class"])
        self.assertNotIn("is-invalid", form.fields["label"].widget.attrs["class"])
        self.assertContains(response, 'class="invalid-feedback d-block"')

    def test_dates_are_relative_with_the_full_date_on_hover(self):
        asset = Asset.objects.create(owner=self.user, kind=Asset.Kind.IP, value="8.8.8.8")
        snapshot = Snapshot.objects.create(asset=asset)
        Snapshot.objects.filter(pk=snapshot.pk).update(taken_at=timezone.now() - timedelta(hours=2))
        response = self.client.get(reverse("asset_list"))
        self.assertContains(response, "2\xa0hours ago")
        self.assertContains(response, 'title="')

    def test_rating_badge_class_comes_from_the_rating(self):
        for rating, css_class in (("None seen", "sev-none-seen"), ("Not checked", "sev-not-checked")):
            html = render_to_string("exposure/partials/rating_badge.html", {"rating": rating})
            self.assertIn(f'class="sev {css_class}"', html)


class AssetListFilterTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("gage")
        self.client.force_login(self.user)
        now = timezone.now()
        self.web = self.add("shop.example.com", "domain", "Online store", now, [("port", "80")])
        self.vpn = self.add("198.51.100.7", "ip", "Office VPN", now, [("port", "3389")])
        self.lab = self.add("192.0.2.99", "ip", "Home lab", None, [])
        self.lab.notes = "behind the garage router"
        self.lab.save()
        # A second check for the VPN, so it has a change
        snapshot = Snapshot.objects.create(asset=self.vpn)
        snapshot.findings.create(ip="198.51.100.7", kind="port", value="3389")
        snapshot.findings.create(ip="198.51.100.7", kind="port", value="22")
        other = User.objects.create_user("other")
        Asset.objects.create(owner=other, kind=Asset.Kind.IP, value="9.9.9.9", label="Online store")

    def add(self, value, kind, label, verified_at, findings):
        asset = Asset.objects.create(owner=self.user, kind=kind, value=value, label=label, verified_at=verified_at)
        if verified_at:
            snapshot = Snapshot.objects.create(asset=asset)
            Snapshot.objects.filter(pk=snapshot.pk).update(taken_at=timezone.now() - timedelta(days=1))
            for kind, value_ in findings:
                snapshot.findings.create(ip="198.51.100.7", kind=kind, value=value_)
        return asset

    def shown(self, **params):
        response = self.client.get(reverse("asset_list"), params)
        return {row["asset"].value for row in response.context["rows"]}, response

    def test_no_filters_shows_every_own_asset(self):
        values, response = self.shown()
        self.assertEqual(values, {"shop.example.com", "198.51.100.7", "192.0.2.99"})
        self.assertFalse(response.context["filtered"])

    def test_search_matches_address_label_and_notes_in_any_case(self):
        self.assertEqual(self.shown(q="SHOP")[0], {"shop.example.com"})
        self.assertEqual(self.shown(q="office")[0], {"198.51.100.7"})
        self.assertEqual(self.shown(q="garage")[0], {"192.0.2.99"})
        self.assertEqual(self.shown(q="online store")[0], {"shop.example.com"})

    def test_type_ownership_rating_and_changes(self):
        self.assertEqual(self.shown(kind="ip")[0], {"198.51.100.7", "192.0.2.99"})
        self.assertEqual(self.shown(verified="no")[0], {"192.0.2.99"})
        self.assertEqual(self.shown(verified="yes")[0], {"shop.example.com", "198.51.100.7"})
        self.assertEqual(self.shown(rating="Medium")[0], {"198.51.100.7"})
        self.assertEqual(self.shown(rating="Not checked")[0], {"192.0.2.99"})
        self.assertEqual(self.shown(changed="1")[0], {"198.51.100.7"})
        self.assertEqual(self.shown(kind="ip", verified="yes")[0], {"198.51.100.7"})

    def test_unknown_values_are_ignored(self):
        values, response = self.shown(kind="server", verified="maybe", rating="Bad", changed="yes")
        self.assertEqual(len(values), 3)
        self.assertFalse(response.context["filtered"])

    def test_summary_counts_every_asset_whatever_the_filter(self):
        response = self.shown(rating="Medium")[1]
        counts = dict(response.context["counts"])
        self.assertEqual(response.context["total"], 3)
        self.assertEqual(counts["Medium"], 1)
        self.assertEqual(counts["Not checked"], 1)
        self.assertEqual(sum(counts.values()), 3)
        self.assertContains(response, "Showing 1 of 3")
        self.assertContains(response, 'stat is-active" href="/assets/?rating=Medium"')

    def test_no_match_and_no_assets_say_what_to_do(self):
        response = self.shown(q="nothing like this")[1]
        self.assertContains(response, "No assets match these filters")
        Asset.objects.filter(owner=self.user).delete()
        response = self.shown()[1]
        self.assertContains(response, "No assets yet")
        self.assertContains(response, "Add your first asset")
        self.assertNotContains(response, 'method="get"')

    def test_search_text_is_escaped(self):
        response = self.shown(q='"><script>alert(1)</script>')[1]
        self.assertNotContains(response, "<script>alert(1)</script>")

    def test_phone_cards_and_change_counts(self):
        response = self.shown()[1]
        self.assertContains(response, 'class="cards-assets"')
        self.assertContains(response, "bar-medium")
        self.assertContains(response, ">+1</span>")
        self.assertContains(response, "Nothing to compare")


class AssetPageLayoutTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("gage")
        self.client.force_login(self.user)
        self.asset = Asset.objects.create(
            owner=self.user, kind=Asset.Kind.DOMAIN, value="example.com", verified_at=timezone.now()
        )
        self.url = reverse("asset_detail", args=[self.asset.pk])

    def add_check(self, *findings):
        snapshot = Snapshot.objects.create(asset=self.asset)
        for ip, kind, value in findings:
            snapshot.findings.create(ip=ip, kind=kind, value=value)
        return snapshot

    def test_findings_are_grouped_by_address_with_flags(self):
        CVE.objects.create(cve_id="CVE-2026-1", in_kev=True, name="Example Bug")
        self.add_check(("1.1.1.1", "port", "80"))
        self.add_check(
            ("1.1.1.1", "port", "80"),
            ("1.1.1.1", "port", "3389"),
            ("1.1.1.1", "cve", "CVE-2026-1"),
            ("1.1.1.1", "cve", "CVE-2026-2"),
            ("2.2.2.2", "software", "cpe:/a:nginx"),
        )
        response = self.client.get(self.url)
        self.assertEqual(response.context["change_count"], 4)
        self.assertContains(response, 'Changes <span class="badge rounded-pill text-bg-light border">4</span>')
        self.assertContains(response, 'href="https://nvd.nist.gov/vuln/detail/CVE-2026-1"')
        groups = response.context["groups"]
        self.assertEqual([group["ip"] for group in groups], ["1.1.1.1", "2.2.2.2"])
        ports = {port["value"]: port for port in groups[0]["ports"]}
        self.assertFalse(ports["80"]["new"])
        self.assertFalse(ports["80"]["risky"])
        self.assertTrue(ports["3389"]["new"])
        self.assertTrue(ports["3389"]["risky"])
        cves = {cve["value"]: cve["exploited"] for cve in groups[0]["cves"]}
        self.assertEqual(cves, {"CVE-2026-1": True, "CVE-2026-2": False})
        self.assertEqual(groups[1]["software"], [{"value": "cpe:/a:nginx", "new": True}])
        self.assertEqual(groups[1]["ports"], [])

    def test_no_check_and_no_findings_say_so(self):
        response = self.client.get(self.url)
        self.assertContains(response, '<div class="h6 text-body">No check yet</div>', html=True)
        self.assertContains(response, "to see what the internet can see")
        self.add_check()
        response = self.client.get(self.url)
        self.assertContains(response, "Nothing is known about this asset")

    def test_domain_steps_have_copy_buttons(self):
        Asset.objects.update(verified_at=None)
        response = self.client.get(self.url)
        self.assertContains(response, 'data-copy="_attack-surface.example.com"')
        self.assertContains(response, f'data-copy="{self.asset.verify_token}"')

    def test_ip_command_has_a_copy_button(self):
        self.asset.delete()
        asset = Asset.objects.create(owner=self.user, kind=Asset.Kind.IP, value="8.8.8.8")
        response = self.client.post(reverse("ip_verify_start", args=[asset.pk]))
        command = f"curl -4 -d code={response.context['code']} {response.context['callback_url']}"
        self.assertContains(response, f'data-copy="{command}"')

    def test_ip_shows_when_verification_runs_out(self):
        self.asset.delete()
        verified = timezone.now() - timedelta(days=1)
        asset = Asset.objects.create(owner=self.user, kind=Asset.Kind.IP, value="8.8.8.8", verified_at=verified)
        response = self.client.get(reverse("asset_detail", args=[asset.pk]))
        self.assertEqual(response.context["verified_until"], verified + timedelta(days=30))
        self.assertContains(response, "stay verified for 30 days")
        # Domains don't run out
        domain = Asset.objects.create(owner=self.user, kind=Asset.Kind.DOMAIN, value="example.org", verified_at=verified)
        response = self.client.get(reverse("asset_detail", args=[domain.pk]))
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("verified_until", response.context)


class OtherPageTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("gage")

    def add(self, value, *findings, verified=True):
        asset = Asset.objects.create(
            owner=self.user, kind=Asset.Kind.IP, value=value,
            verified_at=timezone.now() if verified else None,
        )
        for check in findings:
            snapshot = Snapshot.objects.create(asset=asset)
            for kind, finding in check:
                snapshot.findings.create(ip=value, kind=kind, value=finding)
        return asset

    def test_home_summary_counts_own_assets(self):
        self.client.force_login(self.user)
        self.add("1.1.1.1", [("port", "80")], [("port", "80"), ("port", "3389")])
        self.add("2.2.2.2", [("cve", "CVE-2026-1")])
        self.add("3.3.3.3", [])
        self.add("4.4.4.4", verified=False)
        other = User.objects.create_user("other")
        Asset.objects.create(owner=other, kind=Asset.Kind.IP, value="9.9.9.9")
        context = self.client.get(reverse("home")).context
        self.assertEqual(context["total"], 4)
        self.assertEqual(context["urgent"], 1)
        self.assertEqual(context["changed"], 1)
        self.assertEqual(context["unverified"], 1)
        # Riskiest first, never-checked assets left out, at most three
        top = [row["asset"].value for row in context["top"]]
        self.assertEqual(top, ["2.2.2.2", "1.1.1.1", "3.3.3.3"])

    def test_home_leaves_out_assets_never_checked(self):
        self.client.force_login(self.user)
        self.add("4.4.4.4", verified=False)
        self.assertEqual(self.client.get(reverse("home")).context["top"], [])

    def test_home_for_a_new_user_and_a_visitor(self):
        self.client.force_login(self.user)
        self.assertContains(self.client.get(reverse("home")), "Add your first asset")
        self.client.logout()
        response = self.client.get(reverse("home"))
        self.assertNotIn("total", response.context)
        self.assertContains(response, "Get Started")

    def test_missing_page_uses_the_site_404(self):
        self.client.force_login(self.user)
        other = User.objects.create_user("other")
        asset = Asset.objects.create(owner=other, kind=Asset.Kind.IP, value="9.9.9.9")
        for url in ("/no-such-page/", reverse("asset_detail", args=[asset.pk])):
            with self.subTest(url=url):
                response = self.client.get(url)
                self.assertEqual(response.status_code, 404)
                self.assertContains(response, "There's nothing here", status_code=404)
                self.assertNotContains(response, "9.9.9.9", status_code=404)

    def test_500_page_renders_without_a_request(self):
        html = render_to_string("500.html")
        self.assertIn("Something went wrong on our side", html)
        self.assertIn("css/theme.css", html)

    def test_new_token_has_a_copy_button(self):
        self.client.force_login(self.user)
        response = self.client.post(reverse("api_token"))
        key = Token.objects.get(user=self.user).key
        self.assertContains(response, f'data-copy="{key}"')


class StaticFileTests(TestCase):
    def test_theme_is_served_with_debug_off(self):
        # Debug is off in tests, so this is what a real server does
        with tempfile.TemporaryDirectory() as folder:
            with override_settings(STATIC_ROOT=folder):
                call_command("collectstatic", interactive=False, verbosity=0)
                client = Client()  # a new client loads WhiteNoise with this folder
                for path in ("/static/css/theme.css", "/static/js/app.js"):
                    with self.subTest(path=path):
                        response = client.get(path)
                        self.assertEqual(response.status_code, 200)
                        self.assertGreater(len(b"".join(response.streaming_content)), 100)
