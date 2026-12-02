# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

import secrets
from datetime import timedelta

from django.conf import settings
from django.db import models
from django.db.models.functions import Lower
from django.utils import timezone

# Home IP addresses change, so proof for an IP runs out
IP_VERIFIED_FOR = timedelta(days=30)


def generate_token():
    # 43 random URL-safe characters, hard to guess
    return secrets.token_urlsafe(32)


class Asset(models.Model):
    """Something a user owns that can be seen from the internet."""

    class Kind(models.TextChoices):
        IP = "ip", "IP address"
        DOMAIN = "domain", "Domain"

    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="assets"
    )
    kind = models.CharField(max_length=10, choices=Kind.choices)
    value = models.CharField(max_length=253)  # 253 is the longest possible domain name
    label = models.CharField(max_length=100, blank=True)
    notes = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    # Proof of ownership: the token to publish, and when it was found
    verify_token = models.CharField(
        max_length=64, default=generate_token, editable=False
    )
    verified_at = models.DateTimeField(null=True, blank=True)
    # One-time code for IP verification: only its hash is stored
    callback_hash = models.CharField(max_length=64, blank=True, editable=False)
    callback_expires_at = models.DateTimeField(null=True, blank=True, editable=False)

    class Meta:
        ordering = ["value"]
        constraints = [
            # Lower() so Example.com and example.com count as the same asset
            models.UniqueConstraint(
                "owner", Lower("value"), name="unique_asset_per_owner"
            )
        ]

    def __str__(self):
        return self.value

    @property
    def is_verified(self):
        if self.verified_at is None or self.verified_at > timezone.now():
            return False
        if self.kind == self.Kind.IP:
            return timezone.now() < self.verified_at + IP_VERIFIED_FOR
        return True


class Snapshot(models.Model):
    """One check of an asset at one moment in time."""

    asset = models.ForeignKey(Asset, on_delete=models.CASCADE, related_name="snapshots")
    taken_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-taken_at"]  # newest first

    def __str__(self):
        return f"{self.asset} at {self.taken_at:%Y-%m-%d %H:%M}"


class Finding(models.Model):
    """One thing seen in a snapshot: an open port, some software or a CVE."""

    class Kind(models.TextChoices):
        PORT = "port", "Open port"
        SOFTWARE = "software", "Software"
        CVE = "cve", "CVE"

    snapshot = models.ForeignKey(
        Snapshot, on_delete=models.CASCADE, related_name="findings"
    )
    ip = models.GenericIPAddressField("IP address")  # a domain can have several IPs
    kind = models.CharField(max_length=10, choices=Kind.choices)
    value = models.CharField(max_length=255)  # "443", a CPE or a CVE id

    class Meta:
        ordering = ["ip", "kind", "value"]

    def __str__(self):
        return f"{self.ip} {self.kind} {self.value}"


class CVE(models.Model):
    """What the CISA KEV catalog says about one vulnerability."""

    cve_id = models.CharField("CVE ID", max_length=30, unique=True)
    in_kev = models.BooleanField("in KEV", default=False)
    name = models.CharField(max_length=255, blank=True)
    date_added = models.DateField(null=True, blank=True)
    due_date = models.DateField(null=True, blank=True)

    class Meta:
        ordering = ["cve_id"]
        verbose_name = "CVE"
        verbose_name_plural = "CVEs"

    def __str__(self):
        return self.cve_id
