# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

"""The one place that checks an asset. The website, API and MCP server all use it."""

import ipaddress
import logging
from datetime import timedelta

import dns.exception
import dns.resolver
from django.db import IntegrityError, OperationalError, transaction
from django.utils import timezone

from .clients import ClientError, fetch_internetdb
from .models import Asset, Finding, Snapshot
from .sample import is_sample_address
from .verification import is_public

logger = logging.getLogger(__name__)

REUSE_FOR = timedelta(hours=1)
DNS_TIMEOUT = 5  # seconds
MAX_ADDRESSES = 10  # limits how many lookups one check makes


class CheckError(Exception):
    """The asset was not checked, and nothing was saved."""


def public_addresses(asset):
    """Return the asset's IPv4 addresses, or raise CheckError if any isn't public."""
    if asset.kind == Asset.Kind.IP:
        addresses = [asset.value]
    else:
        try:
            answer = dns.resolver.resolve(asset.value, "A", lifetime=DNS_TIMEOUT)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer) as error:
            raise CheckError("This domain has no IPv4 address.") from error
        except dns.exception.DNSException as error:
            raise CheckError("The domain's addresses couldn't be looked up.") from error
        addresses = sorted(record.address for record in answer)

    if len(addresses) > MAX_ADDRESSES:
        raise CheckError(f"This domain has more than {MAX_ADDRESSES} addresses.")

    # A name can point anywhere, and values typed in the admin skip the form
    for address in addresses:
        try:
            ip = ipaddress.IPv4Address(address)
        except ValueError as error:
            raise CheckError("This asset's value isn't an IPv4 address.") from error
        if not is_public(ip):
            raise CheckError("This asset uses an address that isn't public.")
    return addresses


def make_findings(snapshot, ip, data):
    """Return unsaved findings for one address. Sets remove duplicates."""
    if data is None:  # nothing known about this address
        return []
    values = {
        Finding.Kind.PORT: {str(port) for port in data["ports"]},
        Finding.Kind.SOFTWARE: set(data["cpes"]),
        Finding.Kind.CVE: set(data["vulns"]),
    }
    return [
        Finding(snapshot=snapshot, ip=ip, kind=kind, value=value)
        for kind in values
        for value in values[kind]
    ]


def check_asset(asset):
    """Check an asset and return (snapshot, created).

    created is False if a recent snapshot was reused. Like get_or_create().
    """
    # By address, so renaming a sample doesn't make it checkable
    if is_sample_address(asset.value):
        raise CheckError("Sample data is made up, so it can't be checked.")
    if not asset.is_verified:
        raise CheckError("Verify that you control this asset first.")

    recent = asset.snapshots.filter(taken_at__gt=timezone.now() - REUSE_FOR).first()
    if recent:
        return recent, False

    # Every lookup must work before anything is saved, so that a failed
    # lookup never looks like a port that was closed
    try:
        answers = {ip: fetch_internetdb(ip) for ip in public_addresses(asset)}
    except ClientError as error:
        raise CheckError(f"The check failed. {error}") from error

    try:
        with transaction.atomic():  # the snapshot and its findings, or nothing
            # The lookups take time, so make sure nothing important changed
            current = Asset.objects.filter(
                pk=asset.pk, owner=asset.owner_id, kind=asset.kind, value=asset.value
            ).first()
            if current is None or not current.is_verified:
                raise CheckError("This asset changed during the check.")
            snapshot = Snapshot.objects.create(asset=current)
            for ip, data in answers.items():
                Finding.objects.bulk_create(make_findings(snapshot, ip, data))
    except (IntegrityError, OperationalError) as error:
        logger.exception("Could not save a check")  # keep the details for the admin
        raise CheckError("The result couldn't be saved. Try again later.") from error
    return snapshot, True
