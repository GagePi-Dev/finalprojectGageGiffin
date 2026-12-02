# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

import hashlib
import ipaddress
from datetime import timedelta

import dns.exception
import dns.flags
import dns.resolver

TXT_PREFIX = "_attack-surface"
TIMEOUT = 5  # seconds
MAX_NAMESERVERS = 4  # limits how long a lookup can take
CODE_LIFETIME = timedelta(minutes=15)
# A retired range that Python still counts as public
RETIRED_RANGE = ipaddress.ip_network("192.88.99.0/24")


class VerificationError(Exception):
    """The lookup itself failed, so we can't tell if the token is there."""


def is_public(ip):
    """Return True if an IP address is a normal public one."""
    return ip.is_global and not ip.is_multicast and ip not in RETIRED_RANGE


def authoritative_resolver(domain):
    """Return a resolver that asks the domain's own nameservers.

    Other resolvers cache answers, so a new record could look missing.
    """
    zone = dns.resolver.zone_for_name(domain, lifetime=TIMEOUT)
    addresses = []
    nameservers = list(dns.resolver.resolve(zone, "NS", lifetime=TIMEOUT))
    for ns in nameservers[:MAX_NAMESERVERS]:
        try:
            records = dns.resolver.resolve(ns.target, "A", lifetime=TIMEOUT)
        except dns.exception.DNSException:
            continue  # try the next nameserver
        for record in records:
            # The domain's owner controls these addresses, so never contact
            # a private or multicast one
            ip = ipaddress.ip_address(record.address)
            if is_public(ip):
                addresses.append(record.address)
    if not addresses:
        raise VerificationError("No usable nameservers were found.")

    resolver = dns.resolver.Resolver(configure=False)  # ignore the system's DNS
    resolver.nameservers = addresses
    resolver.lifetime = TIMEOUT
    resolver.set_flags(0)  # don't ask the nameserver to look elsewhere
    return resolver


def domain_has_token(domain, token):
    """Return True if the domain's TXT record holds the token."""
    try:
        resolver = authoritative_resolver(domain)
        records = resolver.resolve(f"{TXT_PREFIX}.{domain}", "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return False  # there is no such record
    except dns.exception.DNSException as exc:
        raise VerificationError("The DNS lookup failed.") from exc

    # AA marks an answer from a server that holds the real records
    if not records.response.flags & dns.flags.AA:
        raise VerificationError("The nameserver's answer wasn't authoritative.")

    for record in records:
        # A long TXT value arrives in several pieces
        if b"".join(record.strings) == token.encode():
            return True
    return False


def hash_code(code):
    """Return the SHA-256 hash of a one-time code."""
    return hashlib.sha256(code.encode()).hexdigest()


def client_ip(request):
    """Return the IP address the request came from.

    Headers such as X-Forwarded-For are ignored because a visitor can fake them.
    """
    return request.META["REMOTE_ADDR"]
