# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

"""Works out what changed between two checks of an asset."""

from .models import CVE, Finding


def sort_key(finding):
    """Sort by address and kind, with ports in number order."""
    ip, kind, value = finding
    # A port typed in the admin might not be a number
    is_port = kind == Finding.Kind.PORT and value.isdecimal()
    number = int(value) if is_port else 0
    return ip, kind, number, value


def finding_set(snapshot):
    """Return a snapshot's findings as a set of (ip, kind, value)."""
    return set(snapshot.findings.values_list("ip", "kind", "value"))


def compare(older, newer):
    """Return what is new and what is gone between two snapshots."""
    before = finding_set(older)
    after = finding_set(newer)
    return {
        "older": older,
        "newer": newer,
        "new": sorted(after - before, key=sort_key),
        "gone": sorted(before - after, key=sort_key),
    }


def latest_changes(asset):
    """Compare the last two checks. None if there aren't two yet."""
    snapshots = list(asset.snapshots.all()[:2])  # newest first
    if len(snapshots) < 2:
        return None
    newer, older = snapshots
    return compare(older, newer)


def changes_since(asset, since):
    """Compare the latest check with how things looked at a date.

    Uses the last check made by that date, or the earliest one if there isn't
    one. None if that leaves nothing to compare.
    """
    newer = asset.snapshots.first()  # newest first
    older = asset.snapshots.filter(taken_at__lte=since).first() or asset.snapshots.last()
    if newer is None or newer == older:
        return None
    return compare(older, newer)


def exploited_cves(snapshot):
    """Return the snapshot's CVEs that CISA says are being exploited."""
    cve_ids = snapshot.findings.filter(kind=Finding.Kind.CVE).values("value")
    return CVE.objects.filter(in_kev=True, cve_id__in=cve_ids)
