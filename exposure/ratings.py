# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

"""Simple risk ratings. These are rules, not severity scores."""

from .changes import exploited_cves
from .models import Finding
from .ports import is_risky, service_name

# Riskiest first: the overview sorts in this order
RATINGS = ["Critical", "High", "Medium", "Low", "None seen", "Not checked"]
MAX_LISTED = 3  # how many CVEs a reason names


def rate(snapshot):
    """Return (rating, reason) for a snapshot, or for None if there isn't one."""
    if snapshot is None:
        return "Not checked", "No check yet"

    exploited = [cve.cve_id for cve in exploited_cves(snapshot)]
    if exploited:
        reason = "Actively exploited: " + ", ".join(exploited[:MAX_LISTED])
        if len(exploited) > MAX_LISTED:
            reason += f" and {len(exploited) - MAX_LISTED} more"
        return "Critical", reason

    # Sets, because a domain can have the same finding on several addresses
    findings = list(snapshot.findings.all())
    cves = {f.value for f in findings if f.kind == Finding.Kind.CVE}
    if cves:
        return "High", f"CVEs reported: {len(cves)}, none known to be exploited"

    ports = {f.value for f in findings if f.kind == Finding.Kind.PORT}
    risky = sorted((port for port in ports if is_risky(port)), key=int)
    if risky:
        names = ", ".join(f"{port} ({service_name(port)})" for port in risky)
        return "Medium", f"Risky ports open: {names}"

    if findings:
        return "Low", "Open ports or software, no CVEs reported"
    return "None seen", "Nothing is known"
