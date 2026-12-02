# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

"""Simple risk ratings. These are rules, not severity scores."""

from .changes import exploited_cves
from .models import Finding

# Riskiest first: the overview sorts in this order
RATINGS = ["Critical", "High", "Low", "None seen", "Not checked"]


def rate(snapshot):
    """Return the rating for a snapshot, or for None if there isn't one."""
    if snapshot is None:
        return "Not checked"
    if exploited_cves(snapshot).exists():
        return "Critical"
    if snapshot.findings.filter(kind=Finding.Kind.CVE).exists():
        return "High"
    if snapshot.findings.exists():
        return "Low"
    return "None seen"
