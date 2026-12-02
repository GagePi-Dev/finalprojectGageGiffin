# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

"""Read public data that other organizations have already collected."""

from datetime import date

import httpx

INTERNETDB_URL = "https://internetdb.shodan.io"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
TIMEOUT = 15  # seconds


class ClientError(Exception):
    """The data could not be fetched or wasn't in the expected format."""


def get_json(response):
    """Return the JSON object in a response, or raise ClientError."""
    if response.status_code != 200:
        raise ClientError(f"Unexpected status {response.status_code}.")
    try:
        data = response.json()
    except ValueError as error:
        raise ClientError("The answer wasn't valid JSON.") from error
    if not isinstance(data, dict):
        raise ClientError("The answer wasn't in the expected format.")
    return data


def get(url):
    try:
        return httpx.get(url, timeout=TIMEOUT)
    except httpx.HTTPError as error:
        raise ClientError("The service couldn't be reached.") from error


def is_list_of(value, kind):
    return isinstance(value, list) and all(type(item) is kind for item in value)


def fetch_internetdb(ip):
    """Return what Shodan InternetDB knows about an IP, or None if nothing."""
    response = get(f"{INTERNETDB_URL}/{ip}")
    if response.status_code == 404:
        return None  # nothing known about this address, not an error

    data = get_json(response)
    if not (
        is_list_of(data.get("ports"), int)
        and is_list_of(data.get("cpes"), str)
        and is_list_of(data.get("vulns"), str)
    ):
        raise ClientError("The answer wasn't in the expected format.")
    texts = data["cpes"] + data["vulns"]
    if (
        data.get("ip") != ip  # an answer about some other address
        or not all(1 <= port <= 65535 for port in data["ports"])
        or not all(text and text.isascii() for text in texts)
    ):
        raise ClientError("The answer had values that can't be right.")
    return {"ports": data["ports"], "cpes": data["cpes"], "vulns": data["vulns"]}


def fetch_kev():
    """Return CISA's list of known exploited vulnerabilities."""
    data = get_json(get(KEV_URL))
    try:
        entries = [
            {
                "cve_id": entry["cveID"],
                "name": entry["vulnerabilityName"],
                "date_added": date.fromisoformat(entry["dateAdded"]),
                "due_date": date.fromisoformat(entry["dueDate"]),
            }
            for entry in data["vulnerabilities"]
        ]
    except (KeyError, TypeError, ValueError) as error:
        raise ClientError("The answer wasn't in the expected format.") from error
    if not entries:
        raise ClientError("The list was empty.")
    texts = [text for entry in entries for text in (entry["cve_id"], entry["name"])]
    if not is_list_of(texts, str):
        raise ClientError("The answer wasn't in the expected format.")
    return entries
