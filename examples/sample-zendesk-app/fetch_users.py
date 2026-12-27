import os
import requests

SUBDOMAIN = "samplehelp"
EMAIL = os.environ.get("ZENDESK_EMAIL", "ops@example.com")
TOKEN = os.environ.get("ZENDESK_TOKEN", "")


def fetch_users(start_time: int):
    url = f"https://{SUBDOMAIN}.zendesk.com/api/v2/incremental/users.json?start_time={start_time}"
    return requests.get(url, auth=(f"{EMAIL}/token", TOKEN))


def fetch_organizations(start_time: int):
    url = f"https://{SUBDOMAIN}.zendesk.com/api/v2/incremental/organizations.json?start_time={start_time}"
    return requests.get(url, auth=(f"{EMAIL}/token", TOKEN))
