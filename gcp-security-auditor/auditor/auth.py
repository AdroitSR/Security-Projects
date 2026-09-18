# auditor/auth.py
import os
import json
import urllib.request
from pathlib import Path
from google.auth import default
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google.oauth2 import service_account
from google.auth import impersonated_credentials
from googleapiclient import discovery

SCOPES = ["https://www.googleapis.com/auth/cloud-platform"]

_ADC_PATHS = [
    Path(os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "")),
    Path.home() / ".gcp" / "application_default_credentials.json",
    Path.home() / ".config" / "gcloud" / "application_default_credentials.json",
    ]

METADATA_URL = (
    "http://metadata.google.internal/computeMetadata/v1/instance/"
    "service-accounts/default/email"
)


def _on_gce() -> bool:
    try:
        req = urllib.request.Request(
            METADATA_URL, headers={"Metadata-Flavor": "Google"}
        )
        urllib.request.urlopen(req, timeout=1)
        return True
    except Exception:
        return False


def _get_metadata(path: str) -> str:
    try:
        req = urllib.request.Request(
            f"http://metadata.google.internal/computeMetadata/v1/instance/{path}",
            headers={"Metadata-Flavor": "Google"}
        )
        return urllib.request.urlopen(req, timeout=2).read().decode()
    except Exception:
        return "unknown"


def _load_from_file(path: Path):
    data = json.loads(path.read_text())
    cred_type = data.get("type")

    if cred_type == "service_account":
        return service_account.Credentials.from_service_account_info(
            data, scopes=SCOPES
        )
    if cred_type == "authorized_user":
        creds = Credentials(
            token=None,
            refresh_token=data["refresh_token"],
            client_id=data["client_id"],
            client_secret=data["client_secret"],
            token_uri="https://oauth2.googleapis.com/token",
        )
        if not creds.valid:
            creds.refresh(Request())
        return creds
    return None


def _load_credentials():
    # Priority 1 — GCE metadata server
    if _on_gce():
        creds, _ = default(scopes=SCOPES)
        sa_email = _get_metadata("service-accounts/default/email")
        print(f"[auth] GCE metadata server — SA: {sa_email}")
        return creds

    # Priority 2 — credential files
    for path in _ADC_PATHS:
        if not path or not path.exists():
            continue
        try:
            creds = _load_from_file(path)
            if creds:
                print(f"[auth] Loaded credentials from {path}")
                return creds
        except Exception as e:
            print(f"[auth] Could not load {path}: {e}")

    # Priority 3 — google.auth.default() catchall
    try:
        creds, _ = default(scopes=SCOPES)
        print(f"[auth] Using google.auth.default()")
        return creds
    except Exception as e:
        raise RuntimeError(
            f"No credentials found.\n"
            f"Run: python3 auditor/login.py\n"
            f"Or set GOOGLE_APPLICATION_CREDENTIALS in your .env\n"
            f"Error: {e}"
        )


def get_credentials():
    impersonate_sa = os.getenv("IMPERSONATE_SA")
    base_creds = _load_credentials()

    if impersonate_sa:
        print(f"[auth] Impersonating {impersonate_sa}")
        return impersonated_credentials.Credentials(
            source_credentials=base_creds,
            target_principal=impersonate_sa,
            target_scopes=SCOPES,
            lifetime=3600,
        )
    return base_creds


def build_service(service_name: str, version: str):
    """Build a Google API client — used by all control modules."""
    return discovery.build(
        service_name, version,
        credentials=get_credentials(),
        cache_discovery=False
    )