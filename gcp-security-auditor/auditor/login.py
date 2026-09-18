# auditor/login.py
import json
import os
from pathlib import Path
from google_auth_oauthlib.flow import InstalledAppFlow
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials

SCOPES = ["https://www.googleapis.com/auth/cloud-platform"]

ADC_PATH = Path.home() / ".gcp" / "application_default_credentials.json"
CLIENT_SECRETS = Path.home() / ".gcp" / "oauth_client.json"


def login():
    ADC_PATH.parent.mkdir(parents=True, exist_ok=True)

    # If credentials exist, check if they're still usable
    if ADC_PATH.exists():
        try:
            creds = Credentials.from_authorized_user_file(str(ADC_PATH), SCOPES)
            if creds.valid:
                print(f"[+] Already authenticated. Credentials at {ADC_PATH}")
                return creds
            if creds.expired and creds.refresh_token:
                try:
                    creds.refresh(Request())
                    _save(creds)
                    print(f"[+] Credentials refreshed successfully.")
                    return creds
                except Exception:
                    # Refresh failed — token revoked, delete and re-auth
                    print("[!] Existing token expired/revoked. Starting fresh login...")
                    ADC_PATH.unlink()   # delete the bad token
        except Exception:
            ADC_PATH.unlink(missing_ok=True)

    # Fresh OAuth2 browser flow
    if not CLIENT_SECRETS.exists():
        raise FileNotFoundError(
            f"OAuth client JSON not found at {CLIENT_SECRETS}\n"
            "Download it from: GCP Console → APIs & Services → Credentials"
        )

    print("[*] Opening browser for Google login...")
    flow = InstalledAppFlow.from_client_secrets_file(str(CLIENT_SECRETS), SCOPES)
    creds = flow.run_local_server(port=0, prompt="consent")
    _save(creds)
    print(f"[+] Login successful! Credentials saved to {ADC_PATH}")
    return creds


def _save(creds: Credentials):
    data = {
        "type": "authorized_user",
        "client_id": creds.client_id,
        "client_secret": creds.client_secret,
        "refresh_token": creds.refresh_token,
    }
    ADC_PATH.write_text(json.dumps(data, indent=2))


if __name__ == "__main__":
    login()