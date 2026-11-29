"""
Text-based test harness for the XSS lab.

Launches app.py (vulnerable, then SECURE_MODE=1) in a subprocess and checks,
with plain HTTP requests, whether each injection point reflects/stores the
payload as live markup or as inert, encoded text. Pure text output - no
browser needed - so you can study the before/after at a glance.

    python test_xss.py
"""
import os
import subprocess
import sys
import time

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = "http://127.0.0.1:5000"

# A harmless marker payload. If it appears raw in the HTML, a real
# <script> would execute too; if it comes back encoded, it is inert.
PAYLOAD = "<script>MARKER_XSS</script>"
ENCODED = "&lt;script&gt;MARKER_XSS&lt;/script&gt;"


def start_app(secure: bool):
    env = dict(os.environ)
    if secure:
        env["SECURE_MODE"] = "1"
    proc = subprocess.Popen(
        [sys.executable, os.path.join(HERE, "app.py")],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(50):
        try:
            requests.get(BASE, timeout=0.5)
            return proc
        except requests.exceptions.RequestException:
            time.sleep(0.1)
    proc.terminate()
    raise RuntimeError("app did not start")


def verdict(name, injected_raw, resp_cookie_httponly=None):
    tag = "VULNERABLE" if injected_raw else "BLOCKED"
    print(f"  [{tag:10}] {name}")


def run(secure: bool):
    label = "SECURE_MODE=1 (patched)" if secure else "default (vulnerable)"
    print(f"\n=== {label} ===")
    proc = start_app(secure)
    try:
        s = requests.Session()
        s.get(BASE)  # obtain session cookie

        # 1. Reflected
        r = s.get(f"{BASE}/search", params={"q": PAYLOAD})
        raw = PAYLOAD in r.text
        verdict("Reflected  /search?q=", raw)

        # 2. Stored
        s.post(f"{BASE}/guestbook/reset")
        s.post(f"{BASE}/guestbook", data={"author": "attacker", "body": PAYLOAD})
        r = s.get(f"{BASE}/guestbook")
        raw = PAYLOAD in r.text
        verdict("Stored     /guestbook", raw)

        # 3. DOM sink (inspect the client script the server ships)
        js = s.get(f"{BASE}/static/welcome.js").text
        uses_innerhtml = "innerHTML" in js
        verdict("DOM sink   /welcome (innerHTML)", uses_innerhtml)

        # Cookie protection + CSP
        setcookie = s.get(BASE).headers.get("Set-Cookie", "")
        httponly = "HttpOnly" in setcookie
        csp = "Content-Security-Policy" in s.get(BASE).headers
        print(f"  cookie HttpOnly: {httponly}   CSP header: {csp}")
    finally:
        proc.terminate()
        proc.wait()


if __name__ == "__main__":
    print("Marker payload:", PAYLOAD)
    print("Encoded form  :", ENCODED)
    run(secure=False)
    run(secure=True)
    print("\nIn vulnerable mode the payload lands raw in the HTML, so a browser")
    print("would execute it. In secure mode output encoding, HttpOnly and CSP")
    print("each stop it. Run attacker_server.py + a browser for live cookie capture.")
