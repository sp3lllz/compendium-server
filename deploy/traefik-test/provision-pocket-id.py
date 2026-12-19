#!/usr/bin/env python3
"""Creates a user, an OIDC client for Compendium and a one-time login link in a test Pocket ID."""
import json, ssl, sys, urllib.request

BASE, CA, KEY, APP = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
ctx = ssl.create_default_context(cafile=CA)

def call(method, path, body=None):
    req = urllib.request.Request(BASE + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"X-API-Key": KEY, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, context=ctx) as r:
        raw = r.read()
        return json.loads(raw) if raw else {}

user = call("POST", "/api/admin/users", {"username": "pat", "email": "pat@example.com", "firstName": "Pat", "lastName": "Tester", "displayName": "Pat Tester", "isAdmin": True, "emailVerified": True})
client = call("POST", "/api/admin/clients", {"name": "Compendium", "callbackURLs": [f"{APP}/v1/auth/oidc/callback"], "isPublic": False, "pkceEnabled": True, "skipConsent": True})
secret = call("POST", f"/api/admin/clients/{client['id']}/secrets", {})
tok = call("POST", f"/api/admin/users/{user['id']}/one-time-access-token", {})
print(json.dumps({"user": user["id"], "client_id": client["id"], "secret_raw": secret, "token": tok}))
