# Civil

Shared identity for the SQSY family (Vigil, Jackil, Sigil, Turnstil): one
account, one org, one **site** concept across every app. A Vigil alert and
the Jackil ticket it opens point at the same site row — that's the ecosystem.

**Version:** 2026.1.0 · **Scope:** identity ONLY — users, orgs, sites,
sessions. No roles, no permissions, no licenses, no billing, ever. Roles
stay per-product. Civil never phones home.

## How apps use it (opt-in — single-container installs don't change)

1. Deploy Civil (`docker compose up -d`), create your admin + users.
2. In Django admin, add a **Registered app** per product with its callback
   redirect base (e.g. `https://vigil.lan/accounts/civil/callback`).
3. In each product, set its `*_CIVIL_URL` setting/env to point here and
   enable Civil auth.

Login flow: the app redirects to `/sso/authorize?app=<slug>&redirect_uri=…
&state=…`; Civil authenticates the browser session and redirects back with
a 60-second Ed25519-signed JWT; the app verifies it **locally** against the
cached key from `GET /api/v1/pubkey/` and starts its own normal Django
session, provisioning the user by their stable UUID (`sub`).

The handoff also carries a **hybrid post-quantum signature** (ML-DSA-65) over
the same token bytes — see [Post-quantum SSO tokens](#post-quantum-sso-tokens).
Apps that ignore it keep working unchanged.

**Civil down = no new logins.** Existing sessions in every app keep
working, monitoring never blinks. Civil is consulted at login time only.

## Endpoints

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /sso/authorize` | session | Issue the SSO handoff token (allowlisted redirects only) |
| `GET /api/v1/pubkey/` | none | The JWT verification key apps cache |
| `GET /api/v1/whoami/` | session | Current identity + orgs |
| `GET /api/v1/health/` | none | Liveness |
| `/login/`, `/logout/`, `/admin/` | — | Humans |

## Running it

```bash
# Docker (production-ish): set DJANGO_SECRET_KEY in .env first
docker compose up -d          # serves on :8100, data + JWT key in the volume

# Development
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
DJANGO_DEBUG=true .venv/bin/python manage.py migrate
DJANGO_DEBUG=true .venv/bin/python manage.py createsuperuser
DJANGO_DEBUG=true .venv/bin/python manage.py runserver

# Tests
DJANGO_DEBUG=true .venv/bin/python manage.py test
```

## Token contract (what apps verify)

60-second EdDSA JWT, audience-bound to one registered app:

```json
{
  "iss": "civil", "aud": "vigil",
  "sub": "<stable user uuid>",
  "preferred_username": "...", "email": "...", "name": "...",
  "orgs": [{"id": "...", "slug": "..."}],
  "iat": 0, "exp": 0
}
```

Every SQSY app carries the same `civilsso` client app (Vigil, Jackil, Sigil,
Turnstil): it verifies locally against the cached key, maps `sub` to a local
account via a CivilIdentity row (local PKs never change, existing usernames
are never auto-claimed), and runs its own normal Django session from there.

## Post-quantum SSO tokens

The handoff redirect carries one extra query parameter next to `token` (and
`state`):

| Parameter | What it is |
|---|---|
| `pq` | ML-DSA-65 (FIPS 204) signature over the token, base64url **without padding** |

It is a SECOND, hybrid signature over the SAME bytes — the EdDSA JWT itself is
byte-for-byte what it always was. Apps that ignore `pq` keep working exactly as
before. Once an app pins our PQ key, a handoff from Civil WITHOUT a valid PQ
signature must be rejected even if the EdDSA signature checks out (downgrade
rule).

**The contract.** The signing input is the JWT header and payload — everything
before the final `.`, i.e. `token.rsplit(".", 1)[0].encode("ascii")`. Verify the
decoded `pq` signature over exactly those bytes with the published public key
and the context string `civil-sso-v1` (ASCII). Never verify under another
context, and never sign anything else under this one.

**The key.** `GET /api/v1/pubkey/` now also returns:

```json
{
  "pq_algorithm": "ML-DSA-65",
  "pq_public_key": "<standard base64 of the 1952-byte raw public key>"
}
```

Cache it with the EdDSA PEM; both are rotated together. The ML-DSA key is
derived from Civil's Ed25519 private seed (HKDF-SHA256, info
`civil-sso-mldsa65-v1`), so there is no second secret to manage and a signing
key rotation rotates the PQ key with it — after a rotation, refetch the pubkey.

Python verifiers need `cryptography` ≥ 46:

```python
import base64
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
from cryptography.exceptions import InvalidSignature

pub = MLDSA65PublicKey.from_public_bytes(base64.b64decode(pq_public_b64))
signing_input = token.rsplit(".", 1)[0].encode("ascii")
signature = base64.urlsafe_b64decode(pq + "=" * (-len(pq) % 4))
try:
    pub.verify(signature, signing_input, context=b"civil-sso-v1")
except InvalidSignature:
    ...  # reject the handoff
```

## Two-factor sign-in

Every Civil sign-in, `/admin/` included, needs a second factor after the
password: a six-digit code from an authenticator app, a security key or
passkey tap, or one of ten one-time recovery codes. Someone without a factor
sets an authenticator up during their first sign-in and sees their recovery
codes once. Keys and passkeys are added on the Security page and need
`MFA_PUBLIC_URL` set to the https address people use. Staff can reset a
person's two-factor sign-in from that person's page in the console. Because
Civil always asks, apps treat a Civil sign-in as already two-factor.

## Security notes

- The JWT keypair is generated at Civil's first boot and lives in the DB —
  the data volume is both your identity store and your key store. Back it up.
- SSO tokens are audience-bound to one app, 60-second-lived, and only ever
  sent to admin-registered redirect bases (exact prefix match).
- This key has nothing to do with SQSY's license signing key. Different
  trust domain; Civil runs on *your* infrastructure and signs only logins.
