"""Hybrid post-quantum signatures over the SSO handoff token (phase pq.1).

The Ed25519 JWT is unchanged; ML-DSA-65 (FIPS 204) signs the same bytes as a
SECOND signature, published alongside it so apps that know about PQ can verify
both and old apps keep verifying only EdDSA.

The ML-DSA key is derived from the Ed25519 private seed — no new secret to
manage, and rotating the signing key rotates the PQ key with it. Server-side
signers may import ML-DSA at module level (see the pq conventions).
"""

from __future__ import annotations

import base64
from functools import lru_cache

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .models import SigningKeyRecord

#: Names what the ML-DSA key is for; never reuse it across payload kinds.
KEY_DERIVATION_LABEL = b"civil-sso-mldsa65-v1"
#: Every SSO-token ML-DSA signature is made under this context.
SSO_SIGNATURE_CONTEXT = b"civil-sso-v1"


@lru_cache(maxsize=4)
def _derive(private_pem: str):
    # Keyed on the signing record's private PEM so a rotated key derives a new
    # PQ key. invalidate_caches() forces re-derivation — tests rotate the
    # record within one process and the auto-generated PEM is long enough
    # that LRU eviction alone cannot cover it.
    ed25519 = serialization.load_pem_private_key(private_pem.encode(), password=None)
    seed = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=KEY_DERIVATION_LABEL,
    ).derive(ed25519.private_bytes_raw())
    return MLDSA65PrivateKey.from_seed_bytes(seed)


def invalidate_caches() -> None:
    """Drop the cached PQ key. Call after rotating SigningKeyRecord."""
    _derive.cache_clear()


def pq_key():
    """The MLDSA65 private key derived from Civil's Ed25519 signing seed."""
    return _derive(SigningKeyRecord.get().private_pem)


def pq_public_b64() -> str:
    """Standard base64 of the 1952-byte raw ML-DSA-65 public key."""
    return base64.b64encode(pq_key().public_key().public_bytes_raw()).decode("ascii")


def token_signing_input(token: str) -> bytes:
    """The JWT header and payload — everything before the EdDSA signature."""
    return token.rsplit(".", 1)[0].encode("ascii")


def sign_token_pq(token: str) -> str:
    """base64url (no padding) ML-DSA-65 signature over the token's signing input."""
    signature = pq_key().sign(token_signing_input(token), context=SSO_SIGNATURE_CONTEXT)
    return base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")
