import base64
import time
from urllib.parse import parse_qs, urlparse

import jwt as pyjwt
from cryptography.exceptions import InvalidSignature
from django.test import TestCase

from .models import Org, OrgMembership, RegisteredApp, SigningKeyRecord, User
from .pq import invalidate_caches, sign_token_pq, token_signing_input
from .tokens import issue_sso_token, verify_token


class KeyTests(TestCase):
    def test_key_generated_once_and_persisted(self):
        first = SigningKeyRecord.get()
        second = SigningKeyRecord.get()
        self.assertEqual(first.pk, second.pk)
        self.assertEqual(SigningKeyRecord.objects.count(), 1)
        self.assertIn("BEGIN PUBLIC KEY", first.public_pem)


class TokenTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("alice", email="a@example.com",
                                             password="x", first_name="Alice")
        org = Org.objects.create(name="Acme", slug="acme")
        OrgMembership.objects.create(user=self.user, org=org)

    def test_round_trip_carries_identity(self):
        claims = verify_token(issue_sso_token(self.user, "vigil"), "vigil")
        self.assertEqual(claims["sub"], str(self.user.id))
        self.assertEqual(claims["aud"], "vigil")
        self.assertEqual(claims["iss"], "civil")
        self.assertEqual(claims["orgs"][0]["slug"], "acme")

    def test_state_defaults_to_empty(self):
        claims = verify_token(issue_sso_token(self.user, "vigil"), "vigil")
        self.assertEqual(claims["state"], "")

    def test_token_carries_state_and_unique_jti(self):
        first = verify_token(issue_sso_token(self.user, "vigil", "s1"), "vigil")
        second = verify_token(issue_sso_token(self.user, "vigil", "s1"), "vigil")
        self.assertEqual(first["state"], "s1")
        self.assertEqual(second["state"], "s1")
        self.assertTrue(first["jti"])
        self.assertTrue(second["jti"])
        self.assertNotEqual(first["jti"], second["jti"])

    def test_wrong_audience_rejected(self):
        token = issue_sso_token(self.user, "vigil")
        with self.assertRaises(pyjwt.InvalidAudienceError):
            verify_token(token, "jackil")

    def test_expired_token_rejected(self):
        token = issue_sso_token(self.user, "vigil")
        payload = pyjwt.decode(token, options={"verify_signature": False},
                               audience="vigil")
        self.assertLessEqual(payload["exp"] - time.time(), 60 + 1)
        # Simulate expiry by verifying with no leeway at a future time: craft
        # a token that is already expired instead of sleeping.
        expired = pyjwt.encode(
            {**payload, "iat": payload["iat"] - 3600, "exp": payload["iat"] - 3540},
            SigningKeyRecord.get().private_pem, algorithm="EdDSA",
        )
        with self.assertRaises(pyjwt.ExpiredSignatureError):
            verify_token(expired, "vigil")


class SsoAuthorizeTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("alice", password="x")
        self.app = RegisteredApp.objects.create(
            slug="vigil", name="Vigil",
            redirect_base="https://vigil.example.com/accounts/civil/callback",
        )
        self.client.force_login(self.user)

    def test_happy_path_redirects_with_token_and_state(self):
        resp = self.client.get("/sso/authorize", {
            "app": "vigil",
            "redirect_uri": "https://vigil.example.com/accounts/civil/callback",
            "state": "abc123",
        })
        self.assertEqual(resp.status_code, 302)
        q = parse_qs(urlparse(resp["Location"]).query)
        self.assertEqual(q["state"], ["abc123"])
        claims = verify_token(q["token"][0], "vigil")
        self.assertEqual(claims["sub"], str(self.user.id))
        self.assertEqual(claims["state"], "abc123")
        self.assertTrue(claims["jti"])
        self.assertEqual(resp["Cache-Control"], "no-store")

    def test_overlong_state_is_400(self):
        resp = self.client.get("/sso/authorize", {
            "app": "vigil",
            "redirect_uri": "https://vigil.example.com/accounts/civil/callback",
            "state": "x" * 513,
        })
        self.assertEqual(resp.status_code, 400)
        self.assertNotIn("Location", resp.headers)

    def test_state_of_512_is_fine(self):
        resp = self.client.get("/sso/authorize", {
            "app": "vigil",
            "redirect_uri": "https://vigil.example.com/accounts/civil/callback",
            "state": "x" * 512,
        })
        self.assertEqual(resp.status_code, 302)

    def test_unknown_app_is_400(self):
        resp = self.client.get("/sso/authorize", {
            "app": "evil", "redirect_uri": "https://vigil.example.com/x"})
        self.assertEqual(resp.status_code, 400)

    def test_disabled_app_is_400(self):
        self.app.enabled = False
        self.app.save()
        resp = self.client.get("/sso/authorize", {
            "app": "vigil",
            "redirect_uri": "https://vigil.example.com/accounts/civil/callback"})
        self.assertEqual(resp.status_code, 400)

    def test_redirect_outside_allowlist_is_400(self):
        for bad in (
            "https://attacker.example.com/steal",
            "https://vigil.example.com.attacker.net/accounts/civil/callback",
            "http://vigil.example.com/accounts/civil/callback",  # scheme downgrade
            "https://vigil.example.com@evil.net/accounts/civil/callback",  # userinfo
            "https://vigil.example.com/accounts/civil/callback/../../steal",  # traversal
            "https://vigil.example.com/accounts/civil/callbackevil",  # non-/ boundary
        ):
            resp = self.client.get("/sso/authorize",
                                   {"app": "vigil", "redirect_uri": bad})
            self.assertEqual(resp.status_code, 400, bad)

    def test_anonymous_is_sent_to_login(self):
        self.client.logout()
        resp = self.client.get("/sso/authorize", {
            "app": "vigil",
            "redirect_uri": "https://vigil.example.com/accounts/civil/callback"})
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login/", resp["Location"])


class PQTokenTests(TestCase):
    """Hybrid ML-DSA-65 signature alongside the unchanged EdDSA JWT."""

    def setUp(self):
        self.org = Org.objects.create(name="Acme", slug="acme")
        self.user = User.objects.create_user(username="ada", password="pw")
        OrgMembership.objects.create(user=self.user, org=self.org)
        RegisteredApp.objects.create(
            slug="vigil", name="Vigil",
            redirect_base="https://vigil.example.com/accounts/civil/callback",
        )
        self.client.force_login(self.user)
        # The signing key differs per test database (generated PEM); clearing
        # the PQ cache keeps this class independent of execution order.
        invalidate_caches()

    @staticmethod
    def _public_key_from_b64(raw_b64: str):
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

        return MLDSA65PublicKey.from_public_bytes(base64.b64decode(raw_b64))

    def test_pubkey_publishes_stable_pq_key(self):
        resp = self.client.get("/api/v1/pubkey/")
        body = resp.json()
        self.assertEqual(body["pq_algorithm"], "ML-DSA-65")
        decoded = base64.b64decode(body["pq_public_key"])
        self.assertEqual(len(decoded), 1952)
        again = self.client.get("/api/v1/pubkey/").json()["pq_public_key"]
        self.assertEqual(again, body["pq_public_key"])

    def test_pq_key_changes_when_signing_key_changes(self):
        before = self.client.get("/api/v1/pubkey/").json()["pq_public_key"]
        SigningKeyRecord.objects.all().delete()
        invalidate_caches()  # a rotation must not serve the old PQ key
        after = self.client.get("/api/v1/pubkey/").json()["pq_public_key"]
        self.assertNotEqual(before, after)
        self.assertEqual(len(base64.b64decode(after)), 1952)

    def test_authorize_redirect_pq_verifies_with_published_key(self):
        resp = self.client.get("/sso/authorize", {
            "app": "vigil",
            "redirect_uri": "https://vigil.example.com/accounts/civil/callback",
            "state": "abc123",
        })
        self.assertEqual(resp.status_code, 302)
        q = parse_qs(urlparse(resp["Location"]).query)
        token, pq_sig = q["token"][0], q["pq"][0]
        # Raw ML-DSA-65 signature; base64url is padded only on decode here.
        self.assertEqual(
            len(base64.urlsafe_b64decode(pq_sig + "=" * (-len(pq_sig) % 4))), 3309
        )

        published = self.client.get("/api/v1/pubkey/").json()["pq_public_key"]
        pub = self._public_key_from_b64(published)
        signing_input = token.rsplit(".", 1)[0].encode("ascii")
        signature = base64.urlsafe_b64decode(pq_sig + "=" * (-len(pq_sig) % 4))
        self.assertNotIn("=", pq_sig)
        pub.verify(signature, signing_input, context=b"civil-sso-v1")

    def test_pq_signature_fails_under_a_different_context(self):
        token = issue_sso_token(self.user, "vigil", "abc123")
        pq_sig = sign_token_pq(token)
        pub = self._public_key_from_b64(
            self.client.get("/api/v1/pubkey/").json()["pq_public_key"]
        )
        signing_input = token.rsplit(".", 1)[0].encode("ascii")
        signature = base64.urlsafe_b64decode(pq_sig + "=" * (-len(pq_sig) % 4))
        with self.assertRaises(InvalidSignature):
            pub.verify(signature, signing_input, context=b"other-context")

    def test_token_is_unchanged_by_the_pq_signature(self):
        token = issue_sso_token(self.user, "vigil", "abc123")
        # The JWT is byte-for-byte what it was: still a plain EdDSA signature
        # over header.payload, verified by the unmodified check apps do.
        signing_input = token.rsplit(".", 1)[0]
        claims = verify_token(token, "vigil")
        self.assertEqual(claims["sub"], str(self.user.id))
        self.assertEqual(signing_input.encode("ascii"), token_signing_input(token))

    def test_redirect_url_stays_under_8kib(self):
        resp = self.client.get("/sso/authorize", {
            "app": "vigil",
            "redirect_uri": "https://vigil.example.com/accounts/civil/callback",
            "state": "x" * 512,
        })
        self.assertEqual(resp.status_code, 302)
        self.assertLess(len(resp["Location"]), 8192)
        # The unchanged JWT is still there and still verifies as plain EdDSA.
        q = parse_qs(urlparse(resp["Location"]).query)
        claims = verify_token(q["token"][0], "vigil")
        self.assertEqual(claims["state"], "x" * 512)


class EndpointTests(TestCase):
    def test_pubkey_is_public_and_pem(self):
        resp = self.client.get("/api/v1/pubkey/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("BEGIN PUBLIC KEY", resp.json()["public_key_pem"])

    def test_whoami_requires_login(self):
        self.assertEqual(self.client.get("/api/v1/whoami/").status_code, 302)

    def test_health(self):
        self.assertEqual(self.client.get("/api/v1/health/").json()["status"], "ok")
