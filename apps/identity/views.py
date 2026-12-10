"""The whole HTTP surface: login, SSO authorize, pubkey, whoami.

Civil never phones home, holds no license logic, and is not in any app's
hot path — it is consulted at login time only. Down Civil = no new logins;
everything already logged in keeps working on the products' own sessions.
"""

from urllib.parse import urlencode, urlparse

from django.contrib.auth.decorators import login_required
from django.http import HttpResponseBadRequest, JsonResponse
from django.views.decorators.http import require_GET

from .models import RegisteredApp, SigningKeyRecord
from .pq import pq_public_b64, sign_token_pq
from .tokens import issue_sso_token


@require_GET
def pubkey(request):
    """The verification key apps cache. Public on purpose — it's a public key."""
    return JsonResponse({
        "issuer": "civil",
        "algorithm": "EdDSA",
        "public_key_pem": SigningKeyRecord.get().public_pem,
        "pq_algorithm": "ML-DSA-65",
        "pq_public_key": pq_public_b64(),
    })


def _redirect_allowed(redirect_uri: str, base: str) -> bool:
    """Component-wise allowlist check — never a raw string prefix.

    ``startswith`` on the whole URL is bypassable when the registered base
    is a bare origin: ``https://app.example@evil.net/`` and
    ``https://app.example.com.evil.net/`` both share the string prefix while
    pointing the browser at an attacker's host. Compare parsed components:
    scheme and host:port must match EXACTLY; only the path may extend, and
    only at a ``/`` boundary. Traversal segments are rejected outright.
    """
    try:
        got, want = urlparse(redirect_uri), urlparse(base)
    except ValueError:
        return False
    if got.scheme != want.scheme or got.netloc != want.netloc or not got.netloc:
        return False
    if "@" in got.netloc:  # userinfo has no business in a callback URL
        return False
    if ".." in got.path.split("/"):
        return False
    base_path = want.path.rstrip("/")
    return got.path == want.path or got.path == base_path or got.path.startswith(
        base_path + "/"
    )


@require_GET
@login_required
def authorize(request):
    """SSO handoff: ``/sso/authorize?app=vigil&redirect_uri=...&state=...``

    The redirect allowlist (RegisteredApp.redirect_base, admin-managed) is
    the security boundary — a token is only ever sent to a URL under a
    registered base, so a crafted link can't exfiltrate one. The token
    lives 60 seconds and is consumed once at the app's callback.
    """
    slug = request.GET.get("app", "")
    redirect_uri = request.GET.get("redirect_uri", "")
    state = request.GET.get("state", "")

    app = RegisteredApp.objects.filter(slug=slug, enabled=True).first()
    if app is None:
        return HttpResponseBadRequest(f"unknown or disabled app {slug!r}")
    if not _redirect_allowed(redirect_uri, app.redirect_base):
        return HttpResponseBadRequest(
            "redirect_uri is not under this app's registered redirect base"
        )

    if len(state) > 512:
        return HttpResponseBadRequest("state is too long")

    token = issue_sso_token(request.user, app.slug, state)
    sep = "&" if "?" in redirect_uri else "?"
    query = urlencode({"token": token, "state": state, "pq": sign_token_pq(token)})
    from django.shortcuts import redirect
    response = redirect(f"{redirect_uri}{sep}{query}")
    # The token is single-use and 60s-lived, but still: no caches, anywhere.
    response["Cache-Control"] = "no-store"
    return response


@require_GET
@login_required
def whoami(request):
    u = request.user
    return JsonResponse({
        "sub": str(u.id),
        "username": u.username,
        "email": u.email,
        "name": u.get_full_name(),
        "orgs": [
            {"id": str(m.org.id), "slug": m.org.slug}
            for m in u.memberships.select_related("org")
        ],
    })
