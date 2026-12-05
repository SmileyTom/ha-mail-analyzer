"""Tests for the hand-over app (aiohttp test client, no Home Assistant needed)."""

from __future__ import annotations

import base64
import json
import os
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

APP = Path(__file__).resolve().parents[1] / "mail_analyzer_login" / "app"
sys.path.insert(0, str(APP))
os.environ.setdefault("APP_TRUSTED_NETS", "127.0.0.0/8")

import server  # noqa: E402

UID = "0123456789abcdef0123456789abcdef"
URL = "https://mail.example.org"


def _b64d(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


@pytest.fixture
def options(tmp_path, monkeypatch):
    path = tmp_path / "options.json"
    monkeypatch.setattr(server, "OPTIONS", path)

    def write(**values):
        path.write_text(json.dumps({"mail_analyzer_url": URL, "open_in": "window", "start_page": "", **values}))
    write()
    return write


@pytest.fixture
def key():
    return Ed25519PrivateKey.generate()


@pytest.fixture
async def client(aiohttp_client, key, options):
    return await aiohttp_client(server.make_app(key))


H = {"X-Remote-User-Id": UID}


# ------------------------------------------------------------------ guard
async def test_without_user_header_refused(client):
    resp = await client.get("/go", allow_redirects=False)
    assert resp.status == 401
    assert "token" not in resp.headers.get("Location", "")


@pytest.mark.parametrize("value", ["", "a" * 129, "bad\x00id", "zeile\numbruch"])
async def test_odd_user_ids_refused(client, value):
    if "\n" in value or "\x00" in value:
        pytest.skip("the HTTP client refuses control characters itself")
    resp = await client.get("/go", headers={"X-Remote-User-Id": value}, allow_redirects=False)
    assert resp.status == 401


async def test_only_from_supervisor_network(aiohttp_client, key, options, monkeypatch):
    monkeypatch.setattr(server, "TRUSTED", [server.ipaddress.ip_network("172.30.32.0/23")])
    client = await aiohttp_client(server.make_app(key))
    resp = await client.get("/go", headers={**H, "X-Forwarded-For": "172.30.32.2"}, allow_redirects=False)
    assert resp.status == 403              # the TCP peer counts, never X-Forwarded-For


async def test_cross_site_hand_over_refused(client):
    resp = await client.get("/go", headers={**H, "Sec-Fetch-Site": "cross-site"}, allow_redirects=False)
    assert resp.status == 403
    resp = await client.get("/go", headers={**H, "Sec-Fetch-Site": "same-site"}, allow_redirects=False)
    assert resp.status == 403


# ------------------------------------------------------------------ hand-over
async def test_go_redirects_with_signed_token(client, key):
    resp = await client.get("/go", headers={**H, "Sec-Fetch-Site": "same-origin"}, allow_redirects=False)
    assert resp.status == 303
    loc = urlsplit(resp.headers["Location"])
    assert f"{loc.scheme}://{loc.netloc}" == URL and loc.path == "/login/ha"
    query = parse_qs(loc.query)
    assert "next" not in query
    token = query["token"][0]
    head, body, sig = token.split(".")
    assert json.loads(_b64d(head)) == {"alg": "EdDSA", "typ": "JWT"}
    claims = json.loads(_b64d(body))
    assert claims["sub"] == UID and claims["aud"] == URL
    assert abs(claims["iat"] - time.time()) < 5
    assert 16 <= len(claims["jti"]) <= 128
    key.public_key().verify(_b64d(sig), f"{head}.{body}".encode())
    assert resp.headers["Cache-Control"] == "no-store"
    assert resp.headers["Referrer-Policy"] == "no-referrer"


async def test_every_token_has_a_new_nonce(client):
    jtis = set()
    for _ in range(5):
        resp = await client.get("/go", headers=H, allow_redirects=False)
        token = parse_qs(urlsplit(resp.headers["Location"]).query)["token"][0]
        jtis.add(json.loads(_b64d(token.split(".")[1]))["jti"])
    assert len(jtis) == 5


async def test_start_page_is_passed_on(client, options):
    options(start_page="/status")
    resp = await client.get("/go", headers=H, allow_redirects=False)
    assert parse_qs(urlsplit(resp.headers["Location"]).query)["next"] == ["/status"]


async def test_unconfigured_shows_public_key_and_user_id(client, options, key):
    options(mail_analyzer_url="")
    resp = await client.get("/", headers=H)
    text = await resp.text()
    assert resp.status == 200
    assert server.public_pem(key).splitlines()[1] in text
    assert UID in text
    resp = await client.get("/go", headers=H, allow_redirects=False)
    assert resp.status == 303 and "token" not in resp.headers["Location"]


async def test_index_window_and_tab(client, options):
    resp = await client.get("/", headers=H)
    text = await resp.text()
    assert 'href="go"' in text and "go.js" in text and 'target="_blank"' not in text
    options(open_in="tab")
    text = await (await client.get("/", headers=H)).text()
    assert 'target="_blank"' in text and "go.js" not in text
    assert "script-src 'self'" in (await client.get("/", headers=H)).headers["Content-Security-Policy"]


async def test_companion_app_always_opens_in_this_window(client, options):
    """A new tab of the Home Assistant app has no Home Assistant session (iPhone):
    the option "tab" does not apply there – browsers keep it."""
    options(open_in="tab")
    ios = "Home Assistant/2025.11 (io.robbie.HomeAssistant; build:1; iOS 18.1.0) Mozilla/5.0 (iPhone)"
    text = await (await client.get("/", headers={**H, "User-Agent": ios})).text()
    assert "go.js" in text and 'target="_blank"' not in text
    android = "Mozilla/5.0 (Linux; Android 14) Chrome/130 Mobile Safari/537.36 Home Assistant/2025.11.1-1"
    text = await (await client.get("/", headers={**H, "User-Agent": android})).text()
    assert "go.js" in text and 'target="_blank"' not in text
    desktop = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/18.1 Safari/605.1.15"
    text = await (await client.get("/", headers={**H, "User-Agent": desktop})).text()
    assert 'target="_blank"' in text and "go.js" not in text


async def test_page_language(client):
    text = await (await client.get("/", headers={**H, "Accept-Language": "de-DE,de;q=0.9"})).text()
    assert "mail-analyzer öffnen" in text
    text = await (await client.get("/", headers={**H, "Accept-Language": "en"})).text()
    assert "Open mail-analyzer" in text


async def test_broken_configuration_never_hands_over(client, options):
    options(mail_analyzer_url="https://mail.example.org/path")
    resp = await client.get("/go", headers=H, allow_redirects=False)
    assert resp.status == 500 and "Location" not in resp.headers


# ------------------------------------------------------------------ options and key
@pytest.mark.parametrize("value, expected", [
    ("https://mail.example.org/", "https://mail.example.org"),
    (" http://192.168.1.20:8081 ", "http://192.168.1.20:8081"),
    ("", ""),
])
def test_norm_url_ok(value, expected):
    assert server.norm_url(value) == expected


@pytest.mark.parametrize("value", ["mail.example.org", "ftp://x", "https://x/y", "https://u:p@x",
                                   "https://x?a=1", "https://x#f", "javascript:alert(1)"])
def test_norm_url_refused(value):
    with pytest.raises(server.OptionError):
        server.norm_url(value)


@pytest.mark.parametrize("value", ["//evil.example", "https://evil.example", "status", "/\\evil", "/a b"])
def test_start_page_refused(value):
    with pytest.raises(server.OptionError):
        server.norm_start_page(value)


def test_key_made_once_and_private(tmp_path):
    path = tmp_path / "k.pem"
    first = server.load_key(path)
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    assert server.public_pem(server.load_key(path)) == server.public_pem(first)


# ------------------------------------------------------------------ against mail-analyzer itself
def test_mail_analyzer_accepts_the_token(key):
    halogin = pytest.importorskip("mailanalyzer.halogin")
    settings = halogin.HaSettings(enabled=True, public_key=halogin.normalize_public_key(server.public_pem(key)),
                                 audience=URL)
    token = server.make_token(key, UID, URL)
    claims = halogin.verify_token(token, settings)
    assert claims.sub == UID
    with pytest.raises(halogin.HaTokenError):
        halogin.verify_token(server.make_token(key, UID, "https://other.example.org"), settings)
    with pytest.raises(halogin.HaTokenError):
        halogin.verify_token(server.make_token(key, UID, URL, now=time.time() - 120), settings)
    with pytest.raises(halogin.HaTokenError):
        halogin.verify_token(server.make_token(Ed25519PrivateKey.generate(), UID, URL), settings)
