"""Hands the Home Assistant sign-in over to mail-analyzer.

The Supervisor serves this app through Ingress only: it checks the Home Assistant session, removes
``X-Remote-User-*`` headers a browser sends and sets them itself. This server therefore

* accepts requests only from the Supervisor's network (the TCP peer, never ``X-Forwarded-For``),
* refuses requests without ``X-Remote-User-Id``,
* signs a one-time token for that user (Ed25519, format in mail-analyzer's
  ``docs/HOME_ASSISTANT.md``) only when the browser asks for it from this page (``/go``), and
* sends the browser to ``<mail-analyzer>/login/ha?token=…``.

The private key is made on the first start and stays in ``/data``; mail-analyzer only gets the
public key. Tokens are never logged.
"""

from __future__ import annotations

import base64
import html
import ipaddress
import json
import logging
import os
import re
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from aiohttp import web
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

log = logging.getLogger("mail_analyzer_login")
KEY = web.AppKey("key", Ed25519PrivateKey)

DATA = Path(os.environ.get("APP_DATA", "/data"))
OPTIONS = DATA / "options.json"
KEY_FILE = DATA / "ed25519_private.pem"
# the Supervisor's network (hassio); tests and special setups may set another list
TRUSTED = [ipaddress.ip_network(n.strip()) for n in
           os.environ.get("APP_TRUSTED_NETS", "172.30.32.0/23").split(",") if n.strip()]
PORT = int(os.environ.get("APP_PORT", "8099"))
MAX_USER_ID = 128
_PATH = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]{0,500}$")

SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; "
                               "script-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'",
}


# ------------------------------------------------------------------ options and key
class OptionError(ValueError):
    pass


@dataclass(frozen=True)
class Options:
    url: str = ""                 # also the token's "aud"
    open_in: str = "window"
    start_page: str = ""


def norm_url(text: str) -> str:
    """scheme://host[:port] like mail-analyzer stores it; empty stays empty."""
    value = " ".join((text or "").split()).rstrip("/")
    if not value:
        return ""
    parts = urlsplit(value)
    if parts.scheme not in ("https", "http") or not parts.hostname or parts.path or parts.query \
            or parts.fragment or parts.username or parts.password or len(value) > 256:
        raise OptionError("mail_analyzer_url must look like https://name[:port] (no path, no trailing /)")
    return value


def norm_start_page(text: str) -> str:
    value = (text or "").strip()
    if not value:
        return ""
    if not _PATH.match(value) or value.startswith("//") or "\\" in value:
        raise OptionError("start_page must be a local path such as /status")
    return value


def load_options(path: Path | None = None) -> Options:
    try:
        raw = json.loads((path or OPTIONS).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return Options()
    if not isinstance(raw, dict):
        raise OptionError("options.json is not an object")
    open_in = raw.get("open_in") or "window"
    if open_in not in ("window", "tab"):
        raise OptionError("open_in must be window or tab")
    return Options(norm_url(str(raw.get("mail_analyzer_url") or "")), open_in,
                   norm_start_page(str(raw.get("start_page") or "")))


def load_key(path: Path | None = None) -> Ed25519PrivateKey:
    """The app's private key; made on the first start (readable for this app only)."""
    path = path or KEY_FILE
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"{path} is not an Ed25519 key")
        return key
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    log.info("made a new signing key")
    return key


def public_pem(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo).decode()


# ------------------------------------------------------------------ token
def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_token(key: Ed25519PrivateKey, user_id: str, audience: str, now: float | None = None) -> str:
    """JWS compact (alg EdDSA): sub, aud, iat, jti – see mail-analyzer's docs/HOME_ASSISTANT.md."""
    head = _b64(json.dumps({"alg": "EdDSA", "typ": "JWT"}, separators=(",", ":")).encode())
    body = _b64(json.dumps({"sub": user_id, "aud": audience, "iat": int(now if now is not None else time.time()),
                            "jti": _b64(secrets.token_bytes(16))}, separators=(",", ":")).encode())
    return f"{head}.{body}.{_b64(key.sign(f'{head}.{body}'.encode()))}"


# ------------------------------------------------------------------ requests
def _from_supervisor(request: web.Request) -> bool:
    peer = request.transport.get_extra_info("peername") if request.transport else None
    try:
        ip = ipaddress.ip_address(peer[0]) if peer else None
    except ValueError:
        return False
    if ip is not None and ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip is not None and any(ip in net for net in TRUSTED)


def _user_id(request: web.Request) -> str | None:
    value = request.headers.get("X-Remote-User-Id", "")
    if not value or len(value) > MAX_USER_ID or not value.isprintable() or value != value.strip():
        return None
    return value


def _german(request: web.Request) -> bool:
    return request.headers.get("Accept-Language", "").lower().startswith("de")


def _page(request: web.Request, title: str, body: str, status: int = 200) -> web.Response:
    lang = "de" if _german(request) else "en"
    doc = f"""<!doctype html><html lang="{lang}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>{html.escape(title)}</title>
<style>body{{font:16px/1.5 system-ui,sans-serif;margin:0;display:grid;place-items:center;min-height:100vh;
background:#f6f7f9;color:#1d2330}}main{{max-width:34rem;padding:2rem;text-align:center}}
img{{width:72px;height:72px}}a.btn{{display:inline-block;margin-top:1rem;padding:.7rem 1.4rem;border-radius:.6rem;
background:#2f6fde;color:#fff;text-decoration:none;font-weight:600}}pre{{text-align:left;white-space:pre-wrap;
word-break:break-all;background:#fff;border:1px solid #d6dae1;border-radius:.5rem;padding:.8rem;font-size:13px}}
.muted{{color:#5b6475;font-size:14px}}@media(prefers-color-scheme:dark){{body{{background:#111418;color:#e6e9ef}}
pre{{background:#1b1f26;border-color:#323844}}.muted{{color:#9aa3b2}}}}</style></head>
<body><main><img src="logo.png" alt="">{body}</main></body></html>"""
    return web.Response(text=doc, status=status, content_type="text/html", headers=SECURITY_HEADERS)


def _refuse(request: web.Request, status: int, reason: str) -> web.Response:
    log.warning("refused (%s): %s", status, reason)
    de = _german(request)
    text = ("Die Anmeldung über Home Assistant ist hier nicht möglich." if de
            else "Signing in through Home Assistant is not possible here.")
    return _page(request, "mail-analyzer", f"<h1>mail-analyzer</h1><p>{text}</p>", status)


def _guard(request: web.Request) -> tuple[str | None, web.Response | None]:
    if not _from_supervisor(request):
        return None, _refuse(request, 403, "request not from the Supervisor network")
    user = _user_id(request)
    if user is None:
        return None, _refuse(request, 401, "no Home Assistant user in the request")
    return user, None


def companion_app(request: web.Request) -> bool:
    """The Home Assistant companion app: "Home Assistant/2025.x (io.robbie.HomeAssistant …)"
    on iOS and macOS, "Home Assistant/…" on Android."""
    return "Home Assistant/" in request.headers.get("User-Agent", "")


async def index(request: web.Request) -> web.Response:
    user, refused = _guard(request)
    if refused:
        return refused
    de = _german(request)
    try:
        opts = load_options()
    except OptionError as exc:
        log.error("configuration: %s", exc)
        opts = None
    if opts is None or not opts.url:
        pem = html.escape(public_pem(request.app[KEY]))
        intro = ("Noch nicht eingerichtet. Trage in der Konfiguration dieser App die Adresse von mail-analyzer "
                 "ein und in mail-analyzer unter Einstellungen → Sicherheit → Anmeldung über Home Assistant "
                 "diesen öffentlichen Schlüssel:" if de else
                 "Not set up yet. Enter the address of mail-analyzer in this app's configuration, and this "
                 "public key in mail-analyzer under Settings → Security → Sign-in through Home Assistant:")
        uid = ("Deine Home-Assistant-Benutzer-ID (zum Verknüpfen):" if de
               else "Your Home Assistant user id (to link it):")
        return _page(request, "mail-analyzer", f"<h1>mail-analyzer</h1><p>{intro}</p><pre>{pem}</pre>"
                     f"<p class=muted>{uid}</p><pre>{html.escape(user)}</pre>")
    label = "mail-analyzer öffnen" if de else "Open mail-analyzer"
    hint = (f"Öffnet {html.escape(opts.url)} und meldet dich mit deinem Home-Assistant-Benutzer an." if de
            else f"Opens {html.escape(opts.url)} and signs you in with your Home Assistant user.")
    # the Home Assistant app (iPhone, Android) opens a new tab without the Home Assistant
    # session: there the sign-in never arrives – always this window
    open_in = "window" if companion_app(request) else opts.open_in
    target = ' target="_blank" rel="noopener noreferrer"' if open_in == "tab" else ""
    auto = '<script src="go.js"></script>' if open_in == "window" else ""
    return _page(request, "mail-analyzer",
                 f'<h1>mail-analyzer</h1><p class=muted>{hint}</p>'
                 f'<a class="btn" id="go" href="go"{target}>{label}</a>{auto}')


async def go_js(request: web.Request) -> web.Response:
    # the whole Home Assistant window moves to mail-analyzer (Ingress pages are framed by HA)
    js = ('(function(){var a=document.getElementById("go");if(!a)return;var u=new URL(a.getAttribute("href"),'
          'location.href).href;try{window.top.location.replace(u)}catch(e){location.replace(u)}})();')
    return web.Response(text=js, content_type="application/javascript", headers=SECURITY_HEADERS)


async def logo(request: web.Request) -> web.FileResponse:
    return web.FileResponse(Path(__file__).with_name("logo.png"), headers=SECURITY_HEADERS)


async def go(request: web.Request) -> web.Response:
    user, refused = _guard(request)
    if refused:
        return refused
    # only from this app's own page – another site can't start the hand-over
    site = request.headers.get("Sec-Fetch-Site")
    if site not in (None, "same-origin"):
        return _refuse(request, 403, f"Sec-Fetch-Site {site}")
    try:
        opts = load_options()
    except OptionError as exc:
        return _refuse(request, 500, f"configuration: {exc}")
    if not opts.url:
        raise web.HTTPSeeOther("./")
    token = make_token(request.app[KEY], user, opts.url)
    query = {"token": token}
    if opts.start_page:
        query["next"] = opts.start_page
    log.info("handed over a sign-in to %s", opts.url)
    raise web.HTTPSeeOther(f"{opts.url}/login/ha?{urlencode(query)}", headers=SECURITY_HEADERS)


def make_app(key: Ed25519PrivateKey | None = None) -> web.Application:
    app = web.Application()
    app[KEY] = key or load_key()
    app.router.add_get("/", index)
    app.router.add_get("/go", go)
    app.router.add_get("/go.js", go_js)
    app.router.add_get("/logo.png", logo)
    return app


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    app = make_app()
    log.info("public key for mail-analyzer:\n%s", public_pem(app[KEY]))
    try:
        opts = load_options()
        log.info("mail-analyzer address: %s", opts.url or "(not set)")
    except OptionError as exc:
        log.error("configuration: %s", exc)
    web.run_app(app, host="0.0.0.0", port=PORT, access_log=None, print=None)


if __name__ == "__main__":
    main()
