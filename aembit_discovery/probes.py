"""Optional network probes (disabled with --offline).

* verify_cimd()    fetch each candidate CIMD URL and confirm the served
                   document's client_id equals the URL (the rule Aembit enforces)
* discover_oauth() read RFC 9728 / RFC 8414 metadata for a remote MCP server so
                   the report can say whether it requires auth and which
                   authorization server it uses

Only unauthenticated GET requests to well-known metadata paths and to the MCP
URL itself are made. No credentials found on the host are ever sent.
"""

from __future__ import annotations

import json
import re
import ssl
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

from . import __version__

UA = f"aembit-agent-discovery/{__version__}"
_CTX = ssl.create_default_context()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _get(url: str, timeout: float = 6, follow: bool = True, accept: str = "application/json"):
    handlers = [urllib.request.HTTPSHandler(context=_CTX)]
    if not follow:
        handlers.append(_NoRedirect())
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": accept})
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read(65536)
    except urllib.error.HTTPError as e:
        try:
            body = e.read(65536)
        except Exception:
            body = b""
        return e.code, dict(e.headers or {}), body
    except Exception as e:  # DNS, TLS, timeout
        return None, {}, str(e).encode()


def _json(body: bytes):
    try:
        return json.loads(body.decode("utf-8", "replace"))
    except Exception:
        return None


def verify_cimd(candidates: dict[str, dict]) -> dict[str, dict]:
    def one(item):
        agent, c = item
        status, headers, body = _get(c["url"], follow=False)
        doc = _json(body) if status == 200 else None
        ctype = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
        ok = bool(doc) and doc.get("client_id") == c["url"] and "application/json" in ctype
        res = {"url": c["url"], "verified": ok, "http_status": status}
        if doc:
            res["client_name"] = doc.get("client_name")
            res["redirect_uris"] = doc.get("redirect_uris")
        if not ok:
            res["reason"] = ("client_id mismatch" if doc else f"HTTP {status}" if status else body.decode()[:120])
        return agent, res

    with ThreadPoolExecutor(8) as ex:
        return dict(ex.map(one, candidates.items()))


def _www_auth_resource_metadata(headers: dict) -> str | None:
    for k, v in headers.items():
        if k.lower() == "www-authenticate":
            m = re.search(r'resource_metadata="?([^",\s]+)"?', v)
            if m:
                return m.group(1)
    return None


def _as_metadata(issuer: str) -> dict | None:
    u = urlparse(issuer)
    base = f"{u.scheme}://{u.netloc}"
    path = u.path.rstrip("/")
    tries = [f"{base}/.well-known/oauth-authorization-server{path}", f"{base}/.well-known/openid-configuration{path}"]
    if path:
        tries += [f"{issuer.rstrip('/')}/.well-known/openid-configuration", f"{base}/.well-known/oauth-authorization-server"]
    for t in tries:
        status, _, body = _get(t)
        doc = _json(body) if status == 200 else None
        if isinstance(doc, dict) and doc.get("authorization_endpoint"):
            doc["_metadata_url"] = t
            return doc
    return None


def discover_oauth(url: str) -> dict:
    """Describe how a remote MCP server authenticates clients."""
    u = urlparse(url)
    base = f"{u.scheme}://{u.netloc}"
    path = u.path.rstrip("/")
    out: dict = {"probed_url": url}
    status, headers, _ = _get(url, accept="application/json, text/event-stream", follow=False)
    out["mcp_get_status"] = status
    prm_url = _www_auth_resource_metadata(headers)
    prm = None
    for t in [x for x in (prm_url, f"{base}/.well-known/oauth-protected-resource{path}",
                          f"{base}/.well-known/oauth-protected-resource") if x]:
        s, _, body = _get(t)
        doc = _json(body) if s == 200 else None
        if isinstance(doc, dict) and doc.get("authorization_servers"):
            prm, out["protected_resource_metadata_url"] = doc, t
            break
    if status is None:
        out["requires_auth"] = None
        out["summary"] = "unreachable from this host"
        return out
    if prm:
        out["requires_auth"] = True
        out["authorization_servers"] = prm.get("authorization_servers")
        out["scopes_supported"] = prm.get("scopes_supported")
        out["resource"] = prm.get("resource")
        asm = _as_metadata(prm["authorization_servers"][0])
        if asm:
            out["authorization_endpoint"] = asm.get("authorization_endpoint")
            out["token_endpoint"] = asm.get("token_endpoint")
            out["introspection_endpoint"] = asm.get("introspection_endpoint")
            out["registration_endpoint"] = asm.get("registration_endpoint")
            out["cimd_supported"] = bool(asm.get("client_id_metadata_document_supported"))
            out["dcr_supported"] = bool(asm.get("registration_endpoint"))
            out["code_challenge_methods"] = asm.get("code_challenge_methods_supported")
        out["summary"] = "OAuth 2.1 (MCP authorization spec)"
    elif status in (401, 403):
        out["requires_auth"] = True
        out["summary"] = f"HTTP {status} without OAuth metadata: static token / API key expected"
    elif status in (200, 405, 406, 400):
        # 405/406/400 mean the server answered the GET without demanding credentials.
        out["requires_auth"] = False
        out["summary"] = f"responded HTTP {status} without requesting credentials"
    else:
        out["requires_auth"] = None
        out["summary"] = f"HTTP {status}; auth requirement unclear"
    return out


def discover_many(urls: list[str]) -> dict[str, dict]:
    urls = sorted(set(urls))
    with ThreadPoolExecutor(8) as ex:
        return dict(zip(urls, ex.map(discover_oauth, urls)))
