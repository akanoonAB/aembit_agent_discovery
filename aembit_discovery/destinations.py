"""Resolve MCP config entries to the servers they actually reach.

Agents name the same server differently ("aembit", "ashurTenantMCP", "http" via
mcp-remote, ...), and different servers can share a name ("gong" as a remote
Lambda in one agent and a local Python server in another). The destination,
not the configured name, is what IT and Aembit care about:

  remote MCP  ->  normalized URL (scheme, host, port, path; query and trailing
                  slash ignored). Local bridges such as mcp-remote resolve to
                  the URL they proxy.
  local MCP   ->  the code that runs (script path, else package without its
                  version, else executable), plus the upstream APIs its
                  credentials belong to.
"""

from __future__ import annotations

import os
import re
from collections import defaultdict
from urllib.parse import urlparse

from .registry import AEMBIT_GATEWAY_HOST_RE, KNOWN_APIS

_SCRIPT_RE = re.compile(r"\.(py|js|mjs|cjs|ts|rb|php|jar)$|/")


def _norm_path(p: str) -> str:
    return os.path.normpath(os.path.expanduser(p)).replace(os.path.expanduser("~"), "~")


def _strip_version(pkg: str) -> str:
    if pkg.startswith(("github:", "git+", "https://")):
        return pkg.split("#")[0]
    if "/" in pkg and ":" in pkg.split("/")[-1] and not pkg.startswith("@"):  # container image tag
        return pkg.rsplit(":", 1)[0]
    head, sep, _ = pkg[1:].partition("@") if pkg.startswith("@") else pkg.partition("@")
    name = ("@" + head) if pkg.startswith("@") else head
    return re.split(r"==|>=|<=|~=", name)[0]


def upstream_apis(env_keys: list[dict]) -> list[dict]:
    """Known APIs a local server's credentials belong to, with base-URL overrides applied."""
    out = {}
    for k in env_keys:
        if k.get("value_kind") != "literal_secret":
            continue
        for api in KNOWN_APIS:
            if re.search(api["env"], k["name"]) or any(re.search(r, k["name"]) for r in api.get("basic_pair", ())):
                host = api.get("host")
                if api.get("base_url_env"):
                    for other in env_keys:
                        if re.search(api["base_url_env"], other["name"]) and other.get("value"):
                            h = urlparse(other["value"]).hostname
                            host = h or host
                out[api["service"]] = {"service": api["service"], "host": host}
                break
    return sorted(out.values(), key=lambda a: a["service"])


def destination_of(s: dict, aembit: bool = False) -> dict:
    ep = s.get("endpoint")
    if ep:
        path = ep["path"].rstrip("/") or "/"
        scheme = {"ws": "http", "wss": "https"}.get(ep["scheme"], ep["scheme"])
        url = f"{scheme}://{ep['host']}" + ("" if ep["port"] in (80, 443) else f":{ep['port']}") + path
        return {"id": f"remote:{scheme}://{ep['host']}:{ep['port']}{path}", "kind": "remote_mcp", "url": url,
                "host": ep["host"], "port": ep["port"], "path": ep["path"],
                "aembit_gateway": aembit and bool(AEMBIT_GATEWAY_HOST_RE.search(ep["host"]))}
    args = [a for a in s.get("args") or [] if isinstance(a, str)]
    script = next((a for a in args if not a.startswith("-") and _SCRIPT_RE.search(a) and "<redacted>" not in a
                   and not a.startswith(("http://", "https://", "github:", "@", "git+"))), None)
    if script:
        ident, runs = f"script:{_norm_path(script)}", _norm_path(script)
    elif s.get("package"):
        ident = f"package:{_strip_version(s['package'])}"
        runs = _strip_version(s["package"])
    else:
        cmd = str(s.get("command") or "?")
        ident, runs = f"command:{_norm_path(cmd) if '/' in cmd else cmd}", (_norm_path(cmd) if "/" in cmd else cmd)
    return {"id": f"local:{ident}", "kind": "local_mcp", "runs": runs}


def attach_destinations(inv: dict, aembit: bool = False) -> list[dict]:
    """Group config entries by destination; annotate servers and agents. Returns the destination list.

    Aembit gateways are only recognised when `aembit` is set; otherwise they are plain remote servers.
    """
    groups: dict[str, dict] = {}
    for s in inv["mcp_servers"]:
        d = destination_of(s, aembit)
        s["destination_id"] = d["id"]
        g = groups.setdefault(d["id"], {**d, "configs": [], "upstream_apis": {}})
        connection = ("via local bridge" if s["transport"] == "stdio" else "direct") if s.get("endpoint") else "local process"
        g["configs"].append({
            "agent": s["agent"], "server_name": s["server_name"], "scope": s["scope"],
            "source_config_path": s["source_config_path"], "project_path": s.get("project_path"),
            "connection": connection, "auth": s.get("auth") or {}, "disabled": bool(s.get("disabled")),
            "running": bool(s.get("running_pids")), "risk_flags": list(s.get("risk_flags", [])),
        })
        if s.get("auth_probe") and not g.get("auth_probe"):
            g["auth_probe"] = s["auth_probe"]
        if d["kind"] == "local_mcp":
            for api in upstream_apis(s.get("env_keys") or []):
                g["upstream_apis"][api["service"]] = api
            if s.get("package"):
                g["package"] = _strip_version(s["package"])

    destinations = []
    for g in groups.values():
        g["upstream_apis"] = sorted(g["upstream_apis"].values(), key=lambda a: a["service"])
        enabled = [c for c in g["configs"] if not c["disabled"]]
        g["agents"] = sorted({c["agent"] for c in g["configs"]})
        g["names"] = sorted({c["server_name"] for c in g["configs"]})
        g["all_disabled"] = not enabled
        g["running"] = any(c["running"] for c in g["configs"])
        g["auth_methods"] = sorted({c["auth"].get("method", "none") for c in enabled})
        per_agent = defaultdict(list)
        for c in enabled:
            per_agent[c["agent"]].append(c)
        flags = {f for c in enabled for f in c["risk_flags"]}
        if len(per_agent) > 1:
            flags.add("duplicated_across_agents")
        if any(len(v) > 1 for v in per_agent.values()):
            flags.add("duplicate_in_agent")
        if len(g["auth_methods"]) > 1:
            flags.add("inconsistent_auth")
        if g.get("aembit_gateway"):
            # Aembit gateways broker OAuth themselves and are not probed.
            flags.discard("auth_unverified")
            g["aembit_tenant"] = g["host"].split(".")[0]
        g["risk_flags"] = sorted(flags)
        if g["kind"] == "remote_mcp":
            g["label"] = g["url"]
        else:
            ups = ", ".join(a["host"] or a["service"] for a in g["upstream_apis"])
            g["label"] = g["runs"] + (f" → {ups}" if ups else "")
        destinations.append(g)

    by_id = {g["id"]: g for g in destinations}
    for s in inv["mcp_servers"]:
        g = by_id[s["destination_id"]]
        others = sorted({c["agent"] for c in g["configs"] if c["agent"] != s["agent"] and not c["disabled"]})
        s["also_configured_in"] = others
        flags = set(s.get("risk_flags", [])) - {"duplicated_across_agents"}
        if g.get("aembit_gateway"):
            flags.discard("auth_unverified")
        if others:
            flags.add("duplicated_across_agents")
        s["risk_flags"] = sorted(flags)
    for a in inv["agents"]:
        mine = [s for s in inv["mcp_servers"] if s["agent"] == a["name"]]
        a["mcp_config_count"] = len(mine)
        a["mcp_destination_count"] = len({s["destination_id"] for s in mine if not s.get("disabled")})
    destinations.sort(key=lambda g: (g["all_disabled"], g["kind"] != "remote_mcp", -len(g["agents"]), g["label"]))
    inv["mcp_destinations"] = destinations
    return destinations
