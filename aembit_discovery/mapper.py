"""Turn a scan inventory into an Aembit configuration plan.

Every object gets a status:
  generate  - enough evidence to write Terraform with confidence
  manual    - an Aembit object is needed, but something (identity type, host,
              auth scheme, OAuth client registration) cannot be determined
              from the host; the operator is told exactly what and why
Things that need no Aembit object are listed in plan["no_action"] with a reason.
"""

from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from urllib.parse import urlparse

from .registry import AEMBIT_GATEWAY_HOST_RE, AGENTS, APP_INTERNAL_SECRET_RE, CIMD_CLIENTS, KNOWN_APIS, REDIRECT_URIS

AGENT_SPEC = {a["name"]: a for a in AGENTS}
NO_IDENTITY_CATEGORIES = {"local_llm", "terminal"}


def slug(s: str, prefix: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", s.lower()).strip("_")
    s = re.sub(r"_+", "_", s)
    return f"{prefix}_{s}"[:63].rstrip("_")


def _host_ok(h: str | None) -> bool:
    return bool(h) and bool(re.fullmatch(r"(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}", h, re.I))


class Planner:
    def __init__(self, inventory: dict, cimd: dict | None, oauth: dict | None, offline: bool):
        self.inv = inventory
        self.cimd = cimd or {}
        self.oauth = oauth or {}
        self.offline = offline
        self.hostname = inventory["host"]["hostname"]
        self.cw: dict[str, dict] = {}
        self.sw: dict[str, dict] = {}
        self.cp: dict[str, dict] = {}
        self.variables: dict[str, dict] = {}
        self.pairings: list[dict] = []
        self.no_action: list[dict] = []
        self.extra_manual: list[dict] = []
        self._tf_names: set[str] = set()
        self._cp_names: set[str] = set()
        self._agent_cw: dict[str, str | None] = {}
        self.dest = {d["id"]: d for d in inventory.get("mcp_destinations", [])}
        self._dest_no_action: dict[tuple, dict] = {}

    # ---------------------------------------------------------------- helpers
    def _tf_name(self, base: str, prefix: str) -> str:
        name = slug(base, prefix)
        n, cand = 2, name
        while cand in self._tf_names:
            cand = f"{name}_{n}"
            n += 1
        self._tf_names.add(cand)
        return cand

    def _variable(self, env_name: str, fp: str | None, description: str, source: str, transform: str | None = None) -> str:
        base = re.sub(r"[^a-z0-9]+", "_", env_name.lower()).strip("_") or "secret"
        base = base if base[0].isalpha() else f"v_{base}"
        for name, v in self.variables.items():
            if fp and v["fingerprint"] == fp and v.get("transform") == transform:
                v["sources"] = sorted(set(v["sources"]) | {source})
                return name
        name, n = base, 2
        while name in self.variables:
            name = f"{base}_{n}"
            n += 1
        self.variables[name] = {"description": description, "fingerprint": fp, "sources": [source],
                                "transform": transform, "value_found": bool(fp)}
        return name

    def _identity_for(self, agent_name: str) -> tuple[list[dict] | None, str, str]:
        """(identities, source, explanation) for an agent's MCP client identity."""
        spec = AGENT_SPEC.get(agent_name, {})
        ident_agent = spec.get("shares_identity_with", agent_name)
        base = re.sub(r" \((Cursor|Windsurf|VS Code Insiders)\)$", "", ident_agent)
        if base in CIMD_CLIENTS:
            c = CIMD_CLIENTS[base]
            v = self.cimd.get(base)
            if v and v.get("verified"):
                return [{"type": "cimdClientId", "value": c["url"]}], "cimd_verified", \
                    f"CIMD document verified live; client_name '{v.get('client_name')}'."
            if self.offline or v is None:
                return [{"type": "cimdClientId", "value": c["url"]}], "cimd_registry", \
                    "CIMD URL from the built-in registry (not re-verified: offline run)."
            # Fetched and failed: fall through to redirect URI / manual.
        if base in REDIRECT_URIS:
            return [{"type": "oauthRedirectUri", "value": REDIRECT_URIS[base]}], "redirect_uri", \
                "No CIMD document published for this client; using the redirect URI documented by Aembit."
        return None, "unknown", "No published CIMD client ID or documented redirect URI for this MCP client."

    def _dest_label(self, s: dict) -> str:
        d = self.dest.get(s.get("destination_id"))
        return d["label"] if d else (s.get("url") or s.get("proxied_url") or s["server_name"])

    def no_action_for_destination(self, s: dict, item_type: str, reason: str, note: str | None = None):
        """One no-action entry per destination, listing every agent/alias that points at it."""
        key = (s.get("destination_id") or s["server_name"], reason)
        e = self._dest_no_action.setdefault(key, {"label": self._dest_label(s), "item_type": item_type,
                                                  "reason": reason, "uses": {}, "notes": {}, "sources": set()})
        e["uses"].setdefault(s["agent"], set()).add(s["server_name"])
        e["sources"].add(s["source_config_path"])
        if note:
            e["notes"].setdefault(note, set()).add(s["agent"])

    # ---------------------------------------------------- client workloads
    def agent_client_workload(self, agent_name: str, needed_for: str | None = None) -> str:
        if agent_name in self._agent_cw and self._agent_cw[agent_name]:
            key = self._agent_cw[agent_name]
            if needed_for:
                self.cw[key]["used_for"].add(needed_for)
            return key
        idents, source, why = self._identity_for(agent_name)
        spec = AGENT_SPEC.get(agent_name, {})
        ident_agent = spec.get("shares_identity_with", agent_name)
        if idents:
            key = f"cw:{idents[0]['type']}:{idents[0]['value']}"
            if key not in self.cw:
                label = "CIMD" if idents[0]["type"] == "cimdClientId" else "Redirect URI"
                self.cw[key] = {
                    "key": key, "kind": "client_workload", "status": "generate",
                    "name": f"{ident_agent} ({label})", "tf_name": self._tf_name(ident_agent, "cw"),
                    "identities": idents, "identity_source": source, "reason": why,
                    "agents": set(), "used_for": set(),
                }
        else:
            key = f"cw:agent:{agent_name}"
            if key not in self.cw:
                self.cw[key] = {
                    "key": key, "kind": "client_workload", "status": "manual",
                    "name": f"{agent_name}", "tf_name": self._tf_name(agent_name, "cw"),
                    "identities": [], "identity_source": source, "reason": why,
                    "suggestion": ("Ask the vendor for the MCP client's CIMD URL or OAuth redirect URI and configure a "
                                   "Client Workload with identity type 'cimdClientId' or 'oauthRedirectUri'. "
                                   "MCP identities cannot be mixed with other identity types."),
                    "agents": set(), "used_for": set(),
                }
        self.cw[key]["agents"].add(agent_name)
        if needed_for:
            self.cw[key]["used_for"].add(needed_for)
        self._agent_cw[agent_name] = key
        return key

    def local_process_client_workload(self, subject: str, process_hint: str, evidence: str, used_for: str) -> str:
        key = f"cw:process:{subject}"
        if key not in self.cw:
            self.cw[key] = {
                "key": key, "kind": "client_workload", "status": "manual", "name": subject,
                "tf_name": self._tf_name(subject, "cw"), "identities": [], "identity_source": "process",
                "reason": ("This credential is used by a local process (not an MCP OAuth client). Aembit identifies "
                           "such workloads with process/host identifiers, which require Aembit Edge (Agent Proxy) "
                           "on this workstation. Aembit documents process identifiers for Linux VMs; confirm "
                           "macOS workstation support before configuring."),
                "suggestion": (f"Suggested identities: processName = '{process_hint}' combined with hostname = "
                               f"'{self.hostname}'. Alternatively move this workload to a server where Agent Proxy runs."),
                "evidence": [evidence], "agents": set(), "used_for": {used_for},
                "hints": {"process_name": process_hint},
            }
        else:
            self.cw[key]["used_for"].add(used_for)
            if evidence not in self.cw[key]["evidence"]:
                self.cw[key]["evidence"].append(evidence)
        return key

    # ---------------------------------------------------- server workloads
    def server_workload(self, protocol: str, host: str, port: int, tls: bool, path: str | None, name: str,
                        auth: tuple | None, used_by: str, evidence: str, status: str = "generate",
                        reason: str = "", suggestion: str | None = None) -> str:
        path_key = (path or "/").rstrip("/") or "/"
        key = f"sw:{protocol}:{host}:{port}:{path_key if protocol == 'MCP' else ''}"
        sw = self.sw.get(key)
        if not sw:
            sw = self.sw[key] = {
                "key": key, "kind": "server_workload", "status": status, "name": name,
                "tf_name": self._tf_name(name, "sw"), "app_protocol": protocol, "host": host, "port": port,
                "tls": tls, "url_path": path if protocol == "MCP" else None, "authentication": None,
                "reason": reason, "suggestion": suggestion, "used_by": set(), "evidence": [],
            }
        if auth and not sw["authentication"]:
            sw["authentication"] = {"method": auth[0], "scheme": auth[1], "config": auth[2]}
        elif auth and sw["authentication"] and sw["authentication"] != {"method": auth[0], "scheme": auth[1], "config": auth[2]}:
            sw.setdefault("conflicts", []).append(f"{used_by} uses {auth[0]}/{auth[1]}"
                                                  + (f" ({auth[2]})" if auth[2] else ""))
        sw["used_by"].add(used_by)
        if evidence not in sw["evidence"]:
            sw["evidence"].append(evidence)
        return key

    def manual_server_workload(self, subject: str, reason: str, suggestion: str, used_by: str, evidence: str) -> str:
        key = f"sw:manual:{subject}"
        if key not in self.sw:
            self.sw[key] = {"key": key, "kind": "server_workload", "status": "manual", "name": subject,
                            "tf_name": self._tf_name(subject, "sw"), "reason": reason, "suggestion": suggestion,
                            "used_by": set(), "evidence": []}
        self.sw[key]["used_by"].add(used_by)
        if evidence not in self.sw[key]["evidence"]:
            self.sw[key]["evidence"].append(evidence)
        return key

    # ------------------------------------------------- credential providers
    def credential_provider(self, cp_type: str, name: str, server_key: str | None, secrets: list[dict],
                            used_by: str, evidence: str, status: str = "generate", reason: str = "",
                            suggestion: str | None = None, hints: dict | None = None, better: str | None = None) -> str:
        """secrets: [{"field": "api_key", "env": NAME, "fingerprint": fp, "transform": t}]"""
        # Manual providers without a known value (OAuth apps, unknown auth) are one per server workload.
        fps = tuple(s.get("fingerprint") or ("" if status == "manual" else s["env"]) for s in secrets)
        key = f"cp:{cp_type}:{server_key}:{':'.join(fps)}"
        cp = self.cp.get(key)
        if not cp:
            if name in self._cp_names:
                host = (self.sw.get(server_key) or {}).get("host")
                name = f"{name} @ {host}" if host and f"{name} @ {host}" not in self._cp_names else f"{name} #{len(self.cp) + 1}"
            self._cp_names.add(name)
            fields = {}
            for s in secrets:
                desc = f"{s['env']} for {name}"
                fields[s["field"]] = self._variable(s["env"], s.get("fingerprint"), desc, evidence, s.get("transform"))
            cp = self.cp[key] = {
                "key": key, "kind": "credential_provider", "status": status, "type": cp_type, "name": name,
                "tf_name": self._tf_name(name, "cp"), "server_workload": server_key, "fields": fields,
                "reason": reason, "suggestion": suggestion, "hints": hints or {}, "better_alternative": better,
                "used_by": set(), "evidence": [],
            }
            for field, var in fields.items():
                if not self.variables[var]["value_found"] and status == "generate":
                    self.extra_manual.append({
                        "item_type": "Credential Provider", "subject": name,
                        "why": f"The secret for '{field}' is read from the environment at runtime and is not stored on disk.",
                        "action": f"Set Terraform variable '{var}' before apply (see terraform.tfvars.example).",
                        "related": key})
        else:
            for var in cp["fields"].values():
                self.variables[var]["sources"] = sorted(set(self.variables[var]["sources"]) | {evidence})
        cp["used_by"].add(used_by)
        if evidence not in cp["evidence"]:
            cp["evidence"].append(evidence)
        return key

    # -------------------------------------------------------------- mapping
    def _known_api(self, env_name: str) -> dict | None:
        for api in KNOWN_APIS:
            if re.search(api["env"], env_name) or any(re.search(r, env_name) for r in api.get("basic_pair", ())):
                return api
        return None

    def map_static_secrets(self, secret_keys: list[dict], all_keys: list[dict], client_key: str, used_by: str,
                           evidence: str, consumed: set[str] | None = None):
        """Map plaintext env-style secrets to server workloads + credential providers."""
        consumed = set(consumed or ())
        unknown = []
        for k in self._outbound(secret_keys, evidence):
            if k["name"] in consumed:
                continue
            api = self._known_api(k["name"])
            if api:
                host = api.get("host")
                if api.get("base_url_env"):
                    for other in all_keys:
                        if re.search(api["base_url_env"], other["name"]) and other.get("value"):
                            h = urlparse(other["value"]).hostname
                            if _host_ok(h):
                                host = h
                secrets = []
                if api.get("basic_pair"):
                    u_re, p_re = api["basic_pair"]
                    u = next((x for x in all_keys if re.search(u_re, x["name"])), None)
                    p = next((x for x in all_keys if re.search(p_re, x["name"]) and x is not u), None)
                    if u and p:
                        secrets = [{"field": "username", "env": u["name"], "fingerprint": u.get("fingerprint")},
                                   {"field": "password", "env": p["name"], "fingerprint": p.get("fingerprint")}]
                        consumed |= {u["name"], p["name"]}
                consumed.add(k["name"])
                if api.get("manual_only") or not host:
                    skey = self.manual_server_workload(
                        f"{api['service']} endpoint", api.get("host_note", "The API host varies per account."),
                        "Create an HTTP Server Workload for the exact host this credential is used against.",
                        used_by, evidence)
                    ckey = self.credential_provider(
                        "api_key" if not api.get("basic_pair") else "username_password",
                        f"{api['service']} credential ({k['name']})", skey,
                        secrets or [{"field": "api_key", "env": k["name"], "fingerprint": k.get("fingerprint")}],
                        used_by, evidence, status="manual", reason=api.get("host_note", "Host unknown."),
                        suggestion=api.get("host_note"))
                    self.pairings.append({"client": client_key, "server": skey, "credential": ckey, "source": evidence})
                    continue
                if api.get("basic_pair") and not secrets:
                    skey = self.server_workload("HTTP", host, 443, True, None, f"{api['service']} ({host})", api["auth"],
                                                used_by, evidence)
                    ckey = self.credential_provider(
                        "username_password", f"{api['service']} credential ({k['name']})", skey,
                        [{"field": "password", "env": k["name"], "fingerprint": k.get("fingerprint")}], used_by,
                        evidence, status="manual",
                        reason="Basic authentication needs a username/password pair; only one half was found.",
                        suggestion="Create a username_password Credential Provider with both values.")
                    self.pairings.append({"client": client_key, "server": skey, "credential": ckey, "source": evidence})
                    continue
                skey = self.server_workload("HTTP", host, 443, True, None, f"{api['service']} ({host})", api["auth"],
                                            used_by, evidence,
                                            reason=f"{k['name']} is a credential for {api['service']}.")
                if secrets:
                    ckey = self.credential_provider("username_password", f"{api['service']} ({secrets[0]['env']})", skey,
                                                    secrets, used_by, evidence,
                                                    reason="Static Basic-auth credential found in plain text.",
                                                    better=api.get("better"))
                else:
                    ckey = self.credential_provider(
                        "api_key", f"{api['service']} ({k['name']})", skey,
                        [{"field": "api_key", "env": k["name"], "fingerprint": k.get("fingerprint")}], used_by,
                        evidence, reason="Static API key found in plain text.", better=api.get("better"))
                self.pairings.append({"client": client_key, "server": skey, "credential": ckey, "source": evidence})
            else:
                consumed.add(k["name"])
                unknown.append(k)
        if unknown:
            self._map_unknown_secrets(unknown, all_keys, client_key, used_by, evidence)

    def _map_unknown_secrets(self, unknown: list[dict], all_keys: list[dict], client_key: str, used_by: str,
                             evidence: str):
        """One manual server workload + credential provider per source for unrecognized credentials."""
        names = [k["name"] for k in unknown]
        hint_hosts = []
        for k in unknown:
            prefix = re.split(r"_(API_KEY|ACCESS_KEY|SECRET_KEY|SECRET|TOKEN|KEY|PASSWORD|PAT)$", k["name"])[0]
            for other in all_keys:
                if other["name"].startswith(prefix + "_") and other.get("value"):
                    h = urlparse(other["value"]).hostname
                    if h and f"{other['name']} -> {h}" not in hint_hosts:
                        hint_hosts.append(f"{other['name']} -> {h}")
        inbound = [n for n in names if re.match(r"^(MCP|SERVER|LOCAL)_", n)]
        why = "The API these credentials are sent to can't be determined from configuration alone."
        if inbound:
            why += (f" {', '.join(inbound)} look like keys protecting the local MCP server itself (inbound), "
                    "which Aembit would not broker.")
        sugg = ("For each credential that is used to call an external API: create an HTTP Server Workload for that "
                "API's host and an 'api_key' (or 'username_password') Credential Provider holding the value.")
        if hint_hosts:
            sugg += " Related destination settings found: " + "; ".join(hint_hosts) + "."
        label = ", ".join(names)
        skey = self.manual_server_workload(f"Destination(s) for {label}", why, sugg, used_by, evidence)
        ckey = self.credential_provider(
            "api_key", f"Credential(s) {label}", skey,
            [{"field": n, "env": n, "fingerprint": k.get("fingerprint")} for n, k in zip(names, unknown)],
            used_by, evidence, status="manual", reason=why, suggestion=sugg)
        self.pairings.append({"client": client_key, "server": skey, "credential": ckey, "source": evidence})

    def map_remote(self, s: dict, ref: str, client_key: str):
        ep = s["endpoint"]
        host, port, path = ep["host"], ep["port"], ep["path"]
        url = s.get("url") or s.get("proxied_url")
        evidence = f"{s['agent']} → MCP '{s['server_name']}' ({s['source_config_path']})"
        headers = s.get("header_keys") or []
        if AEMBIT_GATEWAY_HOST_RE.search(host):
            note = None
            if any(h["value_kind"] == "literal_secret" for h in headers):
                note = ("A static gateway token is stored in plain text; switch these clients to OAuth so the Client "
                        "Workload identity (CIMD) is used instead")
            self.no_action_for_destination(
                s, "Server Workload",
                "Already routed through an Aembit MCP gateway; the upstream server workload lives in that tenant.", note)
            self.pairings.append({"client": client_key, "server": f"aembit-gateway:{host}", "credential": None,
                                  "source": evidence})
            return
        if host in ("localhost", "127.0.0.1", "::1") or host.endswith(".local"):
            skey = self.manual_server_workload(
                f"Local MCP server {host}:{port}{path}",
                "A local HTTP MCP server is not reachable from the Aembit cloud MCP gateway.",
                "Expose it on a reachable host (or front it with Aembit Edge) before creating an MCP Server Workload.",
                ref, evidence)
            self.pairings.append({"client": client_key, "server": skey, "credential": None, "source": evidence})
            return
        probe = self.oauth.get(url) if url else None
        literal = [h for h in headers if h["value_kind"] == "literal_secret" and h["name"] != "url_credentials"]
        refs = [h for h in headers if h["value_kind"] == "reference"]
        env_by_name = {e["name"]: e for e in s.get("env_keys") or []}
        auth = None
        cred_secrets, cred_type, cp_reason = None, "api_key", ""
        hdr = (literal or refs or [None])[0]
        consumed = set()
        if hdr:
            hname = hdr["name"]
            fp = hdr.get("fingerprint")
            env_name = hname
            if hdr["value_kind"] == "reference":
                env_name = (hdr.get("references") or [hname])[0]
                e = env_by_name.get(env_name)
                fp = e.get("fingerprint") if e and e["value_kind"] == "literal_secret" else None
                consumed.add(env_name)
            scheme = hdr.get("scheme_hint") or ("bearer" if hname.lower() == "authorization" else "raw")
            transform = None
            if hname.lower() == "authorization" and scheme == "bearer":
                auth, transform = ("HTTP Authentication", "Bearer", None), "strip_bearer"
            elif hname.lower() == "authorization" and scheme == "basic":
                auth = ("HTTP Authentication", "Basic", None)
                cred_type = "username_password_from_basic"
            elif hname.lower() == "authorization":
                auth = ("HTTP Authentication", "Header", "Authorization")
            else:
                auth = ("API Key", "Header", hname)
            if cred_type == "api_key":
                cred_secrets = [{"field": "api_key", "env": env_name if hdr["value_kind"] == "reference" else
                                 f"{s['server_name']}_{hname}", "fingerprint": fp, "transform": transform}]
                cp_reason = (f"Static '{hname}' header found in plain text." if hdr["value_kind"] == "literal_secret"
                             else f"'{hname}' header is filled from env var {env_name}.")
        elif probe and probe.get("requires_auth") and probe.get("authorization_endpoint"):
            auth = ("HTTP Authentication", "Bearer", None)
        skey = self.server_workload("MCP", host, port, ep["scheme"] in ("https", "wss"), path,
                                    f"MCP server {host}", auth, ref, evidence,
                                    reason="Remote MCP server used by a local agent.")
        self.sw[skey].setdefault("aliases", set()).add(s["server_name"])
        self.sw[skey].setdefault("agents", set()).add(s["agent"])
        if probe:
            self.sw[skey]["auth_probe"] = probe
        ckey = None
        if cred_secrets:
            ckey = self.credential_provider("api_key", f"MCP {host} key", skey, cred_secrets, ref,
                                            evidence, reason=cp_reason)
        elif cred_type == "username_password_from_basic":
            ckey = self.credential_provider(
                "username_password", f"MCP {host} basic auth", skey,
                [{"field": "password", "env": f"{s['server_name']}_authorization", "fingerprint": hdr.get("fingerprint")}],
                ref, evidence, status="manual", reason="A Basic Authorization header was found.",
                suggestion="Split the Basic credential into username and password in a username_password Credential Provider.")
        elif probe and probe.get("requires_auth") and probe.get("authorization_endpoint"):
            hints = {k: probe.get(k) for k in ("authorization_endpoint", "token_endpoint", "introspection_endpoint",
                                               "registration_endpoint", "scopes_supported", "resource",
                                               "authorization_servers", "cimd_supported", "dcr_supported")
                     if probe.get(k) is not None}
            ckey = self.credential_provider(
                "mcp_user_based_access_token", f"MCP {host} user OAuth", skey,
                [{"field": "client_secret", "env": f"{s['server_name']}_oauth_client_secret", "fingerprint": None}],
                ref, evidence, status="manual",
                reason="The server uses MCP OAuth. A user-based access token credential provider needs an OAuth client "
                       "(client_id / secret) registered with the upstream authorization server, which can't be "
                       "discovered from the workstation.",
                suggestion="Register an OAuth app with the upstream provider using the Aembit callback URL, then "
                           "create an 'mcp_user_based_access_token' Credential Provider with the discovered endpoints.",
                hints=hints)
        elif probe and probe.get("requires_auth") is False:
            self.sw[skey]["warning"] = "Server answered without requesting credentials (unauthenticated MCP endpoint)."
        else:
            summary = (probe or {}).get("summary", "not probed (offline run)")
            ckey = self.credential_provider(
                "unknown", f"MCP {host} credential", skey,
                [{"field": "secret", "env": f"{s['server_name']}_credential", "fingerprint": None}], ref, evidence,
                status="manual", reason=f"No credential in config and auth requirement unclear ({summary}).",
                suggestion="Check the server's documentation; if it needs an API key create an 'api_key' provider, "
                           "if it uses OAuth create an 'mcp_user_based_access_token' provider.")
        self.pairings.append({"client": client_key, "server": skey, "credential": ckey, "source": evidence})
        # Bridges may carry extra env secrets (e.g. for a gateway or telemetry) not used in headers.
        extra = [e for e in s.get("env_keys") or [] if e["value_kind"] == "literal_secret" and e["name"] not in consumed]
        if extra:
            self.map_static_secrets(extra, s.get("env_keys") or [], client_key, ref, evidence)

    def map_stdio(self, s: dict, ref: str):
        evidence = f"{s['agent']} → local MCP '{s['server_name']}' ({s['source_config_path']})"
        secrets = [e for e in s.get("env_keys") or [] if e["value_kind"] == "literal_secret"]
        secrets += [h for h in s.get("header_keys") or [] if h["value_kind"] == "literal_secret"]
        secrets = self._outbound(secrets, evidence)
        if not secrets:
            self.no_action_for_destination(
                s, "—", "Local MCP server with no credentials in its configuration; nothing to broker. "
                        "(If it calls APIs with credentials from elsewhere, re-scan.)")
            return
        proc = os.path.basename(str(s.get("command") or "")) or "unknown"
        if s.get("package"):
            proc = f"{proc} (package {s['package']})"
        subject = f"Local MCP server {self._dest_label(s)} on {self.hostname}"
        base = os.path.basename(str(s.get("command") or ""))
        # Package runners exec the real server under their language runtime.
        runtime = {"npx": "node", "npm": "node", "bunx": "bun", "pnpx": "node", "uvx": "python3", "pipx": "python3"}
        ckey = self.local_process_client_workload(subject, runtime.get(base, base), evidence, ref)
        self.cw[ckey].setdefault("process", proc)
        self.cw[ckey].setdefault("aliases", set()).add(s["server_name"])
        self.map_static_secrets(secrets, (s.get("env_keys") or []) + (s.get("header_keys") or []), ckey, ref, evidence)

    def _outbound(self, secrets: list[dict], evidence: str) -> list[dict]:
        """Drop application-internal secrets (recorded as no-action); return the rest."""
        internal = [k["name"] for k in secrets if APP_INTERNAL_SECRET_RE.search(k["name"])]
        if internal:
            self.no_action.append({"subject": f"{', '.join(internal)} ({evidence})", "item_type": "—",
                                   "reason": "Application-internal secret (signing / encryption / session); not an "
                                             "outbound credential. Still stored in plain text - see Credentials.",
                                   "source": evidence})
        return [k for k in secrets if k["name"] not in internal]

    def map_credentials(self):
        inv = self.inv
        # .env files: one client workload per project.
        custom_by_path = {c["path"]: c for c in inv.get("custom_agents", [])}
        for ef in inv.get("env_files", []):
            evidence = f".env file {ef['path']}"
            secrets = self._outbound([k for k in ef["keys"] if k["value_kind"] == "literal_secret"], evidence)
            if not secrets:
                continue
            proj = ef["project_path"]
            ca = custom_by_path.get(proj)
            kind = (ca or {}).get("kind_guess", "application")
            subject = f"Custom {kind.replace('_', ' ')} at {proj}"
            ckey = self.local_process_client_workload(subject, "python3 / node (the project's runtime)", evidence, evidence)
            self.map_static_secrets(secrets, ef["keys"], ckey, evidence, evidence)
        for c in inv.get("credentials", []):
            if c.get("value_kind") != "literal_secret":
                continue
            evidence = f"{c['name']} in {c['location']}"
            if not self._outbound([c], evidence):
                continue
            if c["location_type"] == "agent_settings":
                subject = f"{', '.join(c['exposed_to'])} (direct API calls) on {self.hostname}"
            else:
                subject = f"Processes using {c['location_type'].replace('_', ' ')} credentials on {self.hostname}"
            ckey = self.local_process_client_workload(subject, "the agent / process binary", evidence, evidence)
            self.map_static_secrets([c], [c], ckey, evidence, evidence)

    # ----------------------------------------------------------------- build
    def build(self) -> dict:
        inv = self.inv
        agents = {a["name"]: a for a in inv["agents"]}
        for s in inv["mcp_servers"]:
            ref = f"{s['agent']}:{s['server_name']}@{s['source_config_path']}"
            if s.get("disabled"):
                self.no_action_for_destination(s, "—", "Disabled in the agent's configuration.")
                continue
            if s.get("endpoint"):
                client_key = self.agent_client_workload(s["agent"], ref)
                self.map_remote(s, ref, client_key)
            else:
                self.map_stdio(s, ref)
        # Agents with a known MCP identity get a client workload even without a
        # remote server today, so they are ready to be routed through Aembit.
        for name, a in agents.items():
            spec = AGENT_SPEC.get(name, {})
            if spec.get("category") in NO_IDENTITY_CATEGORIES:
                self.no_action.append({"subject": name, "item_type": "Client Workload",
                                       "reason": "Not an MCP client (local model runtime / terminal).", "source": "agent detection"})
                continue
            if name in self._agent_cw:
                continue
            idents, _, _ = self._identity_for(name)
            if idents:
                self.agent_client_workload(name)
            else:
                self.no_action.append({"subject": name, "item_type": "Client Workload",
                                       "reason": "No remote MCP connections found and no published MCP client identity; "
                                                 "configure when the agent is routed through Aembit.",
                                       "source": "agent detection"})
        self.map_credentials()
        return self.to_dataset()

    def to_dataset(self) -> dict:
        for e in self._dest_no_action.values():
            uses = "; ".join(f"{a} (as {', '.join(sorted(n))})" for a, n in sorted(e["uses"].items()))
            reason = e["reason"] + "".join(f" {note}: {', '.join(sorted(ag))}." for note, ag in e["notes"].items())
            self.no_action.insert(0, {"subject": f"{e['label']} — used by {uses}", "item_type": e["item_type"],
                                      "reason": reason, "source": "; ".join(sorted(e["sources"]))})

        def clean(o):
            return {k: (sorted(v) if isinstance(v, set) else v) for k, v in o.items()}
        cws = [clean(o) for o in self.cw.values()]
        sws = [clean(o) for o in self.sw.values()]
        cps = [clean(o) for o in self.cp.values()]
        manual = []
        for o in cws + sws + cps:
            if o["status"] != "manual":
                continue
            item_type = {"client_workload": "Client Workload", "server_workload": "Server Workload",
                         "credential_provider": "Credential Provider"}[o["kind"]]
            manual.append({"item_type": item_type, "subject": o["name"], "why": o.get("reason"),
                           "action": o.get("suggestion"), "evidence": o.get("evidence") or sorted(o.get("used_by") or []),
                           "hints": o.get("hints") or None, "related": o["key"]})
        for sw in sws:
            for c in sw.get("conflicts", []):
                manual.append({"item_type": "Server Workload", "subject": sw["name"],
                               "why": "Different clients authenticate to this server differently.",
                               "action": f"Confirm the correct authentication scheme ({c}).", "related": sw["key"]})
        manual += self.extra_manual
        return {
            "schema_version": "1.0",
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "host": self.inv["host"],
            "offline": self.offline,
            "cimd_verification": self.cimd,
            "client_workloads": cws,
            "server_workloads": sws,
            "credential_providers": cps,
            "pairings": self.pairings,
            "variables": {k: {kk: vv for kk, vv in v.items() if kk != "fingerprint"} for k, v in self.variables.items()},
            "manual_actions": manual,
            "no_action": self.no_action,
            "_variable_fingerprints": {k: v["fingerprint"] for k, v in self.variables.items()},
        }


def build_plan(inventory: dict, cimd: dict | None, oauth: dict | None, offline: bool) -> dict:
    return Planner(inventory, cimd, oauth, offline).build()
