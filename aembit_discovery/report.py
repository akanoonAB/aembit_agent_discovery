"""Self-contained HTML report for IT: what was looked for, what was found, and (with --aembit) the Aembit plan."""

from __future__ import annotations

import html
from collections import Counter, defaultdict

from . import __version__

RISK_INFO = {
    "plaintext_secret": ("high", "Plaintext secret",
                         "A credential is stored in plain text in a config file that any process running as this user can read."),
    "remote_unauthenticated": ("high", "Unauthenticated remote server",
                               "The remote MCP server answered without asking for credentials."),
    "insecure_transport": ("high", "No TLS", "Traffic to a remote host is sent over plain HTTP."),
    "broad_filesystem_access": ("medium", "Broad file access", "A filesystem MCP server is given the root or home folder."),
    "unpinned_package": ("medium", "Unpinned package",
                         "The server is downloaded and run at start-up without a pinned version; a malicious update would run automatically."),
    "runs_from_downloads": ("medium", "Runs from Downloads/Desktop",
                            "The server's code lives in Downloads or Desktop, which usually means it was not installed through a vetted channel."),
    "duplicated_across_agents": ("low", "Configured in several agents",
                                 "The same server (and often the same secret) is configured in more than one agent."),
    "inconsistent_auth": ("medium", "Inconsistent auth",
                          "Agents reach this server with different authentication (e.g. a static token in one, OAuth in another)."),
    "duplicate_in_agent": ("info", "Duplicate entries",
                           "The same agent has this server configured more than once under different names."),
    "auth_unverified": ("info", "Auth negotiated at runtime",
                        "Remote server; authentication (usually OAuth) is negotiated at connect time and isn't visible in config."),
}
SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

CSS = """
:root{--bg:#f7f8fa;--panel:#fff;--ink:#1b1f24;--muted:#5b6470;--line:#e3e6ea;--accent:#3b5bdb;--accent-soft:#e7ecff;
--high:#c92a2a;--high-bg:#ffe8e8;--med:#b35c00;--med-bg:#fff1df;--low:#5f3dc4;--low-bg:#efe9ff;--info:#495057;--info-bg:#eef0f2;
--ok:#2b8a3e;--ok-bg:#e6f6ea;--code:#f1f3f5}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#111418;--panel:#181c21;--ink:#e6e8eb;--muted:#9aa3ad;--line:#2a3038;
--accent:#91a7ff;--accent-soft:#1f2a4d;--high:#ff8787;--high-bg:#3b1d1d;--med:#ffb066;--med-bg:#3a2a14;--low:#b197fc;--low-bg:#2a2140;
--info:#ced4da;--info-bg:#262b31;--ok:#69db7c;--ok-bg:#183222;--code:#20252b}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,sans-serif}
a{color:var(--accent)}
header{background:var(--panel);border-bottom:1px solid var(--line);padding:24px 32px}
header h1{margin:0 0 4px;font-size:22px;letter-spacing:-.01em}
header .meta{color:var(--muted);font-size:13px}
nav{position:sticky;top:0;z-index:5;background:var(--panel);border-bottom:1px solid var(--line);padding:0 32px;overflow-x:auto;white-space:nowrap}
nav a{display:inline-block;padding:10px 12px;color:var(--muted);text-decoration:none;font-size:13px;border-bottom:2px solid transparent}
nav a:hover{color:var(--ink);border-color:var(--accent)}
main{max-width:1280px;margin:0 auto;padding:24px 32px 64px}
section{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:20px 24px;margin:0 0 20px}
h2{font-size:17px;margin:0 0 4px}
h3{font-size:14px;margin:18px 0 8px}
p.lead{color:var(--muted);margin:0 0 14px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:4px 0 16px}
.tile{border:1px solid var(--line);border-radius:8px;padding:12px 14px}
.tile .n{font-size:26px;font-weight:650;font-variant-numeric:tabular-nums}
.tile .l{color:var(--muted);font-size:12px}
.tile.alert .n{color:var(--high)}
ul.findings{margin:0;padding-left:18px}ul.findings li{margin:3px 0}
.tbl{width:100%;overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:13px}
th{text-align:left;font-weight:600;color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.03em;border-bottom:1px solid var(--line);padding:8px 10px;position:sticky;top:0;background:var(--panel)}
td{border-bottom:1px solid var(--line);padding:8px 10px;vertical-align:top}
tr:last-child td{border-bottom:none}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
code{background:var(--code);padding:1px 5px;border-radius:4px;word-break:break-all}
.b{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11.5px;font-weight:600;margin:1px 2px 1px 0;white-space:nowrap}
.b.high{color:var(--high);background:var(--high-bg)}.b.medium{color:var(--med);background:var(--med-bg)}
.b.low{color:var(--low);background:var(--low-bg)}.b.info{color:var(--info);background:var(--info-bg)}
.b.ok{color:var(--ok);background:var(--ok-bg)}.b.accent{color:var(--accent);background:var(--accent-soft)}
.muted{color:var(--muted)}.small{font-size:12px}
details{border:1px solid var(--line);border-radius:8px;margin:8px 0;padding:0 12px}
details summary{cursor:pointer;padding:10px 0;font-weight:600}
details[open] summary{border-bottom:1px solid var(--line);margin-bottom:8px}
.agent-group{margin:14px 0 22px}
.agent-group h3{display:flex;gap:8px;align-items:center}
.legend{display:grid;grid-template-columns:auto 1fr;gap:6px 12px;font-size:13px;margin-top:8px}
.empty{color:var(--muted);font-style:italic}
footer{color:var(--muted);font-size:12px;text-align:center;padding:24px}
@media (max-width:700px){header,main,nav{padding-left:16px;padding-right:16px}section{padding:16px}}
header{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap}
.pdf-btn{display:inline-flex;align-items:center;gap:8px;background:var(--accent);color:var(--panel);border:0;border-radius:8px;
padding:9px 16px;font:600 13px/1 inherit;font-family:inherit;cursor:pointer;white-space:nowrap}
.pdf-btn:hover{filter:brightness(1.08)}.pdf-btn:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.pdf-hint{color:var(--muted);font-size:11.5px;margin-top:6px;text-align:right}
@page{size:landscape;margin:12mm}
@media print{
:root:not([data-theme=light]),:root{--bg:#fff;--panel:#fff;--ink:#1b1f24;--muted:#5b6470;--line:#d5d9de;--accent:#3b5bdb;
--accent-soft:#e7ecff;--high:#c92a2a;--high-bg:#ffe8e8;--med:#b35c00;--med-bg:#fff1df;--low:#5f3dc4;--low-bg:#efe9ff;
--info:#495057;--info-bg:#eef0f2;--ok:#2b8a3e;--ok-bg:#e6f6ea;--code:#f1f3f5}
*{-webkit-print-color-adjust:exact;print-color-adjust:exact}
nav,.no-print{display:none!important}
body{background:#fff;font-size:11px}
header{padding:0 0 10px;border-bottom:2px solid var(--ink)}
main{max-width:none;padding:12px 0 0}
section{border:none;border-radius:0;padding:0;margin:0 0 18px}
#aembit,#looked{break-before:page}
h2,h3,summary{break-after:avoid}
.tbl{overflow:visible}
table{font-size:10.5px}
thead{display:table-header-group}
th{position:static}
tr,.tile,ul.findings li{break-inside:avoid}
details{border:none;padding:0;margin:4px 0 10px}
details summary{list-style:none;padding:4px 0}
details summary::-webkit-details-marker{display:none}
code{word-break:break-word}
a{color:inherit;text-decoration:none}
footer{padding:12px 0 0}
}
"""


def e(x) -> str:
    return html.escape("" if x is None else str(x))


def badge(text, cls="info", title=None) -> str:
    t = f' title="{e(title)}"' if title else ""
    return f'<span class="b {cls}"{t}>{e(text)}</span>'


def risk_badges(flags) -> str:
    out = []
    for f in sorted(flags or [], key=lambda f: SEV_ORDER.get(RISK_INFO.get(f, ("info",))[0], 9)):
        sev, label, desc = RISK_INFO.get(f, ("info", f, f))
        out.append(badge(label, sev, desc))
    return "".join(out) or '<span class="muted">—</span>'


def table(headers: list[str], rows: list[list[str]], empty: str = "Nothing found.") -> str:
    if not rows:
        return f'<p class="empty">{e(empty)}</p>'
    th = "".join(f"<th>{e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f'<div class="tbl"><table><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table></div>'


def _dest(s: dict) -> str:
    if s.get("url") or s.get("proxied_url"):
        return f"<code>{e(s.get('url') or s.get('proxied_url'))}</code>"
    cmd = " ".join([str(s.get("command") or "")] + [str(a) for a in (s.get("args") or [])][:6])
    return f'<span class="muted small">runs locally:</span> <code>{e(cmd[:160])}</code>'


def _kind(s: dict) -> str:
    if s["transport"] != "stdio":
        return badge("Remote MCP", "accent")
    if s.get("endpoint"):
        return badge("Local bridge → remote", "accent")
    return badge("Local MCP", "info")


def _auth(s: dict) -> str:
    a = s.get("auth") or {}
    m = a.get("method", "none")
    label = {
        "authorization_header": "Static Authorization header",
        "api_key_header": "Static API-key header",
        "header_from_env": "Header from env var",
        "env_vars": "API keys in env",
        "none": "None",
        "oauth_dynamic_or_none": "OAuth at runtime / none",
    }.get(m, m)
    extra = []
    if a.get("headers"):
        extra.append(", ".join(a["headers"]))
    if a.get("env_keys"):
        extra.append(", ".join(a["env_keys"]))
    if a.get("env_refs"):
        extra.append("from " + ", ".join(a["env_refs"]))
    if a.get("verified"):
        extra.append(a["verified"])
    sub = f'<div class="muted small mono">{e("; ".join(extra))}</div>' if extra else ""
    return f"{e(label)}{sub}"


def _credential_rows(inv: dict) -> list[list[str]]:
    rows = []
    by_fp: dict = defaultdict(list)
    for s in inv["mcp_servers"]:
        for k in (s.get("env_keys") or []) + (s.get("header_keys") or []):
            if k["value_kind"] == "literal_secret":
                by_fp[(k["name"], k.get("fingerprint"))].append(("MCP config", s["source_config_path"], f"{s['agent']} / {s['server_name']}"))
    for ef in inv.get("env_files", []):
        for k in ef["keys"]:
            if k["value_kind"] == "literal_secret":
                by_fp[(k["name"], k.get("fingerprint"))].append((".env file", ef["path"], ef["project_path"]))
    for c in inv.get("credentials", []):
        if c.get("value_kind") == "literal_secret":
            by_fp[(c["name"], c.get("fingerprint"))].append((c["location_type"].replace("_", " "), c["location"],
                                                             ", ".join(c.get("exposed_to") or [])))
    for (name, _fp), locs in sorted(by_fp.items(), key=lambda kv: kv[0][0]):
        where = "<br>".join(f"<code>{e(l[1])}</code>" for l in sorted({l[1]: l for l in locs}.values()))
        users = "<br>".join(sorted({e(l[2]) for l in locs}))
        kinds = ", ".join(sorted({l[0] for l in locs}))
        copies = badge(f"{len(locs)} copies", "medium") if len(locs) > 1 else ""
        rows.append([f"<code>{e(name)}</code> {copies}", e(kinds), where, users])
    return rows


def _count_cell(a: dict) -> str:
    n, entries = a.get("mcp_destination_count", 0), a.get("mcp_config_count", 0)
    return f"{n}" + (f"<div class='muted small'>{entries} config entries</div>" if entries != n else "")


def _dest_label(dest_by_id: dict, s: dict) -> str:
    d = dest_by_id.get(s.get("destination_id"))
    return d["label"] if d else (s.get("url") or s.get("proxied_url") or s["server_name"])


def servers_for(servers: list[dict], dest_id: str) -> list[dict]:
    return [s for s in servers if s.get("destination_id") == dest_id]


def _dest_cell(d: dict | None, s: dict) -> str:
    if not d:
        return _dest(s)
    status = ""
    if d.get("running"):
        status += " " + badge("running", "ok")
    if d.get("all_disabled"):
        status += " " + badge("disabled", "info")
    if d["kind"] == "remote_mcp":
        out = f"<code>{e(d['url'])}</code>{status}"
        if d.get("aembit_gateway"):
            out += f"<div>{badge('Aembit MCP gateway', 'ok')} <span class='muted small'>tenant {e(d.get('aembit_tenant'))}</span></div>"
        return out
    out = f"<span class='muted small'>runs locally:</span> <code>{e(d['runs'])}</code>{status}"
    if d.get("upstream_apis"):
        out += "<div class='small'>calls " + ", ".join(
            f"<code>{e(u['host'] or '?')}</code> <span class='muted'>({e(u['service'])})</span>" for u in d["upstream_apis"]) + "</div>"
    return out


def _alias_line(s: dict) -> str:
    tags = []
    if s.get("disabled"):
        tags.append(badge("disabled", "info"))
    if s["transport"] == "stdio" and s.get("endpoint"):
        tags.append(badge("via local bridge", "accent"))
    loc = f"{e(s['scope'].replace('_', ' '))} · <code>{e(s['source_config_path'])}</code>"
    if s.get("project_path"):
        loc += f" <span class='muted'>(project {e(s['project_path'])})</span>"
    return f"<div style='margin-bottom:4px'><b>{e(s['server_name'])}</b> {''.join(tags)}<div class='muted small'>{loc}</div></div>"


def _auth_cell(entries: list[dict]) -> str:
    """Authentication per config entry, collapsed when every entry authenticates the same way."""
    live = [x for x in entries if not x.get("disabled")] or entries
    rendered = {}
    for x in live:
        rendered.setdefault(_auth(x), []).append(x)
    if len(rendered) == 1:
        return next(iter(rendered))
    return "".join(f"<div style='margin-bottom:4px'>{html_}<div class='muted small'>"
                   f"{e(', '.join(sorted({x['agent'] + ': ' + x['server_name'] for x in xs})))}</div></div>"
                   for html_, xs in rendered.items())


def render_aembit_section(plan: dict, validation: dict) -> str:
    manual = plan["manual_actions"]
    gen = {k: sum(1 for o in plan[k] if o["status"] == "generate") for k in ("client_workloads", "server_workloads", "credential_providers")}
    sw_by_key = {s["key"]: s for s in plan["server_workloads"]}

    def ident(cw):
        return "<br>".join(f"<code>{e(i['type'])}</code> = <code>{e(i['value'])}</code>" for i in cw.get("identities", [])) or "—"
    cw_rows = [[f"<b>{e(c['name'])}</b>", ident(c), e(", ".join(c["agents"])) or "—",
                badge({"cimd_verified": "CIMD verified", "cimd_registry": "CIMD (registry)", "redirect_uri": "Redirect URI"}.get(c["identity_source"], c["identity_source"]),
                      "ok" if c["identity_source"] == "cimd_verified" else "accent")]
               for c in plan["client_workloads"] if c["status"] == "generate"]
    sw_rows = []
    for s in plan["server_workloads"]:
        if s["status"] != "generate":
            continue
        a = s.get("authentication")
        auth = f"{e(a['method'])} / {e(a['scheme'])}" + (f" <code>{e(a['config'])}</code>" if a.get("config") else "") if a else "—"
        warn = f"<div class='small' style='color:var(--high)'>{e(s['warning'])}</div>" if s.get("warning") else ""
        aliases = (", ".join(f"<code>{e(x)}</code>" for x in s.get("aliases", []))
                   + (f"<div class='muted small'>{e(', '.join(s.get('agents', [])))}</div>" if s.get("agents") else ""))
        sw_rows.append([f"<b>{e(s['name'])}</b>{warn}", e(s["app_protocol"]),
                        f"<code>{e(s['host'])}:{s['port']}{e(s.get('url_path') or '')}</code>", auth,
                        aliases or f"<span class='muted small'>{len(s['used_by'])} source(s)</span>"])
    cp_rows = []
    for c in plan["credential_providers"]:
        if c["status"] != "generate":
            continue
        sw = sw_by_key.get(c["server_workload"])
        better = f"<div class='small muted'>Recommended: {e(c['better_alternative'])}</div>" if c.get("better_alternative") else ""
        cp_rows.append([f"<b>{e(c['name'])}</b>{better}", f"<code>{e(c['type'])}</code>", e(sw["name"] if sw else "—"),
                        ", ".join(f"<code>var.{e(v)}</code>" for v in c["fields"].values())])
    man_rows = [[badge(m["item_type"], "medium"), f"<b>{e(m['subject'])}</b>", e(m.get("why")), e(m.get("action") or "—")] for m in manual]
    na_rows = [[e(n["subject"]), e(n["item_type"]), e(n["reason"])] for n in plan["no_action"]]

    vstat = validation.get("status")
    vbadge = badge({"valid": "terraform validate: passed", "invalid": "terraform validate: FAILED", "formatted": "formatted",
                    "skipped": "validation skipped", "init_failed": "terraform init failed"}.get(vstat, vstat),
                   "ok" if vstat == "valid" else "high" if vstat in ("invalid", "init_failed") else "info", validation.get("detail"))

    return f"""<section id="aembit"><h2>Aembit configuration plan</h2>
<p class="lead">Objects generated as Terraform for the Aembit provider, plus items that need a person to configure. {vbadge}</p>
<div class="tiles">
<div class="tile"><div class="n">{gen['client_workloads']}</div><div class="l">Client workloads</div></div>
<div class="tile"><div class="n">{gen['server_workloads']}</div><div class="l">Server workloads</div></div>
<div class="tile"><div class="n">{gen['credential_providers']}</div><div class="l">Credential providers</div></div>
<div class="tile{' alert' if manual else ''}"><div class="n">{len(manual)}</div><div class="l">Manual actions</div></div></div>
<h3>Client workloads (agents)</h3>
{table(["Name", "Identity", "Agents covered", "Source"], cw_rows, "None generated.")}
<h3>Server workloads</h3>
{table(["Name", "Protocol", "Endpoint", "Authentication", "Configured as / agents"], sw_rows, "None generated.")}
<h3>Credential providers</h3>
{table(["Name", "Type", "Server workload", "Terraform variables"], cp_rows, "None generated.")}
<h3>Requires manual configuration</h3>
{table(["Type", "Subject", "Why it was not generated", "What to do"], man_rows, "Nothing requires manual configuration.")}
<details><summary>No Aembit object needed ({len(na_rows)})</summary>{table(["Subject", "Object", "Reason"], na_rows)}</details>
</section>
"""


def render_report(inv: dict, paths: dict, aembit: dict | None = None) -> str:
    """`aembit` holds {"plan", "validation", ...} from an --aembit run; None renders the general report."""
    host = inv["host"]
    agents = inv["agents"]
    servers = inv["mcp_servers"]
    dests = inv.get("mcp_destinations", [])
    dest_by_id = {d["id"]: d for d in dests}
    active = [s for s in servers if not s.get("disabled")]
    active_dests = [d for d in dests if not d["all_disabled"]]
    remote = [d for d in active_dests if d["kind"] == "remote_mcp"]
    cred_rows = _credential_rows(inv)
    n_plain_files = len({s["source_config_path"] for s in servers if "plaintext_secret" in s.get("risk_flags", [])} |
                        {ef["path"] for ef in inv.get("env_files", []) if any(k["value_kind"] == "literal_secret" for k in ef["keys"])} |
                        {c["location"] for c in inv.get("credentials", []) if c.get("value_kind") == "literal_secret"})
    flag_counts = Counter(f for d in active_dests for f in d.get("risk_flags", []))
    remote_hosts = sorted({d["host"] for d in remote})

    # ---- key findings
    findings = []
    running = [a for a in agents if a.get("running")]
    findings.append(f"<b>{len(agents)}</b> AI agent(s) detected, <b>{len(running)}</b> running at scan time.")
    findings.append(f"<b>{len(active_dests)}</b> unique MCP server(s) — <b>{len(remote)}</b> remote, "
                    f"<b>{len(active_dests) - len(remote)}</b> local — configured through <b>{len(active)}</b> config "
                    f"entries across {len({s['agent'] for s in active})} agent(s). Servers are identified by where they "
                    f"connect, not by the name each agent gives them.")
    if cred_rows:
        findings.append(f"<b>{len(cred_rows)}</b> distinct plaintext credential(s) found across <b>{n_plain_files}</b> file(s) "
                        f"(values are not included in this report).")
    for flag in ("remote_unauthenticated", "insecure_transport", "inconsistent_auth", "unpinned_package", "runs_from_downloads"):
        if flag_counts.get(flag):
            sev, label, desc = RISK_INFO[flag]
            findings.append(f"{badge(label, sev)} on {flag_counts[flag]} server(s): {e(desc)}")
    if inv.get("custom_agents"):
        findings.append(f"<b>{len(inv['custom_agents'])}</b> home-grown agent / MCP server project(s) found.")
    if inv.get("scan_errors"):
        findings.append(f"{badge('Incomplete', 'medium')} {len(inv['scan_errors'])} location(s) could not be read — see "
                        f"<a href='#limits'>Scan limitations</a>.")

    tiles = [
        (len(agents), "AI agents", False), (len(active_dests), "Unique MCP servers", False), (len(remote_hosts), "Remote hosts", False),
        (len(cred_rows), "Plaintext credentials", bool(cred_rows)),
    ]
    if aembit:
        plan = aembit["plan"]
        n_gen = sum(1 for k in ("client_workloads", "server_workloads", "credential_providers")
                    for o in plan[k] if o["status"] == "generate")
        manual = plan["manual_actions"]
        tiles += [(n_gen, "Aembit objects generated", False), (len(manual), "Manual actions", bool(manual))]
    tiles_html = "".join(f'<div class="tile{" alert" if a else ""}"><div class="n">{n}</div><div class="l">{e(l)}</div></div>'
                         for n, l, a in tiles)

    # ---- agents
    def sig_text(a):
        parts = []
        for sg in a["signals"]:
            t = sg["type"]
            if t == "app_bundle":
                parts.append(f"app <code>{e(sg.get('path'))}</code>")
            elif t == "binary":
                parts.append(f"binary <code>{e(sg.get('path'))}</code>")
            elif t in ("brew", "npm_global"):
                parts.append(f"{'Homebrew' if t == 'brew' else 'npm'} <code>{e(sg.get('package'))}</code>")
            elif t == "ide_extension":
                parts.append(f"{e(sg.get('host'))} extension <code>{e(sg.get('extension_id'))}</code> {e(sg.get('version'))}")
            elif t == "process":
                parts.append(f"{sg['count']} process(es)")
            elif t == "config_file":
                parts.append(f"config <code>{e(sg.get('path'))}</code>")
        return "<br>".join(parts)

    agent_rows = []
    for a in sorted(agents, key=lambda a: (-a.get("mcp_destination_count", 0), a["name"])):
        status = badge("running", "ok") if a.get("running") else ""
        if a["install_evidence"].startswith("config_only"):
            status += badge("config only", "medium", a["install_evidence"])
        agent_rows.append([f"<b>{e(a['name'])}</b><div class='muted small'>{e(a['vendor'])}</div>",
                           e(a["category"].replace("_", " ")), e(a.get("version") or "—"), status or badge("installed", "info"),
                           _count_cell(a), sig_text(a) + (f"<div class='muted small'>{e(a['note'])}</div>" if a.get("note") else "")])

    # ---- connections per agent
    conn_html = []
    by_agent: dict[str, list] = defaultdict(list)
    for s in servers:
        by_agent[s["agent"]].append(s)
    for agent in sorted(by_agent):
        groups: dict[str, list] = defaultdict(list)
        for s in by_agent[agent]:
            groups[s.get("destination_id") or s["server_name"]].append(s)
        rows = []
        order = sorted(groups.items(), key=lambda kv: (all(x.get("disabled") for x in kv[1]),
                                                       kv[1][0]["transport"] == "stdio" and not kv[1][0].get("endpoint"),
                                                       _dest_label(dest_by_id, kv[1][0])))
        for _, entries in order:
            d = dest_by_id.get(entries[0].get("destination_id"))
            rows.append([_dest_cell(d, entries[0]), "".join(sorted({_kind(x) for x in entries})),
                         "".join(_alias_line(x) for x in entries), _auth_cell(entries),
                         risk_badges(sorted({f for x in entries if not x.get("disabled") for f in x.get("risk_flags", [])}))])
        n_entries = len(by_agent[agent])
        sub = f"{len(groups)} server(s)" + (f" from {n_entries} config entries" if n_entries != len(groups) else "")
        conn_html.append(f'<div class="agent-group"><h3>{e(agent)} <span class="muted small">{sub}</span></h3>'
                         + table(["MCP server (destination)", "Type", "Configured as", "Authentication", "Findings"], rows) + "</div>")

    # ---- unique MCP servers across all agents
    dest_rows = []
    for d in dests:
        uses = defaultdict(list)
        for c in d["configs"]:
            uses[c["agent"]].append(c)
        used = "".join(
            f"<div><b>{e(a)}</b> as " + ", ".join(f"<code>{e(c['server_name'])}</code>" for c in cs)
            + "".join(f" <span class='muted small'>({e(m)})</span>" for m in sorted({c['connection'] for c in cs}) if m == "via local bridge")
            + (" " + badge("disabled", "info") if all(c["disabled"] for c in cs) else "") + "</div>"
            for a, cs in sorted(uses.items()))
        srv = servers_for(servers, d["id"])
        dest_rows.append([f"<div style='margin-bottom:4px'>{_kind(srv[0])}</div>{_dest_cell(d, srv[0])}", used,
                          _auth_cell(srv), risk_badges(d["risk_flags"])])

    # ---- live network
    rt = inv.get("runtime", {})
    live_rows = [[e(c["agent"]), e(", ".join(c["processes"])),
                  (f"<b>{e(c['hostname'])}</b><div class='muted small'>{e(c.get('hostname_source'))}</div>" if c.get("hostname") else '<span class="muted">unresolved</span>'),
                  f"<code>{e(c['remote_ip'])}:{e(c['remote_port'])}</code>", str(c["count"])]
                 for c in rt.get("connections", [])]
    listen_rows = [[e(l["agent"]), e(l["process"]), f"<code>{e(l['address'])}</code>"] for l in rt.get("listeners", [])]
    proc_rows = [[e(p["parent_agent"]), str(p["pid"]), f"<code>{e(p['command'])} {e(' '.join(p['args'])[:140])}</code>",
                  e(p.get("matched_server") or "—")] for p in rt.get("mcp_processes", [])]

    # ---- custom agents, other
    ca_rows = [[f"<code>{e(c['path'])}</code>", e(c["kind_guess"].replace("_", " ")), ", ".join(f"<code>{e(s)}</code>" for s in c["sdks"]),
                e(", ".join(c["manifests"])), ", ".join(f"<code>{e(k)}</code>" for k in c.get("env_keys", [])) or "—",
                e(", ".join(c["found_via"]))] for c in inv.get("custom_agents", [])]
    la_rows = [[f"<code>{e(l['path'])}</code>", e(l.get("label")), f"<code>{e(' '.join(l['program']))}</code>",
                badge("at login", "info") if l["run_at_load"] else ""] for l in inv.get("launch_agents", [])]
    be_rows = [[e(b["browser"]), e(b["profile"]), f"<b>{e(b['name'])}</b> <span class='muted small'>{e(b.get('version'))}</span>",
                f"<code>{e(b['extension_id'])}</code>", e(", ".join(b.get("permissions") or [])[:200])] for b in inv.get("browser_extensions", [])]

    # ---- what was looked for
    checks = inv.get("checks", [])
    cat_counts: dict[str, Counter] = defaultdict(Counter)
    for c in checks:
        cat_counts[c["category"]][c["status"]] += 1
    look_html = []
    for cat in cat_counts:
        cc = cat_counts[cat]
        rows = [[e(c["target"]), f"<code>{e(c['location'])}</code>",
                 badge(c["status"].replace("_", " "), {"found": "ok", "not_found": "info", "error": "high", "skipped": "medium"}.get(c["status"], "info")),
                 e(c.get("detail") or "")]
                for c in sorted((c for c in checks if c["category"] == cat), key=lambda c: (c["status"] != "found", c["status"] != "error", c["target"]))]
        summary = " ".join(badge(f"{n} {s.replace('_', ' ')}", {"found": "ok", "error": "high", "skipped": "medium"}.get(s, "info"))
                           for s, n in sorted(cc.items()))
        look_html.append(f"<details><summary>{e(cat)} &nbsp; {summary}</summary>"
                         + table(["Looking for", "Location", "Result", "Detail"], rows) + "</details>")

    err_rows = [[f"<code>{e(x['path'])}</code>", e(x["error"]), e(x.get("detail")), e(x.get("likely_fix") or "")]
                for x in inv.get("scan_errors", [])]
    notes = "".join(f"<li>{e(n)}</li>" for n in inv.get("notes", []))
    legend = "".join(f"<div>{badge(label, sev)}</div><div>{e(desc)}</div>" for _, (sev, label, desc) in RISK_INFO.items())

    nav = "".join(f'<a href="#{i}">{t}</a>' for i, t in [
        ("summary", "Summary"), ("agents", "Agents"), ("servers", "MCP servers"), ("connections", "Per agent"), ("live", "Live activity"),
        ("credentials", "Credentials"), ("custom", "Custom agents")]
        + ([("aembit", "Aembit plan")] if aembit else [])
        + [("files", "Output files"), ("looked", "What we looked for"), ("limits", "Limitations")])

    files_list = "".join(f"<li><code>{e(v)}</code> — {e(k)}</li>" for k, v in paths.items())
    aembit_html = render_aembit_section(aembit["plan"], aembit["validation"]) if aembit else ""

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AI Agent Inventory - {e(host['hostname'])} - {e(inv['scanned_at'][:10])}</title><style>{CSS}</style></head>
<body>
<header><div><h1>AI Agent Inventory &amp; Access Report</h1>
<div class="meta">Host <b>{e(host['hostname'])}</b> · user <b>{e(host['user'])}</b> · {e(host['os'])} ({e(host['arch'])}) ·
scanned {e(inv['scanned_at'])} in {e(inv.get('scan_duration_s'))}s · scanner v{e(__version__)}</div></div>
<div class="no-print"><button type="button" class="pdf-btn" id="save-pdf" aria-label="Save this report as a PDF">
<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"
stroke-linejoin="round" aria-hidden="true"><path d="M12 3v12"/><path d="m7 10 5 5 5-5"/><path d="M5 21h14"/></svg>Save as PDF</button>
<div class="pdf-hint">In the print dialog, choose <b>Save as PDF</b> as the destination.</div></div></header>
<nav>{nav}</nav>
<main>
<section id="summary"><h2>Summary</h2>
<p class="lead">AI agents installed on this workstation, what they connect to, and how those connections authenticate.
Secret values were never written to this report; credentials are listed by name and location only.</p>
<div class="tiles">{tiles_html}</div>
<ul class="findings">{''.join(f'<li>{f}</li>' for f in findings)}</ul>
</section>

<section id="agents"><h2>AI agents found</h2>
<p class="lead">Desktop apps, CLIs, IDEs and IDE extensions that act as AI agents, and the evidence used to detect each one.</p>
{table(["Agent", "Type", "Version", "Status", "MCP servers", "Detected by"], agent_rows, "No AI agents detected.")}
</section>

<section id="servers"><h2>MCP servers</h2>
<p class="lead">Each unique MCP server found, identified by where it connects (URL for remote servers; the code it runs and
the APIs it calls for local ones). Agents often give the same server different names; every name is listed under
<b>Used by</b>.</p>
{table(["MCP server (destination)", "Used by (agent → configured name)", "Authentication", "Findings"], dest_rows, "No MCP servers configured.")}
</section>

<section id="connections"><h2>What each agent connects to</h2>
<p class="lead">The MCP servers each agent can reach, grouped by destination. <b>Configured as</b> lists every entry
(name and config file) that points at the same server. <b>Remote MCP</b> servers are reached over the network;
<b>Local MCP</b> servers run as child processes on this machine and often hold API keys for upstream services.</p>
{''.join(conn_html) or '<p class="empty">No MCP servers configured.</p>'}
<details><summary>Finding definitions</summary><div class="legend">{legend}</div></details>
</section>

<section id="live"><h2>Live activity at scan time</h2>
<p class="lead">Network connections observed from running agent processes and the MCP servers they launched.</p>
<h3>Outbound connections</h3>
{table(["Agent", "Process", "Remote host", "Address", "Sockets"], live_rows, "No established outbound connections from agent processes (or no agents running).")}
<h3>Running MCP server processes</h3>
{table(["Launched by", "PID", "Command", "Matches configured server"], proc_rows, "No MCP server processes running.")}
<h3>Listening ports</h3>
{table(["Agent", "Process", "Address"], listen_rows, "No agent processes listening on TCP ports.")}
</section>

<section id="credentials"><h2>Credentials found</h2>
<p class="lead">Static credentials stored in plain text. Names and locations only; values were not copied into this report.
The same key appearing in several places usually means it was pasted into multiple agents.</p>
{table(["Credential", "Stored in", "Location(s)", "Used by"], cred_rows, "No plaintext credentials found.")}
</section>

<section id="custom"><h2>Custom agents, launch agents &amp; browser extensions</h2>
<h3>Home-grown agents and MCP servers</h3>
{table(["Project", "Kind", "SDKs", "Manifests", "Secrets in .env", "Found via"], ca_rows, "No projects using agent or MCP SDKs found in the scanned folders.")}
<h3>Launch agents / daemons</h3>
{table(["Plist", "Label", "Program", ""], la_rows, "No AI-related launchd jobs.")}
<h3>AI browser extensions</h3>
{table(["Browser", "Profile", "Extension", "ID", "Permissions"], be_rows, "No AI browser extensions found (or browser profiles not readable).")}
</section>

{aembit_html}
<section id="files"><h2>Output files</h2><ul class="small">{files_list}</ul></section>

<section id="looked"><h2>What this scan looked for</h2>
<p class="lead">Every location and signal checked, including those where nothing was found. {len(checks)} checks in total.</p>
{''.join(look_html)}
</section>

<section id="limits"><h2>Scan limitations</h2>
<h3>Locations that could not be read</h3>
{table(["Path", "Error", "Detail", "How to fix"], err_rows, "All locations were readable.")}
<h3>Notes</h3><ul class="small">{notes}</ul>
</section>
</main>
<footer>Generated by aembit-agent-discovery v{e(__version__)} · read-only scan · no secret values are included in this file</footer>
<script>
(function () {{
  // Expand every collapsed section while printing so the PDF is complete, then restore.
  var expanded = [];
  window.addEventListener("beforeprint", function () {{
    document.querySelectorAll("details:not([open])").forEach(function (d) {{ d.open = true; expanded.push(d); }});
  }});
  window.addEventListener("afterprint", function () {{
    expanded.forEach(function (d) {{ d.open = false; }});
    expanded = [];
  }});
  document.getElementById("save-pdf").addEventListener("click", function () {{ window.print(); }});
}})();
</script>
</body></html>"""
