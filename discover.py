#!/usr/bin/env python3
"""Discover AI agents on this workstation and report what they connect to.

One command runs everything:

  1. scan      - agents, MCP servers, credentials, custom agents, live connections
  2. probe     - MCP OAuth metadata (skip with --offline)
  3. write     - report.html (for IT), inventory.json

With --aembit it also:

  - verifies CIMD client IDs (skip with --offline)
  - maps findings to Aembit client workloads, server workloads and credential
    providers, flagging what needs manual configuration
  - writes aembit_dataset.json/.csv and terraform/*.tf (+ MANUAL_ACTIONS.md)
  - runs terraform fmt + validate (no tenant access; skip with --no-validate)

Nothing is applied to Aembit. Review terraform/ and run `terraform apply` yourself.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import subprocess
import sys
from datetime import datetime

if sys.version_info < (3, 11):
    sys.exit("Python 3.11 or newer is required (uses tomllib).")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from aembit_discovery import __version__  # noqa: E402
from aembit_discovery.destinations import attach_destinations  # noqa: E402
from aembit_discovery.mapper import build_plan  # noqa: E402
from aembit_discovery.probes import discover_many, verify_cimd  # noqa: E402
from aembit_discovery.registry import AEMBIT_GATEWAY_HOST_RE, CIMD_CLIENTS, KNOWN_APIS  # noqa: E402
from aembit_discovery.report import render_report  # noqa: E402
from aembit_discovery.scanner import Scanner  # noqa: E402
from aembit_discovery.secrets import SecretVault  # noqa: E402
from aembit_discovery.terraform import fmt_and_validate, write_terraform  # noqa: E402


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "output"),
                   help="output folder (a timestamped sub-folder is created; default: ./output)")
    p.add_argument("--roots", nargs="+", default=["~"], metavar="DIR",
                   help="folders to search for projects, .env files and custom agents (default: ~)")
    p.add_argument("--depth", type=int, default=3, help="how deep to search under each root (default: 3)")
    p.add_argument("--offline", action="store_true",
                   help="no network: skip CIMD verification, MCP OAuth probing, DNS labelling and terraform init")
    p.add_argument("--no-browsers", action="store_true", help="skip browser extension scan")
    p.add_argument("--aembit", action="store_true",
                   help="also build the Aembit plan: CIMD verification, Aembit dataset, Terraform and manual actions")
    p.add_argument("--no-validate", action="store_true",
                   help="with --aembit: skip `terraform init/validate` (fmt still runs)")
    p.add_argument("--write-secrets", action="store_true",
                   help="with --aembit: ALSO write terraform/secrets.auto.tfvars (mode 0600) with the plaintext credentials found, "
                        "so apply can import them into Aembit. Off by default.")
    p.add_argument("--open", action="store_true", help="open the HTML report when done")
    p.add_argument("--quiet", action="store_true")
    p.add_argument("--version", action="version", version=__version__)
    args = p.parse_args()
    for flag in ("no_validate", "write_secrets"):
        if getattr(args, flag) and not args.aembit:
            p.error(f"--{flag.replace('_', '-')} requires --aembit")
    return args


def apply_probe_results(inv: dict, oauth: dict, scanner: Scanner):
    for s in inv["mcp_servers"]:
        url = s.get("url") or s.get("proxied_url")
        res = oauth.get(url) if url else None
        if not res:
            continue
        flags = set(s.get("risk_flags", []))
        if res.get("requires_auth") is False and (s.get("auth") or {}).get("method") == "oauth_dynamic_or_none":
            flags.add("remote_unauthenticated")
        if res.get("requires_auth") is not None:
            flags.discard("auth_unverified")
        s["risk_flags"] = sorted(flags)
        s.setdefault("auth", {})["verified"] = res.get("summary")
        s["auth_probe"] = res
        scanner.check("Network verification", "MCP auth discovery", url,
                      "found" if res.get("requires_auth") is not None else "error", res.get("summary"))


def write_csv(plan: dict, path: str):
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["object_type", "status", "name", "terraform_resource", "detail", "used_by_or_agents", "reason", "manual_action"])
        for cw in plan["client_workloads"]:
            w.writerow(["client_workload", cw["status"], cw["name"],
                        f"aembit_client_workload.{cw['tf_name']}" if cw["status"] == "generate" else "",
                        "; ".join(f"{i['type']}={i['value']}" for i in cw["identities"]),
                        "; ".join(cw["agents"]) or "; ".join(cw.get("evidence", [])), cw.get("reason"), cw.get("suggestion") or ""])
        for sw in plan["server_workloads"]:
            a = sw.get("authentication") or {}
            detail = (f"{sw.get('app_protocol')} {sw.get('host')}:{sw.get('port')}{sw.get('url_path') or ''} "
                      f"{a.get('method', '')}/{a.get('scheme', '')} {a.get('config') or ''}").strip() if sw["status"] == "generate" else ""
            w.writerow(["server_workload", sw["status"], sw["name"],
                        f"aembit_server_workload.{sw['tf_name']}" if sw["status"] == "generate" else "", detail,
                        "; ".join(sw["used_by"]), sw.get("reason"), sw.get("suggestion") or ""])
        for cp in plan["credential_providers"]:
            w.writerow(["credential_provider", cp["status"], cp["name"],
                        f"aembit_credential_provider.{cp['tf_name']}" if cp["status"] == "generate" else "",
                        f"{cp['type']} vars: {', '.join(cp['fields'].values())}", "; ".join(cp["used_by"]),
                        cp.get("reason"), cp.get("suggestion") or ""])


def run_aembit(args, inv: dict, cimd: dict, oauth: dict, vault: SecretVault, out: str, paths: dict, log) -> dict:
    """Build the Aembit plan and write Terraform plus the dataset. Adds the output files to `paths`."""
    log("• Building Aembit plan")
    plan = build_plan(inv, cimd, oauth, args.offline)
    tf_dir = os.path.join(out, "terraform")

    log("• Writing Terraform")
    tf_result = write_terraform(plan, tf_dir, vault, args.write_secrets)
    if args.offline:
        validation = fmt_and_validate(tf_dir, validate=False)
        validation["detail"] = "terraform fmt applied; validation skipped (--offline)"
    else:
        log("• Validating Terraform (terraform init -backend=false && terraform validate)")
        validation = fmt_and_validate(tf_dir, validate=not args.no_validate)

    paths.update({
        "Aembit dataset": os.path.join(out, "aembit_dataset.json"),
        "Aembit dataset (spreadsheet)": os.path.join(out, "aembit_dataset.csv"),
        "Terraform": tf_dir,
        "Manual actions": os.path.join(tf_dir, "MANUAL_ACTIONS.md"),
    })
    public_plan = {k: v for k, v in plan.items() if not k.startswith("_")}
    public_plan["terraform"] = {**tf_result, "validation": validation}
    with open(paths["Aembit dataset"], "w") as f:
        json.dump(public_plan, f, indent=2, default=list)
    write_csv(plan, paths["Aembit dataset (spreadsheet)"])
    return {"plan": plan, "tf_result": tf_result, "validation": validation, "tf_dir": tf_dir}


def log_aembit_summary(args, aembit: dict, paths: dict, log):
    tf_result, validation, tf_dir = aembit["tf_result"], aembit["validation"], aembit["tf_dir"]
    manual = aembit["plan"]["manual_actions"]
    by_type: dict[str, int] = {}
    for m in manual:
        by_type[m["item_type"]] = by_type.get(m["item_type"], 0) + 1
    log(f"Generated: {tf_result['client_workloads']} client workload(s), {tf_result['server_workloads']} server "
        f"workload(s), {tf_result['credential_providers']} credential provider(s)")
    log(f"Terraform: {validation['status']}" + (f" — {validation['detail']}" if validation["status"] not in ("valid",) else ""))
    if manual:
        log(f"MANUAL ACTION NEEDED: {len(manual)} item(s) — " + ", ".join(f"{n} {t}" for t, n in by_type.items()))
        log(f"  see {paths['Manual actions']}")
    if args.write_secrets:
        log(f"Secrets written: {tf_result['secrets_written']} value(s) to {tf_dir}/secrets.auto.tfvars (mode 0600) — "
            f"delete it after apply.")


def main() -> int:
    args = parse_args()
    log = (lambda *_: None) if args.quiet else (lambda m: print(m, flush=True))
    vault = SecretVault()
    scanner = Scanner(roots=args.roots, depth=args.depth, include_browsers=not args.no_browsers, vault=vault, log=log)

    log(f"Aembit agent discovery v{__version__}")
    inv = scanner.run()

    cimd, oauth = {}, {}
    if args.offline:
        if args.aembit:
            scanner.check("Network verification", "CIMD client IDs", "network", "skipped", "--offline")
        scanner.check("Network verification", "MCP auth discovery", "network", "skipped", "--offline")
    else:
        if args.aembit:
            log("• Verifying CIMD client IDs")
            cimd = verify_cimd(CIMD_CLIENTS)
            for agent, r in cimd.items():
                scanner.check("Network verification", f"CIMD client ID ({agent})", r["url"],
                              "found" if r["verified"] else "error",
                              f"client_name '{r.get('client_name')}'" if r["verified"] else r.get("reason"))
        # Aembit gateways broker auth themselves, so only skip probing them in Aembit mode.
        urls = [s.get("url") or s.get("proxied_url") for s in inv["mcp_servers"]
                if s.get("endpoint") and not s.get("disabled")
                and not (args.aembit and AEMBIT_GATEWAY_HOST_RE.search(s["endpoint"]["host"]))
                and s["endpoint"]["host"] not in ("localhost", "127.0.0.1")]
        if urls:
            log(f"• Probing {len(set(urls))} remote MCP endpoint(s) for OAuth metadata (unauthenticated GET only)")
            oauth = discover_many([u for u in urls if u])
            apply_probe_results(inv, oauth, scanner)
        log("• Labelling live connections")
        scanner.resolve_connections(inv, [a["host"] for a in KNOWN_APIS if a.get("host")])

    log("• Resolving MCP config entries to unique destinations")
    destinations = attach_destinations(inv, aembit=args.aembit)

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    host_slug = re.sub(r"[^A-Za-z0-9.-]+", "-", inv["host"]["hostname"])
    out = os.path.join(os.path.abspath(os.path.expanduser(args.out)), f"{host_slug}-{stamp}")
    os.makedirs(out, exist_ok=True)
    os.chmod(out, 0o700)

    paths = {
        "IT report": os.path.join(out, "report.html"),
        "Full inventory (redacted)": os.path.join(out, "inventory.json"),
    }
    aembit = run_aembit(args, inv, cimd, oauth, vault, out, paths, log) if args.aembit else None

    with open(paths["Full inventory (redacted)"], "w") as f:
        json.dump(inv, f, indent=2, default=list)
    with open(paths["IT report"], "w") as f:
        f.write(render_report(inv, {k: v.replace(os.path.expanduser("~"), "~") for k, v in paths.items()}, aembit))

    latest = os.path.join(os.path.dirname(out), "latest")
    try:
        if os.path.islink(latest):
            os.unlink(latest)
        if not os.path.exists(latest):
            os.symlink(os.path.basename(out), latest)
    except OSError:
        pass

    log("")
    active = [d for d in destinations if not d["all_disabled"]]
    log(f"Agents: {len(inv['agents'])}   MCP servers: {len(active)} unique "
        f"({sum(d['kind'] == 'remote_mcp' for d in active)} remote, {sum(d['kind'] == 'local_mcp' for d in active)} local) "
        f"from {len(inv['mcp_servers'])} config entries   "
        f"custom agent projects: {len(inv['custom_agents'])}   scan errors: {len(inv['scan_errors'])}")
    if aembit:
        log_aembit_summary(args, aembit, paths, log)
    log(f"\nReport: {paths['IT report']}")
    if args.open:
        subprocess.run(["open", paths["IT report"]], check=False)
    return 2 if aembit and aembit["validation"]["status"] in ("invalid",) else 0


if __name__ == "__main__":
    sys.exit(main())
