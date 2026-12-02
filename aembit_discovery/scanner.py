"""Host scanner: finds AI agents, their MCP servers, credentials and live connections.

Every probe is recorded through Scanner.check() so the report can show what
was looked for, not only what was found. The scanner only reads files and
runs read-only local commands (ps, lsof); it never modifies the host.
"""

from __future__ import annotations

import glob
import json
import os
import platform
import plistlib
import re
import shlex
import shutil
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urlparse

from . import __version__
from .registry import (
    AGENT_SDKS, AGENTS, AI_EXTENSION_NAME_RE, BROWSER_PROFILES, ENV_FILE_NAMES, KNOWN_APIS, MANIFESTS,
    PRUNE_DIRS, SHELL_PROFILES, STDIO_BRIDGE_PACKAGES, VSCODE_FAMILY,
)
from .secrets import SecretVault, classify, describe, referenced_names, strip_url_secrets

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None
try:
    import yaml  # optional
except ModuleNotFoundError:
    yaml = None

HOME = os.path.expanduser("~")
PACKAGE_RUNNERS = {"npx", "uvx", "bunx", "pipx", "pnpx", "dlx", "docker", "podman", "deno"}


def expand(p: str) -> str:
    return os.path.expanduser(p)


def short(p: str | None) -> str | None:
    """Display paths relative to ~ (keeps reports readable and less identifying)."""
    if not p or not isinstance(p, str):
        return p
    return p.replace(HOME, "~") if HOME and HOME != "/" else p


def short_args(args: list) -> list:
    return [short(a) if isinstance(a, str) else a for a in args]


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas outside of strings."""
    out, i, n, in_str, esc = [], 0, len(text), False, False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j == -1 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j == -1 else j + 2
        else:
            out.append(c)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def load_structured(path: str, fmt: str):
    with open(path, "rb") as f:
        raw = f.read()
    if fmt == "toml":
        if tomllib is None:
            raise RuntimeError("tomllib unavailable (Python 3.11+ required)")
        return tomllib.loads(raw.decode("utf-8", "replace"))
    if fmt == "yaml":
        if yaml is None:
            raise RuntimeError("PyYAML not installed; YAML config detected but not parsed")
        return yaml.safe_load(raw) or {}
    text = raw.decode("utf-8", "replace")
    if not text.strip():
        return {}
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return json.loads(strip_jsonc(text))


def dig(obj, dotted: str):
    for part in dotted.split("."):
        if not isinstance(obj, dict):
            return None
        obj = obj.get(part)
    return obj


def run_cmd(cmd: list[str], timeout: int = 20) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", f"{cmd[0]} not found"
    except subprocess.TimeoutExpired:
        return 124, "", f"{cmd[0]} timed out after {timeout}s"


def parse_endpoint(url: str) -> dict | None:
    try:
        u = urlparse(url)
    except ValueError:
        return None
    if u.scheme not in ("http", "https", "ws", "wss") or not u.hostname:
        return None
    try:
        port = u.port
    except ValueError:
        port = None
    if port is None:
        port = 443 if u.scheme in ("https", "wss") else 80
    return {"scheme": u.scheme, "host": u.hostname.lower(), "port": port, "path": u.path or "/"}


class Scanner:
    def __init__(self, roots: list[str] | None = None, depth: int = 3, include_browsers: bool = True,
                 max_dirs: int = 60000, vault: SecretVault | None = None, log=print):
        self.roots = [expand(r) for r in (roots or ["~"])]
        self.depth = depth
        self.include_browsers = include_browsers
        self.max_dirs = max_dirs
        self.vault = vault if vault is not None else SecretVault()
        self.log = log
        self.checks: list[dict] = []
        self.errors: list[dict] = []
        self.notes: list[str] = []
        self.config_files_read: list[str] = []
        self.mcp_servers: list[dict] = []
        self.credentials: list[dict] = []
        self.project_dirs: dict[str, set] = {}
        self._parsed: set[str] = set()
        self._ps: list[dict] = []

    # ------------------------------------------------------------------ utils
    def check(self, category: str, target: str, location: str, status: str, detail: str | None = None):
        self.checks.append({"category": category, "target": target, "location": short(location),
                            "status": status, "detail": detail})

    def error(self, path: str, exc: Exception | str, fix: str | None = None):
        err = {"path": short(path), "error": type(exc).__name__ if isinstance(exc, Exception) else "Error",
               "detail": short(str(exc))}
        if fix:
            err["likely_fix"] = fix
        elif isinstance(exc, PermissionError):
            err["likely_fix"] = "Grant Full Disk Access to the terminal app running the scan (System Settings > Privacy & Security)."
        self.errors.append(err)

    # ------------------------------------------------------------------- main
    def run(self) -> dict:
        t0 = time.time()
        self.log("• Collecting host information")
        host = self.host_info()
        self.log("• Listing running processes")
        self._ps = self.process_list()
        self.log("• Detecting installed AI agents")
        agents = self.detect_agents()
        self.log("• Reading agent MCP configuration files")
        self.scan_agent_configs()
        self.log("• Searching project folders for MCP configs, .env files and custom agents")
        custom_agents, env_files = self.scan_projects()
        self.log("• Checking shell profiles and environment for API keys")
        self.scan_shell_credentials()
        self.log("• Correlating running MCP server processes and live network connections")
        runtime = self.scan_runtime(agents)
        self.log("• Checking launch agents" + (" and browser extensions" if self.include_browsers else ""))
        launch_agents = self.scan_launch_agents()
        browser_ext = self.scan_browser_extensions() if self.include_browsers else []
        self.notes += [
            "Remote connectors configured in the cloud (claude.ai, chatgpt.com, Microsoft Copilot Studio, Warp) "
            "have no local footprint and are not visible to this scan.",
            "OAuth tokens held in the macOS Keychain or app secret storage are not read by this scan.",
            "auth.method 'oauth_dynamic_or_none' means the client discovers OAuth at connect time; the network "
            "probe (when enabled) checks whether the server actually requires authentication.",
        ]
        return {
            "schema_version": "1.0",
            "scanner_version": __version__,
            "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "scan_duration_s": round(time.time() - t0, 1),
            "host": host,
            "agents": agents,
            "mcp_servers": self.mcp_servers,
            "credentials": self.credentials,
            "custom_agents": custom_agents,
            "env_files": env_files,
            "runtime": runtime,
            "launch_agents": launch_agents,
            "browser_extensions": browser_ext,
            "config_files_read": sorted(set(self.config_files_read)),
            "checks": self.checks,
            "scan_errors": self.errors,
            "notes": self.notes,
        }

    # ------------------------------------------------------------------- host
    def host_info(self) -> dict:
        mac_ver = platform.mac_ver()[0]
        return {
            "hostname": socket.gethostname(),
            "user": os.environ.get("USER") or os.path.basename(HOME),
            "os": f"macOS {mac_ver}" if mac_ver else f"{platform.system()} {platform.release()}",
            "arch": platform.machine(),
            "python": platform.python_version(),
        }

    def process_list(self) -> list[dict]:
        rc1, out_comm, err1 = run_cmd(["ps", "-axo", "pid=,ppid=,user=,comm="])
        rc2, out_args, err2 = run_cmd(["ps", "-axww", "-o", "pid=,args="])
        if rc1 or rc2:
            self.check("Runtime", "Process list", "ps", "error", err1 or err2)
            return []
        args_by_pid = {}
        for line in out_args.splitlines():
            parts = line.strip().split(None, 1)
            if parts and parts[0].isdigit():
                args_by_pid[int(parts[0])] = parts[1] if len(parts) > 1 else ""
        procs = []
        for line in out_comm.splitlines():
            parts = line.strip().split(None, 3)
            if len(parts) < 4 or not parts[0].isdigit():
                continue
            pid = int(parts[0])
            procs.append({"pid": pid, "ppid": int(parts[1]), "user": parts[2], "comm": parts[3],
                          "args": args_by_pid.get(pid, parts[3])})
        self.check("Runtime", "Process list", "ps -ax", "found", f"{len(procs)} processes")
        return procs

    # ------------------------------------------------------------ agent detect
    def _npm_roots(self) -> list[str]:
        roots = ["/opt/homebrew/lib/node_modules", "/usr/local/lib/node_modules", expand("~/.npm-global/lib/node_modules"),
                 expand("~/.volta/tools/image/packages")]
        roots += glob.glob(expand("~/.nvm/versions/node/*/lib/node_modules"))
        roots += glob.glob(expand("~/.local/share/fnm/node-versions/*/installation/lib/node_modules"))
        return [r for r in roots if os.path.isdir(r)]

    def _ext_dirs(self) -> dict[str, str]:
        return {
            "VS Code": expand("~/.vscode/extensions"),
            "VS Code Insiders": expand("~/.vscode-insiders/extensions"),
            "Cursor": expand("~/.cursor/extensions"),
            "Windsurf": expand("~/.windsurf/extensions"),
        }

    @staticmethod
    def _app_info(path: str) -> dict:
        info = {}
        try:
            with open(os.path.join(path, "Contents", "Info.plist"), "rb") as f:
                pl = plistlib.load(f)
            info["bundle_id"] = pl.get("CFBundleIdentifier")
            info["version"] = pl.get("CFBundleShortVersionString") or pl.get("CFBundleVersion")
        except Exception:
            pass
        return info

    def _match_procs(self, patterns: list[str]) -> list[dict]:
        hits = []
        regs = [re.compile(p) for p in patterns]
        for p in self._ps:
            if p["pid"] == os.getpid():
                continue
            if any(r.search(p["comm"]) or r.search(p["args"]) for r in regs):
                if re.search(r"Helper|crashpad", p["comm"]):
                    continue
                hits.append(p)
        return hits

    def detect_agents(self) -> list[dict]:
        npm_roots = self._npm_roots()
        ext_dirs = self._ext_dirs()
        ext_listing = {}
        for host, d in ext_dirs.items():
            try:
                ext_listing[host] = os.listdir(d)
            except FileNotFoundError:
                ext_listing[host] = []
            except PermissionError as e:
                self.error(d, e)
                ext_listing[host] = []
        brew_prefixes = ["/opt/homebrew", "/usr/local"]
        found = []
        for spec in AGENTS:
            name = spec["name"]
            signals, app_version, pkg_version = [], None, None
            cat = "Agent installation"
            for app in spec.get("apps", []) + [g for pat in spec.get("app_globs", []) for g in glob.glob(expand(pat))]:
                p = expand(app)
                if os.path.isdir(p):
                    info = self._app_info(p)
                    app_version = app_version or info.get("version")
                    signals.append({"type": "app_bundle", "bundle_id": info.get("bundle_id"), "path": short(p)})
                    self.check(cat, name, p, "found", f"app bundle {info.get('bundle_id') or ''} {info.get('version') or ''}".strip())
                else:
                    self.check(cat, name, p, "not_found", "app bundle")
            for b in spec.get("binaries", []):
                p = shutil.which(b)
                if p:
                    signals.append({"type": "binary", "name": b, "path": short(p)})
                    self.check(cat, name, f"$PATH:{b}", "found", short(os.path.realpath(p)))
                else:
                    self.check(cat, name, f"$PATH:{b}", "not_found", "binary on PATH")
            for xp in spec.get("extra_binary_paths", []):
                p = expand(xp)
                if os.path.exists(p) and not any(s.get("path") == short(p) for s in signals):
                    signals.append({"type": "binary", "name": os.path.basename(p), "path": short(p)})
                    self.check(cat, name, p, "found", "binary")
            for pkg in spec.get("brew", []):
                hit = None
                for pre in brew_prefixes:
                    for sub in ("Cellar", "Caskroom"):
                        d = os.path.join(pre, sub, pkg)
                        if os.path.isdir(d):
                            hit = d
                if hit:
                    vers = sorted(os.listdir(hit))
                    pkg_version = pkg_version or (vers[-1] if vers else None)
                    signals.append({"type": "brew", "package": pkg, "version": vers[-1] if vers else None})
                    self.check(cat, name, hit, "found", "Homebrew package")
                else:
                    self.check(cat, name, f"brew:{pkg}", "not_found", "Homebrew package")
            for pkg in spec.get("npm", []):
                hit = None
                for root in npm_roots:
                    pj = os.path.join(root, pkg, "package.json")
                    if os.path.isfile(pj):
                        try:
                            with open(pj) as f:
                                hit = (root, json.load(f).get("version"))
                        except Exception:
                            hit = (root, None)
                        break
                if hit:
                    pkg_version = pkg_version or hit[1]
                    signals.append({"type": "npm_global", "package": pkg, "version": hit[1]})
                    self.check(cat, name, os.path.join(hit[0], pkg), "found", f"npm global {hit[1] or ''}")
                else:
                    self.check(cat, name, f"npm -g:{pkg}", "not_found", "global npm package")
            for ext_id in spec.get("ide_extensions", []):
                for host, entries in ext_listing.items():
                    matches = [e for e in entries if e.lower().startswith(ext_id.lower() + "-")]
                    if matches:
                        ver = matches[-1][len(ext_id) + 1:]
                        pkg_version = pkg_version or ver.split("-")[0]
                        signals.append({"type": "ide_extension", "host": host, "extension_id": ext_id, "version": ver})
                        self.check(cat, name, os.path.join(ext_dirs[host], matches[-1]), "found", f"{host} extension")
                    else:
                        self.check(cat, name, f"{ext_dirs[host]}/{ext_id}-*", "not_found", f"{host} extension")
            procs = self._match_procs(spec.get("process_patterns", []))
            if spec.get("process_patterns"):
                if procs:
                    signals.append({"type": "process", "pids": [p["pid"] for p in procs][:20], "count": len(procs)})
                    self.check(cat, name, "running processes", "found", f"{len(procs)} running")
                else:
                    self.check(cat, name, "running processes", "not_found", "not running")
            config_hits = [c[0] for c in spec.get("config_files", []) if os.path.exists(expand(c[0]))]
            config_hits += [g for pat in spec.get("config_globs", []) for g in glob.glob(expand(pat))]
            installed = [s for s in signals if s["type"] != "process"]
            # CLIs and extensions report the package version; helper app bundles (URL handlers) do not.
            version = (pkg_version or app_version) if spec["category"] in ("cli", "ide_extension") else (app_version or pkg_version)
            if not signals and not config_hits:
                continue
            for c in config_hits:
                if not any(s.get("path") == short(expand(c)) for s in signals):
                    signals.append({"type": "config_file", "path": short(expand(c))})
            if installed:
                evidence = "installed"
            elif procs:
                evidence = "running"
            else:
                evidence = "config_only (app not found; possibly uninstalled, config left behind)"
            rec = {"name": name, "vendor": spec["vendor"], "category": spec["category"], "signals": signals,
                   "version": version, "install_evidence": evidence, "running": bool(procs),
                   "pids": [p["pid"] for p in procs]}
            if spec.get("note"):
                rec["note"] = spec["note"]
            if spec.get("shares_identity_with"):
                rec["shares_identity_with"] = spec["shares_identity_with"]
            found.append(rec)
        return found

    # --------------------------------------------------------- MCP parsing
    def _servers_from(self, data, servers_key: str):
        if servers_key == "opencode":
            m = data.get("mcp") if isinstance(data, dict) else None
            return m if isinstance(m, (dict, list)) else None
        return dig(data, servers_key) if servers_key else data

    def _iter_servers(self, container):
        if isinstance(container, dict):
            for name, entry in container.items():
                if isinstance(entry, dict):
                    yield str(name), entry
        elif isinstance(container, list):
            for i, entry in enumerate(container):
                if isinstance(entry, dict):
                    yield str(entry.get("name") or f"server_{i}"), entry

    def _parse_headers(self, hdrs, source: str) -> list[dict]:
        out = []
        if isinstance(hdrs, dict):
            for k, v in hdrs.items():
                d = describe(k, v, self.vault, source)
                # Any non-reference Authorization/API-key header is a credential.
                if d["value_kind"] == "literal" and re.search(r"auth|key|token|secret", k, re.I):
                    d = describe(k, v, self.vault, source)
                    d["value_kind"] = "literal_secret"
                    d["fingerprint"] = self.vault.put(str(v).strip())
                if isinstance(v, str):
                    low = v.strip().lower()
                    d["scheme_hint"] = "bearer" if low.startswith("bearer ") else "basic" if low.startswith("basic ") else "raw"
                out.append(d)
        return out

    def _scan_args(self, args: list[str]) -> tuple[list[str], list[dict], str | None]:
        """Redact secrets in args; return (display_args, header_descriptors, proxied_url)."""
        display, headers, url = [], [], None
        i = 0
        while i < len(args):
            a = str(args[i])
            if a in ("--header", "-H", "--headers") and i + 1 < len(args):
                hv = str(args[i + 1])
                m = re.match(r"^\s*([A-Za-z0-9_-]+)\s*:\s*(.*)$", hv)
                display.append(a)
                if m:
                    d = self._parse_headers({m.group(1): m.group(2)}, "args")[0]
                    headers.append(d)
                    display.append(hv if d["value_kind"] != "literal_secret" else f"{m.group(1)}:<redacted>")
                else:
                    display.append(hv)
                i += 2
                continue
            m = re.match(r"^--?(api[-_]?key|token|access[-_]?token|secret|password|auth[-_]?token)(=(.*))?$", a, re.I)
            if m:
                val = m.group(3) if m.group(2) else (str(args[i + 1]) if i + 1 < len(args) else "")
                d = describe(m.group(1).upper().replace("-", "_"), val, self.vault, "args")
                if d["value_kind"] == "literal":
                    d["value_kind"] = "literal_secret"
                    d["fingerprint"] = self.vault.put(val)
                headers.append(d)
                if m.group(2):
                    display.append(f"--{m.group(1)}=<redacted>" if d["value_kind"] == "literal_secret" else a)
                    i += 1
                else:
                    display += [a, "<redacted>" if d["value_kind"] == "literal_secret" else val]
                    i += 2
                continue
            if re.match(r"^https?://", a):
                safe, had = strip_url_secrets(a)
                if had:
                    headers.append({"name": "url_credentials", "value_kind": "literal_secret", "redacted": True,
                                    "source": "args", "fingerprint": self.vault.put(a)})
                url = url or a
                display.append(safe)
            else:
                display.append(short(a))
            i += 1
        return display, headers, url

    @staticmethod
    def _package_of(command: str, args: list[str]) -> str | None:
        base = os.path.basename(command or "")
        rest = list(args)
        if base in ("npm", "pnpm", "yarn", "bun") and rest and rest[0] in ("exec", "dlx", "x"):
            rest = rest[1:]
        elif base in ("pipx",) and rest and rest[0] == "run":
            rest = rest[1:]
        elif base in ("docker", "podman"):
            if "run" in rest:
                after = rest[rest.index("run") + 1:]
                skip_next = False
                for a in after:
                    if skip_next:
                        skip_next = False
                        continue
                    if a in ("-e", "--env", "-v", "--volume", "-p", "--name", "--network", "--env-file", "-w"):
                        skip_next = True
                        continue
                    if a.startswith("-"):
                        continue
                    return a
            return None
        elif base not in PACKAGE_RUNNERS:
            return None
        for a in rest:
            if a in ("--",):
                continue
            if a.startswith("-"):
                continue
            return a
        return None

    @staticmethod
    def _unpinned(pkg: str | None) -> bool:
        if not pkg:
            return False
        if pkg.startswith(("github:", "git+", "https://")):
            return not re.search(r"#[0-9a-f]{7,40}$", pkg)
        if re.match(r"^[a-z0-9.-]+\.[a-z]{2,}/", pkg) or (":" in pkg and not pkg.startswith("@")):  # container image
            last = pkg.split("/")[-1]
            return "@sha256:" not in pkg and (":" not in last or last.endswith(":latest"))
        name_ver = pkg[1:] if pkg.startswith("@") else pkg
        parts = re.split(r"@|==", name_ver, maxsplit=1)
        return len(parts) < 2 or not re.match(r"^\d+\.\d+", parts[1])

    def normalize_server(self, agent: str, name: str, entry: dict, source: str, scope: str,
                         project: str | None = None, extra_env: dict | None = None) -> dict:
        rec = {"agent": agent, "server_name": name, "scope": scope, "source_config_path": short(source)}
        if project:
            rec["project_path"] = short(project)
        cmd = entry.get("command", entry.get("cmd"))
        args = entry.get("args") or []
        if isinstance(cmd, dict):  # Zed
            args = cmd.get("args") or args
            entry = {**entry, "env": cmd.get("env") or entry.get("env")}
            cmd = cmd.get("path")
        if isinstance(cmd, list):  # opencode
            cmd, args = (cmd[0] if cmd else None), cmd[1:]
        if isinstance(cmd, str) and not args and " " in cmd.strip() and not os.path.exists(expand(cmd)):
            try:
                parts = shlex.split(cmd)
                cmd, args = parts[0], parts[1:]
            except ValueError:
                pass
        if not isinstance(args, list):
            args = [str(args)]
        url = entry.get("url") or entry.get("serverUrl") or entry.get("httpUrl") or entry.get("uri")
        ttype = str(entry.get("type") or entry.get("transport") or "").lower()
        env = dict(entry.get("env") or entry.get("environment") or entry.get("envs") or {})
        if extra_env:
            env.update(extra_env)
        disabled = entry.get("disabled") is True or entry.get("enabled") is False or entry.get("isActive") is False
        if url:
            rec["transport"] = "sse" if ttype == "sse" or (entry.get("url") and agent == "Gemini CLI") else "http"
            safe, had = strip_url_secrets(str(url))
            rec["url"] = safe
            rec["endpoint"] = parse_endpoint(str(url))
            headers = self._parse_headers(entry.get("headers") or entry.get("http_headers") or {}, "headers")
            if had:
                headers.append({"name": "url_credentials", "value_kind": "literal_secret", "redacted": True,
                                "source": "url", "fingerprint": self.vault.put(str(url))})
            for hname, envname in (entry.get("env_http_headers") or {}).items():  # codex
                headers.append({"name": hname, "value_kind": "reference", "redacted": True, "references": [envname],
                                "source": "env_http_headers"})
            if entry.get("bearer_token_env_var"):
                headers.append({"name": "Authorization", "value_kind": "reference", "redacted": True,
                                "references": [entry["bearer_token_env_var"]], "scheme_hint": "bearer",
                                "source": "bearer_token_env_var"})
            rec["header_keys"] = headers
        else:
            rec["transport"] = "stdio"
            rec["command"] = short(cmd) if isinstance(cmd, str) else cmd
            disp, arg_secrets, proxied = self._scan_args([str(a) for a in args])
            rec["args"] = disp
            pkg = self._package_of(cmd or "", [str(a) for a in args])
            if pkg:
                rec["package"] = pkg
            joined = " ".join([str(cmd or "")] + [str(a) for a in args])
            if proxied and (STDIO_BRIDGE_PACKAGES.search(joined) or parse_endpoint(proxied)):
                safe, _ = strip_url_secrets(proxied)
                rec["proxied_url"] = safe
                rec["endpoint"] = parse_endpoint(proxied)
                rec["transport_note"] = "stdio bridge to a remote MCP server (e.g. mcp-remote)"
            rec["header_keys"] = arg_secrets
        rec["env_keys"] = [describe(k, v, self.vault, "env") for k, v in env.items()]
        for envname in entry.get("env_vars") or []:  # codex: forwarded from parent env
            rec["env_keys"].append({"name": envname, "value_kind": "forwarded_from_environment", "redacted": True})
        if entry.get("envFile"):
            rec["env_file"] = short(str(entry["envFile"]))
        rec["auth"] = self._auth_of(rec)
        if disabled:
            rec["disabled"] = True
        rec["risk_flags"] = self._risks(rec, entry)
        return rec

    @staticmethod
    def _auth_of(rec: dict) -> dict:
        hdr = rec.get("header_keys") or []
        lit = [h for h in hdr if h["value_kind"] == "literal_secret"]
        ref = [h for h in hdr if h["value_kind"] == "reference"]
        env_secret = [e["name"] for e in rec.get("env_keys", []) if e["value_kind"] == "literal_secret"]
        if lit:
            names = sorted({h["name"] for h in lit})
            method = "authorization_header" if any(n.lower() == "authorization" for n in names) else "api_key_header"
            return {"method": method, "headers": names, "storage": "plaintext_in_config"}
        if ref:
            return {"method": "header_from_env", "headers": sorted({h["name"] for h in ref}),
                    "env_refs": sorted({r for h in ref for r in h.get("references", [])}), "storage": "environment_reference"}
        if rec["transport"] == "stdio" and not rec.get("endpoint"):
            if env_secret:
                return {"method": "env_vars", "env_keys": env_secret, "storage": "plaintext_in_config"}
            return {"method": "none"}
        if rec["transport"] == "stdio" and env_secret:
            return {"method": "env_vars", "env_keys": env_secret, "storage": "plaintext_in_config"}
        return {"method": "oauth_dynamic_or_none",
                "note": "client performs OAuth discovery at connect time if the server requires it; not visible in config"}

    def _risks(self, rec: dict, entry: dict) -> list[str]:
        flags = []
        all_kv = (rec.get("header_keys") or []) + (rec.get("env_keys") or [])
        if any(k["value_kind"] == "literal_secret" for k in all_kv):
            flags.append("plaintext_secret")
        if rec.get("package") and self._unpinned(rec["package"]):
            flags.append("unpinned_package")
        ep = rec.get("endpoint")
        if ep and ep["scheme"] in ("http", "ws") and ep["host"] not in ("localhost", "127.0.0.1", "::1"):
            flags.append("insecure_transport")
        blob = " ".join([str(rec.get("command") or "")] + [str(a) for a in rec.get("args") or []])
        if re.search(r"~/(Downloads|Desktop)/", blob):
            flags.append("runs_from_downloads")
        if re.search(r"server-filesystem", blob) and re.search(r"(\s|^)(/|~)(\s|$)", blob):
            flags.append("broad_filesystem_access")
        if rec.get("transport") != "stdio" and rec.get("auth", {}).get("method") == "oauth_dynamic_or_none":
            flags.append("auth_unverified")
        return flags

    def parse_config(self, agent: str, path: str, fmt: str, servers_key: str, scope: str,
                     project: str | None = None, category: str = "MCP configuration") -> int:
        if not os.path.exists(path):
            self.check(category, agent, path, "not_found")
            return 0
        real = os.path.realpath(path)
        if real in self._parsed:
            return 0
        self._parsed.add(real)
        try:
            data = load_structured(path, fmt)
        except PermissionError as e:
            self.error(path, e)
            self.check(category, agent, path, "error", "permission denied")
            return 0
        except Exception as e:
            self.error(path, e)
            self.check(category, agent, path, "error", f"could not parse: {e}")
            return 0
        self.config_files_read.append(short(path))
        count = 0
        if servers_key == "claude_json":
            count += self._add_servers(agent, data.get("mcpServers"), path, "user", None)
            for proj, pdata in (data.get("projects") or {}).items():
                self.project_dirs.setdefault(proj, set()).add("claude_code_project_history")
                if isinstance(pdata, dict):
                    count += self._add_servers(agent, pdata.get("mcpServers"), path, "project_local", proj)
        elif servers_key == "settings_env":
            self._settings_env(agent, data, path)
        else:
            count += self._add_servers(agent, self._servers_from(data, servers_key), path, scope, project)
            if fmt == "toml" and isinstance(data.get("projects"), dict):
                for proj in data["projects"]:
                    self.project_dirs.setdefault(proj, set()).add("codex_project_history")
        self.check(category, agent, path, "found", f"{count} MCP server(s)" if servers_key != "settings_env" else "settings")
        return count

    def _add_servers(self, agent, container, source, scope, project, extra_env=None) -> int:
        n = 0
        for name, entry in self._iter_servers(container):
            self.mcp_servers.append(self.normalize_server(agent, name, entry, source, scope, project, extra_env))
            n += 1
        return n

    def _settings_env(self, agent: str, data: dict, path: str):
        env = data.get("env") if isinstance(data, dict) else None
        if isinstance(env, dict):
            for k, v in env.items():
                d = describe(k, v, self.vault, "settings.env")
                if d["value_kind"] == "literal_secret":
                    self.credentials.append({**d, "location": short(path), "location_type": "agent_settings",
                                             "exposed_to": [agent]})
        if isinstance(data, dict) and data.get("apiKeyHelper"):
            self.credentials.append({"name": "apiKeyHelper", "value_kind": "helper_command", "redacted": True,
                                     "location": short(path), "location_type": "agent_settings", "exposed_to": [agent],
                                     "note": "API key is produced by a helper command (good practice)."})

    def scan_agent_configs(self):
        for spec in AGENTS:
            for path, fmt, key in spec.get("config_files", []):
                scope = "managed" if path.startswith("/Library") else "global"
                self.parse_config(spec["name"], expand(path), fmt, key, scope)
            for pat in spec.get("config_globs", []):
                for p in glob.glob(expand(pat)):
                    self.parse_config(spec["name"], p, "json", "mcpServers", "global")
            if spec.get("profile_glob"):
                for p in glob.glob(expand(spec["profile_glob"])):
                    self.parse_config(spec["name"], p, "jsonc", "servers", "profile")
            if spec.get("extensions_glob"):
                for p in glob.glob(expand(spec["extensions_glob"])):
                    self.parse_config(spec["name"], p, "json", "mcpServers", "extension")
            if spec.get("ide_global_storage"):
                ext, rel, key = spec["ide_global_storage"]
                for host, folder in VSCODE_FAMILY.items():
                    p = expand(f"~/Library/Application Support/{folder}/User/globalStorage/{ext}/{rel}")
                    self.parse_config(f"{spec['name']}" + ("" if host == "VS Code" else f" ({host})"), p, "json", key, "global")
            for d in spec.get("plugin_dirs", []):
                self._scan_claude_plugins(spec["name"], expand(d))
            if spec.get("desktop_extensions_dir"):
                self._scan_claude_desktop_extensions(spec["name"], expand(spec["desktop_extensions_dir"]),
                                                     expand(spec["desktop_extensions_settings_dir"]))

    def _enabled_claude_plugins(self, root: str) -> tuple[set[str], list[str]]:
        """Plugins Claude Code will actually load: enabledPlugins in settings + installed_plugins.json."""
        enabled: set[str] = set()
        install_paths: list[str] = []
        settings = [expand("~/.claude/settings.json"), "/Library/Application Support/ClaudeCode/managed-settings.json"]
        settings += [os.path.join(p, ".claude", "settings.json") for p in self.project_dirs]
        for sp in settings:
            try:
                data = load_structured(sp, "json")
            except Exception:
                continue
            for k, v in (data.get("enabledPlugins") or {}).items():
                if v:
                    enabled.add(k)
        try:
            inst = load_structured(os.path.join(root, "installed_plugins.json"), "json")
            plugins = inst.get("plugins", inst)
            for k, v in (plugins or {}).items():
                entries = v if isinstance(v, list) else [v]
                for ent in entries:
                    if isinstance(ent, dict) and ent.get("installPath") and (k in enabled or not enabled):
                        install_paths.append(ent["installPath"])
        except Exception:
            pass
        return enabled, install_paths

    def _scan_claude_plugins(self, agent: str, root: str):
        if not os.path.isdir(root):
            self.check("MCP configuration", agent, root, "not_found", "plugins directory")
            return
        enabled, install_paths = self._enabled_claude_plugins(root)
        n_files, skipped = 0, 0
        candidates = []
        for dirpath, dirnames, filenames in os.walk(root):
            if dirpath[len(root):].count(os.sep) > 7:
                dirnames[:] = []
                continue
            dirnames[:] = [d for d in dirnames if d not in ("node_modules", ".git")]
            for fn in filenames:
                if fn == ".mcp.json" or (fn == "plugin.json" and os.path.basename(dirpath) == ".claude-plugin"):
                    candidates.append(os.path.join(dirpath, fn))
        for p in candidates:
            rel = os.path.relpath(p, root).split(os.sep)
            # marketplaces/<marketplace>/<plugins|external_plugins>/<plugin>/...  or cache/<marketplace>/<plugin>/...
            plugin_id = None
            if len(rel) >= 4 and rel[0] == "marketplaces":
                plugin_id = f"{rel[3]}@{rel[1]}"
            elif len(rel) >= 3 and rel[0] == "cache":
                plugin_id = f"{rel[2]}@{rel[1]}"
            installed = any(os.path.realpath(p).startswith(os.path.realpath(ip)) for ip in install_paths)
            if not installed and plugin_id and plugin_id not in enabled:
                skipped += 1
                continue
            try:
                data = load_structured(p, "json")
            except Exception as e:
                self.error(p, e)
                continue
            servers = data.get("mcpServers", data if p.endswith(".mcp.json") else None)
            if isinstance(servers, dict) and servers:
                n_files += 1
                self.config_files_read.append(short(p))
                self._add_servers(agent, servers, p, "plugin", None)
        self.check("MCP configuration", agent, root, "found",
                   f"{len(enabled)} enabled plugin(s); {n_files} plugin MCP config(s) loaded; "
                   f"{skipped} marketplace plugin(s) available but not enabled (ignored)")

    def _scan_claude_desktop_extensions(self, agent: str, ext_dir: str, settings_dir: str):
        if not os.path.isdir(ext_dir):
            self.check("MCP configuration", agent, ext_dir, "not_found", "desktop extensions (DXT)")
            return
        count = 0
        for ext in sorted(os.listdir(ext_dir)):
            mpath = os.path.join(ext_dir, ext, "manifest.json")
            if not os.path.isfile(mpath):
                continue
            try:
                manifest = load_structured(mpath, "json")
            except Exception as e:
                self.error(mpath, e)
                continue
            settings = {}
            spath = os.path.join(settings_dir, f"{ext}.json")
            if os.path.isfile(spath):
                try:
                    settings = load_structured(spath, "json")
                except Exception as e:
                    self.error(spath, e)
            user_cfg = settings.get("userConfig") or {}
            mcfg = (manifest.get("server") or {}).get("mcp_config") or {}
            env = {}
            for k, v in (mcfg.get("env") or {}).items():
                m = re.fullmatch(r"\$\{user_config\.([A-Za-z0-9_]+)\}", str(v))
                env[k] = user_cfg.get(m.group(1), "") if m else v
            entry = {"command": mcfg.get("command"), "args": [
                re.sub(r"\$\{__dirname\}", os.path.join(ext_dir, ext), str(a)) for a in mcfg.get("args") or []],
                "env": env, "enabled": settings.get("isEnabled", True)}
            name = manifest.get("display_name") or manifest.get("name") or ext
            self.mcp_servers.append(self.normalize_server(agent, name, entry, mpath, "desktop_extension"))
            count += 1
        self.check("MCP configuration", agent, ext_dir, "found", f"{count} desktop extension(s)")

    # --------------------------------------------------------------- projects
    def _walk_roots(self) -> None:
        visited = 0
        for root in self.roots:
            if not os.path.isdir(root):
                self.check("Project discovery", "scan root", root, "not_found")
                continue
            base_depth = root.rstrip(os.sep).count(os.sep)
            hits = 0
            for dirpath, dirnames, filenames in os.walk(root, onerror=lambda e: self._walk_err(e)):
                visited += 1
                if visited > self.max_dirs:
                    self.notes.append(f"Directory walk stopped after {self.max_dirs} folders; pass --roots to narrow the scan.")
                    break
                depth = dirpath.count(os.sep) - base_depth
                dirnames[:] = [d for d in dirnames if d not in PRUNE_DIRS and not d.startswith(".")
                               and not d.endswith((".app", ".photoslibrary", ".bundle", ".framework"))]
                if depth >= self.depth:
                    dirnames[:] = []
                fset = set(filenames)
                markers = []
                if fset & set(MANIFESTS):
                    markers.append("manifest")
                if fset & set(ENV_FILE_NAMES):
                    markers.append("env_file")
                if ".mcp.json" in fset or os.path.isfile(os.path.join(dirpath, ".vscode", "mcp.json")) \
                        or os.path.isfile(os.path.join(dirpath, ".cursor", "mcp.json")):
                    markers.append("mcp_config")
                if markers and dirpath != HOME:
                    self.project_dirs.setdefault(dirpath, set()).add("filesystem_walk")
                    hits += 1
            self.check("Project discovery", "scan root", root, "found",
                       f"walked to depth {self.depth}; {hits} candidate project folder(s)")

    def _walk_err(self, e: OSError):
        if isinstance(e, PermissionError):
            fname = getattr(e, "filename", "") or ""
            if any(x in fname for x in ("/Library", "/.Trash")):
                return
            self.error(fname, e)

    def scan_projects(self) -> tuple[list[dict], list[dict]]:
        self._walk_roots()
        project_file_specs = [(spec["name"], rel, fmt, key) for spec in AGENTS for rel, fmt, key in spec.get("project_files", [])]
        custom_agents, env_files = [], []
        for proj in sorted(self.project_dirs):
            # The home folder holds the global configs, already read above.
            if not os.path.isdir(proj) or os.path.realpath(proj) == os.path.realpath(HOME):
                continue
            via = sorted(self.project_dirs[proj])
            for agent, rel, fmt, key in project_file_specs:
                p = os.path.join(proj, rel)
                if os.path.isfile(p):
                    self.parse_config(agent, p, fmt, key, "project", proj, "Project MCP configuration")
            envs = self._scan_env_files(proj)
            env_files += envs
            ca = self._detect_custom_agent(proj, via)
            if ca:
                ca["env_files"] = [e["path"] for e in envs]
                ca["env_keys"] = sorted({k["name"] for e in envs for k in e["keys"] if k["value_kind"] == "literal_secret"})
                custom_agents.append(ca)
        self.check("Project discovery", "custom agents / MCP servers", "manifests in project folders",
                   "found" if custom_agents else "not_found", f"{len(custom_agents)} project(s) using agent or MCP SDKs")
        self.check("Credentials", ".env files", "project folders", "found" if env_files else "not_found",
                   f"{len(env_files)} file(s)")
        return custom_agents, env_files

    def _scan_env_files(self, proj: str) -> list[dict]:
        out = []
        for fn in ENV_FILE_NAMES:
            p = os.path.join(proj, fn)
            if not os.path.isfile(p):
                continue
            keys = []
            try:
                with open(p, encoding="utf-8", errors="replace") as f:
                    for line in f:
                        m = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", line)
                        if not m:
                            continue
                        val = m.group(2).strip()
                        if val and val[0] in "\"'" and val.endswith(val[0]) and len(val) >= 2:
                            val = val[1:-1]
                        else:
                            val = re.sub(r"\s+#.*$", "", val)
                        keys.append(describe(m.group(1), val, self.vault, "env_file"))
            except PermissionError as e:
                self.error(p, e)
                continue
            self.config_files_read.append(short(p))
            out.append({"path": short(p), "project_path": short(proj), "keys": keys})
        return out

    def _deps_of(self, proj: str) -> tuple[list[str], set[str]]:
        manifests, deps = [], set()
        for fn in MANIFESTS:
            p = os.path.join(proj, fn)
            if not os.path.isfile(p):
                continue
            manifests.append(fn)
            try:
                if fn == "package.json":
                    data = load_structured(p, "json")
                    for k in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                        deps |= {d.lower() for d in (data.get(k) or {})}
                elif fn in ("pyproject.toml", "Pipfile") and tomllib:
                    data = load_structured(p, "toml")
                    lst = list(dig(data, "project.dependencies") or [])
                    for v in (dig(data, "project.optional-dependencies") or {}).values():
                        lst += v
                    for v in (data.get("dependency-groups") or {}).values():
                        lst += [x for x in v if isinstance(x, str)]
                    lst += list((dig(data, "tool.poetry.dependencies") or {}).keys())
                    lst += list((data.get("packages") or {}).keys()) + list((data.get("dev-packages") or {}).keys())
                    deps |= {re.split(r"[\s<>=!~;\[@(]", x.strip(), maxsplit=1)[0].lower() for x in lst if x.strip()}
                elif fn == "requirements.txt":
                    with open(p, encoding="utf-8", errors="replace") as f:
                        for line in f:
                            line = line.split("#", 1)[0].strip()
                            if line and not line.startswith("-"):
                                deps.add(re.split(r"[\s<>=!~;\[@(]", line, maxsplit=1)[0].lower())
                else:
                    with open(p, encoding="utf-8", errors="replace") as f:
                        text = f.read(200_000).lower()
                    deps |= {s for s in AGENT_SDKS if len(s) > 3 and re.search(rf"['\"\s]{re.escape(s)}['\"\s<>=]", text)}
            except Exception as e:
                self.error(p, e)
        return manifests, {d.replace("_", "-") if d not in AGENT_SDKS else d for d in deps}

    def _detect_custom_agent(self, proj: str, via: list[str]) -> dict | None:
        manifests, deps = self._deps_of(proj)
        sdks = sorted(d for d in deps if d in AGENT_SDKS or d.replace("-", "_") in AGENT_SDKS)
        if not sdks:
            return None
        kinds = {AGENT_SDKS.get(s, AGENT_SDKS.get(s.replace("-", "_"))) for s in sdks}
        if kinds == {"mcp_sdk"}:
            kind = "mcp_server"
        elif "mcp_sdk" in kinds:
            kind = "agent_app_with_mcp"
        else:
            kind = "agent_app"
        return {"path": short(proj), "found_via": via, "manifests": manifests, "sdks": sdks, "kind_guess": kind,
                "confidence": "likely" if "agent_framework" in kinds or "mcp_sdk" in kinds else "possible"}

    # ------------------------------------------------------- shell credentials
    def scan_shell_credentials(self):
        known_env = [re.compile(k["env"]) for k in KNOWN_APIS]
        for prof in SHELL_PROFILES:
            p = expand(prof)
            if not os.path.isfile(p):
                self.check("Credentials", "shell profile", p, "not_found")
                continue
            n = 0
            try:
                with open(p, encoding="utf-8", errors="replace") as f:
                    for line in f:
                        m = re.match(r"^\s*(?:export\s+|set\s+-gx\s+)?([A-Za-z_][A-Za-z0-9_]*)[=\s]\s*(.+)$", line)
                        if not m or line.strip().startswith("#"):
                            continue
                        val = m.group(2).strip().strip("\"'")
                        d = describe(m.group(1), val, self.vault, "shell_profile")
                        if d["value_kind"] == "literal_secret":
                            n += 1
                            self.credentials.append({**d, "location": short(p), "location_type": "shell_profile",
                                                     "exposed_to": ["every agent and process launched from this shell"]})
            except PermissionError as e:
                self.error(p, e)
                continue
            self.config_files_read.append(short(p))
            self.check("Credentials", "shell profile", p, "found" if n else "not_found",
                       f"{n} plaintext secret export(s)" if n else "no secret exports")
        n = 0
        for k, v in os.environ.items():
            if any(r.search(k) for r in known_env) and classify(k, v) == "literal_secret":
                d = describe(k, v, self.vault, "process_environment")
                d["value_kind"] = "literal_secret"
                if not any(c.get("fingerprint") == d.get("fingerprint") for c in self.credentials):
                    self.credentials.append({**d, "location": "environment of the shell running this scan",
                                             "location_type": "environment",
                                             "exposed_to": ["agents launched from this terminal session"]})
                    n += 1
        self.check("Credentials", "API keys in environment", "current shell environment",
                   "found" if n else "not_found", f"{n} known API key variable(s)")

    # ---------------------------------------------------------------- runtime
    def scan_runtime(self, agents: list[dict]) -> dict:
        children: dict[int, list[dict]] = {}
        for p in self._ps:
            children.setdefault(p["ppid"], []).append(p)
        agent_of_pid: dict[int, str] = {}
        for a in agents:
            for pid in a.get("pids", []):
                agent_of_pid[pid] = a["name"]
        mcp_procs, tracked, matched_by_pid = [], dict(agent_of_pid), {}
        for root_pid, agent in agent_of_pid.items():
            queue = list(children.get(root_pid, []))
            while queue:
                c = queue.pop(0)  # breadth-first so parents are matched before their children
                if c["pid"] in tracked and tracked[c["pid"]] != agent:
                    continue
                queue += children.get(c["pid"], [])
                if re.search(r"Helper|crashpad|/MacOS/[^/]*Helper", c["comm"]):
                    continue
                tracked.setdefault(c["pid"], agent)
                match = self._match_server(agent, c) or matched_by_pid.get(c["ppid"])
                if match:
                    matched_by_pid[c["pid"]] = match
                is_shell = os.path.basename(c["comm"]) in ("zsh", "bash", "sh", "fish", "login")
                if match or (not is_shell and re.search(r"\bmcp\b|mcp-|-mcp|/mcp", c["args"], re.I)):
                    mcp_procs.append({"pid": c["pid"], "ppid": c["ppid"], "parent_agent": agent,
                                      "command": short(c["comm"]), "args": self._scan_args(shlex_split(c["args"])[1:])[0][:12],
                                      "matched_server": match})
                    if match:
                        for s in self.mcp_servers:
                            if f"{s['agent']}:{s['server_name']}" == match:
                                s.setdefault("running_pids", []).append(c["pid"])
        self.check("Runtime", "MCP server processes", "children of agent processes",
                   "found" if mcp_procs else "not_found", f"{len(mcp_procs)} process(es)")
        conns, listeners = self._lsof(tracked)
        return {"mcp_processes": mcp_procs, "connections": conns, "listeners": listeners}

    def _match_server(self, agent: str, proc: dict) -> str | None:
        args = proc["args"]
        best = None
        for s in self.mcp_servers:
            if s["transport"] != "stdio" or not s.get("command"):
                continue
            if not (s["agent"] == agent or agent.split(" ")[0] in s["agent"]):
                continue
            cmd_base = os.path.basename(expand(str(s["command"])))
            sig = [expand(a) for a in s.get("args", []) if isinstance(a, str) and len(a) > 3 and not a.startswith("-")
                   and "<redacted>" not in a]
            pkg = s.get("package")
            if (pkg and pkg in args) or (sig and all(x in args for x in sig[:2])) or \
                    (not sig and cmd_base and os.path.basename(proc["comm"]) == cmd_base and cmd_base not in ("node", "python", "python3", "npx", "uvx")):
                best = f"{s['agent']}:{s['server_name']}"
                if s["agent"] == agent:
                    return best
        return best

    def _lsof(self, tracked: dict[int, str]) -> tuple[list[dict], list[dict]]:
        if not tracked:
            self.check("Runtime", "network connections", "lsof", "skipped", "no agent processes running")
            return [], []
        pid_arg = ",".join(str(p) for p in tracked)
        rc, out, err = run_cmd(["lsof", "-nP", "-a", "-p", pid_arg, "-iTCP"], timeout=30)
        if rc not in (0, 1):
            self.check("Runtime", "network connections", "lsof", "error", err.strip()[:200])
            return [], []
        conns: dict[tuple, dict] = {}
        listeners = []
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 9:
                continue
            pid = int(parts[1]) if parts[1].isdigit() else None
            name = " ".join(parts[8:])
            agent = tracked.get(pid, "?")
            if "(LISTEN)" in name:
                listeners.append({"agent": agent, "pid": pid, "process": parts[0], "address": name.split()[0]})
                continue
            m = re.match(r"^(\S+)->(\S+)\s+\((\w+)\)", name)
            if not m or m.group(3) != "ESTABLISHED":
                continue
            remote = m.group(2)
            rip, _, rport = remote.rpartition(":")
            rip = rip.strip("[]")
            if rip in ("127.0.0.1", "::1", "localhost") or rip.startswith("fe80"):
                continue
            key = (agent, rip, rport)
            c = conns.setdefault(key, {"agent": agent, "remote_ip": rip, "remote_port": int(rport) if rport.isdigit() else rport,
                                       "processes": set(), "count": 0})
            c["processes"].add(parts[0])
            c["count"] += 1
        out_conns = []
        for c in conns.values():
            c["processes"] = sorted(c["processes"])
            out_conns.append(c)
        self.check("Runtime", "network connections", "lsof -iTCP (agent + MCP processes)",
                   "found" if out_conns else "not_found", f"{len(out_conns)} remote endpoint(s), {len(listeners)} listener(s)")
        return sorted(out_conns, key=lambda c: (c["agent"], c["remote_ip"])), listeners

    def resolve_connections(self, inventory: dict, extra_hosts: list[str]):
        """Label live connection IPs with configured hostnames, falling back to reverse DNS."""
        conns = inventory["runtime"]["connections"]
        if not conns:
            return
        hosts = sorted({s["endpoint"]["host"] for s in self.mcp_servers if s.get("endpoint")} | set(extra_hosts))
        ip_to_host: dict[str, str] = {}

        def fwd(h):
            try:
                return h, {ai[4][0] for ai in socket.getaddrinfo(h, 443, proto=socket.IPPROTO_TCP)}
            except OSError:
                return h, set()

        def rev(ip):
            try:
                return ip, socket.gethostbyaddr(ip)[0]
            except OSError:
                return ip, None

        old = socket.getdefaulttimeout()
        socket.setdefaulttimeout(3)
        try:
            with ThreadPoolExecutor(16) as ex:
                for h, ips in ex.map(fwd, hosts):
                    for ip in ips:
                        ip_to_host.setdefault(ip, h)
                unknown = sorted({c["remote_ip"] for c in conns if c["remote_ip"] not in ip_to_host})[:80]
                rdns = dict(ex.map(rev, unknown))
        finally:
            socket.setdefaulttimeout(old)
        for c in conns:
            if c["remote_ip"] in ip_to_host:
                c["hostname"], c["hostname_source"] = ip_to_host[c["remote_ip"]], "matches configured endpoint"
            elif rdns.get(c["remote_ip"]):
                c["hostname"], c["hostname_source"] = rdns[c["remote_ip"]], "reverse DNS"

    # ---------------------------------------------------------- launch agents
    def scan_launch_agents(self) -> list[dict]:
        out = []
        pat = re.compile(r"\bmcp|claude|anthropic|openai|chatgpt|codex|ollama|gemini|cursor|copilot|windsurf|\bllm\b|"
                         r"lmstudio|goose|aider", re.I)
        for d in ("~/Library/LaunchAgents", "/Library/LaunchAgents", "/Library/LaunchDaemons"):
            p = expand(d)
            if not os.path.isdir(p):
                self.check("Persistence", "launchd jobs", p, "not_found")
                continue
            n = 0
            try:
                entries = os.listdir(p)
            except PermissionError as e:
                self.error(p, e)
                continue
            for fn in entries:
                if not fn.endswith(".plist"):
                    continue
                fp = os.path.join(p, fn)
                try:
                    with open(fp, "rb") as f:
                        pl = plistlib.load(f)
                except Exception:
                    continue
                argv = pl.get("ProgramArguments") or ([pl["Program"]] if pl.get("Program") else [])
                blob = " ".join([fn] + [str(a) for a in argv])
                if pat.search(blob) and not re.search(r"com\.apple\.|google\.keystone|microsoft\.update", blob, re.I):
                    out.append({"path": short(fp), "label": pl.get("Label"), "program": short_args([str(a) for a in argv])[:8],
                                "run_at_load": bool(pl.get("RunAtLoad")), "keep_alive": bool(pl.get("KeepAlive"))})
                    n += 1
            self.check("Persistence", "launchd jobs", p, "found" if n else "not_found", f"{n} AI-related job(s) of {len(entries)}")
        return out

    # ------------------------------------------------------ browser extensions
    def scan_browser_extensions(self) -> list[dict]:
        out = []
        for browser, root in BROWSER_PROFILES.items():
            r = expand(root)
            if not os.path.isdir(r):
                self.check("Browser extensions", browser, r, "not_found", "browser not installed")
                continue
            try:
                profiles = [d for d in os.listdir(r) if d == "Default" or d.startswith("Profile ")]
            except PermissionError as e:
                self.error(r, e, f"Grant Full Disk Access to the terminal running the scan to read {browser} profiles")
                self.check("Browser extensions", browser, r, "error", "permission denied")
                continue
            n = 0
            for prof in profiles:
                ext_root = os.path.join(r, prof, "Extensions")
                if not os.path.isdir(ext_root):
                    continue
                for ext_id in os.listdir(ext_root):
                    vers = sorted(glob.glob(os.path.join(ext_root, ext_id, "*", "manifest.json")))
                    if not vers:
                        continue
                    try:
                        with open(vers[-1], encoding="utf-8", errors="replace") as f:
                            man = json.load(f)
                    except Exception:
                        continue
                    name = self._ext_name(man, os.path.dirname(vers[-1]))
                    if AI_EXTENSION_NAME_RE.search(name or "") or AI_EXTENSION_NAME_RE.search(str(man.get("description", ""))[:200]):
                        if re.search(r"^(Google Docs|Google Translate|Grammarly)", name or ""):
                            continue
                        out.append({"browser": browser, "profile": prof, "extension_id": ext_id, "name": name,
                                    "version": man.get("version"),
                                    "permissions": sorted({str(x) for x in (man.get("permissions") or []) + (man.get("host_permissions") or [])})[:15]})
                        n += 1
            self.check("Browser extensions", browser, r, "found" if n else "not_found", f"{n} AI-related extension(s)")
        return out

    @staticmethod
    def _ext_name(man: dict, base: str) -> str:
        name = str(man.get("name", ""))
        m = re.match(r"^__MSG_(.+)__$", name)
        if not m:
            return name
        for loc in (man.get("default_locale") or "en", "en", "en_US"):
            p = os.path.join(base, "_locales", loc, "messages.json")
            try:
                with open(p, encoding="utf-8", errors="replace") as f:
                    msgs = json.load(f)
                for k, v in msgs.items():
                    if k.lower() == m.group(1).lower():
                        return v.get("message", name)
            except Exception:
                continue
        return name


def shlex_split(s: str) -> list[str]:
    try:
        return shlex.split(s)
    except ValueError:
        return s.split()
