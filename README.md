# Aembit Agent Discovery

Find out which AI agents are running on a workstation, which MCP servers and APIs they connect to, and
where their credentials are stored in plain text.

One read-only script inventories the AI agents on a macOS workstation (Claude, Cursor, VS Code/Copilot,
Codex/ChatGPT, Gemini CLI, Windsurf and more) and writes an HTML report for IT. With `--aembit` it also
generates Terraform for the [Aembit provider](https://registry.terraform.io/providers/Aembit/aembit/latest)
so those connections can be brokered by Aembit instead of relying on static keys.

## Requirements

- macOS (Windows and Linux are not supported yet)
- Python 3.11 or newer, standard library only, nothing to `pip install`
- Optional, for `--aembit`: [Terraform](https://developer.hashicorp.com/terraform/install) (or OpenTofu) to
  format and validate the generated files, and an Aembit tenant to apply them (see
  [Using it with Aembit](#using-it-with-aembit))

## Quick start

```bash
git clone https://github.com/akanoonAB/aembit_agent_discovery.git
cd aembit_agent_discovery
python3 discover.py --open           # scan, write the report, open it
```

```bash
python3 discover.py                  # scan, probe, write report
python3 discover.py --offline        # same, with no network access at all
python3 discover.py --aembit         # also build the Aembit plan, write Terraform, validate
```

## Privacy: what it reads and what it sends

- **Runs locally and only reads.** It reads agent config files, `.env` files and shell profiles, and runs
  `ps` and `lsof`. Nothing on the host is changed.
- **No telemetry.** Results are written only to the local `output/` folder. Nothing is uploaded anywhere.
- **Secret values are never written out.** Credentials show up by name and location only. See [Safety](#safety).
- **Network calls** (all skipped with `--offline`):
  - DNS lookups to put names on the agents' live connections
  - unauthenticated `GET` requests to the remote MCP servers in your configs and their OAuth metadata
    URLs, to tell whether each one requires authentication. Your credentials are never sent.
  - with `--aembit`: fetches the public CIMD client documents published by Anthropic and Microsoft, and
    `terraform init` downloads the Aembit provider from the Terraform Registry. It never contacts an
    Aembit tenant.
- **The output folder contains information about your machine:** hostname, username, file paths, server
  URLs. Review it before you share it.

## What it produces

Each run writes to `output/<hostname>-<timestamp>/` (`output/latest` points at the newest):

| File | For | Contents |
|---|---|---|
| `report.html` | IT | Agents found, what each connects to, live connections, plaintext credentials (names only), custom agents, **every check performed** and any locations that couldn't be read |
| `inventory.json` | tooling | Full redacted scan results |

With `--aembit`, the report also gets an **Aembit configuration plan** section, and these files are added:

| File | For | Contents |
|---|---|---|
| `aembit_dataset.json` / `.csv` | you | Every Aembit object: `generate` or `manual`, with reasons, evidence and client→server→credential pairings |
| `terraform/*.tf` | you | `aembit_client_workload`, `aembit_server_workload`, `aembit_credential_provider` resources |
| `terraform/MANUAL_ACTIONS.md` | you | Objects that are needed but couldn't be generated confidently: **type** (Client Workload / Server Workload / Credential Provider), why, what to do, and an HCL skeleton |
| `terraform/terraform.tfvars.example` | you | The sensitive variables to fill in |

Without `--aembit`, Aembit gateways (`*.aembit.io`) are reported and probed like any other remote MCP server.

## How findings map to Aembit (`--aembit`)

| Finding | Client Workload | Server Workload | Credential Provider |
|---|---|---|---|
| Agent with a published CIMD document (Claude Code, Claude Desktop, VS Code) | `cimdClientId`, verified live (document `client_id` must equal its URL) | — | — |
| Gemini CLI | `oauthRedirectUri` (as documented by Aembit) | — | — |
| Other agents (Cursor, Codex/ChatGPT, …) | **manual**: no published MCP client identity | — | — |
| Remote MCP server with a static header / API key | agent's | `MCP`, host/port/path, auth from header | `api_key` (sensitive var) |
| Remote MCP server using OAuth (probed via RFC 9728 / 8414) | agent's | `MCP`, Bearer | **manual** `mcp_user_based_access_token` (needs an OAuth app); discovered endpoints are pre-filled |
| Remote MCP via an Aembit gateway (`*.aembit.io`) | agent's | none (already brokered) | none |
| Local MCP server / `.env` with a key for a known API (Anthropic, OpenAI, Gong, Semrush, GitHub, Twilio, …) | **manual**: process identity needs Aembit Edge | `HTTP` with the API's real auth scheme | `api_key` or `username_password` |
| Key for an unrecognized service | **manual** | **manual** | **manual** |
| App-internal secrets (JWT, session, encryption keys) | — | — | none (listed as a hygiene finding) |

Add services to `KNOWN_APIS`, agents to `AGENTS`, or CIMD URLs to `CIMD_CLIENTS` in
`aembit_discovery/registry.py`.

## Using it with Aembit

`--aembit` turns the scan into an Aembit configuration: client workloads for the agents, server workloads
for what they connect to, and credential providers for the keys they use. Anything that can't be generated
confidently goes into `MANUAL_ACTIONS.md` rather than being guessed.

To apply the Terraform you need an Aembit tenant. If you don't have one, sign up for a free tenant at
<https://useast2.aembit.io/signup>.

Nothing is applied automatically. Review the generated files, then run `plan` and `apply` yourself:

```bash
cd output/latest/terraform
cp terraform.tfvars.example secrets.auto.tfvars   # fill in values (or use TF_VAR_*)
export AEMBIT_TENANT_ID=... AEMBIT_TOKEN=...      # or AEMBIT_CLIENT_ID for CI
terraform init && terraform plan
terraform apply                                   # when the plan looks right
```

`--aembit --write-secrets` writes `secrets.auto.tfvars` for you (mode 0600) using the plaintext values found on
the host. Delete it after apply, and remove or rotate the original plaintext copies.

## Options

| Flag | Effect |
|---|---|
| `--roots DIR …` | Folders searched for projects, `.env` files and custom agents (default `~`) |
| `--depth N` | Search depth under each root (default 3) |
| `--aembit` | Also verify CIMD client IDs, build the Aembit plan, write the dataset and Terraform, and validate |
| `--offline` | No network: skips MCP OAuth probing, DNS labelling, and (with `--aembit`) CIMD verification and `terraform init` |
| `--no-browsers` | Skip browser extension scan |
| `--no-validate` | Skip `terraform validate` (requires `--aembit`) |
| `--write-secrets` | Also write `terraform/secrets.auto.tfvars` (sensitive; requires `--aembit`) |
| `--open` | Open the report when done |

## Safety

- Read-only: reads files, runs `ps` and `lsof`. Nothing on the host is modified.
- Secret values never appear in the report, JSON, CSV or `.tf` files; only names, locations and lengths do.
  Identical secrets are de-duplicated with a per-run HMAC that is useless outside the run.
- Network probes are unauthenticated GETs to well-known OAuth metadata URLs and MCP endpoints. Host
  credentials are never sent.
- Output folders are created with mode 0700.
- Reading browser profiles needs Full Disk Access for the terminal. Without it, the report lists these
  locations under *Scan limitations*.

## Contributing

Issues and pull requests are welcome. Most improvements are additions to
`aembit_discovery/registry.py`: new agents and their config locations (`AGENTS`), known APIs and their
auth schemes (`KNOWN_APIS`), and published CIMD client IDs (`CIMD_CLIENTS`).

## License

[Apache License 2.0](LICENSE)
