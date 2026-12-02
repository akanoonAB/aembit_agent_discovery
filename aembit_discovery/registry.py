"""Static knowledge the scanner and mapper rely on.

Everything that is "a fact about the outside world" lives here so it can be
reviewed and extended without touching scan or mapping logic:

* AGENTS          - which AI agents we look for and where their MCP configs live
* CIMD_CLIENTS    - published OAuth Client ID Metadata Document URLs per agent
* REDIRECT_URIS   - documented OAuth redirect URIs (fallback MCP identity)
* KNOWN_APIS      - env-var name -> upstream API host + how it authenticates
* AGENT_SDKS      - package names that indicate a home-grown agent / MCP server
"""

from __future__ import annotations

import re

HOME = "~"
VSCODE_FAMILY = {
    # host name -> Application Support folder name
    "VS Code": "Code",
    "VS Code Insiders": "Code - Insiders",
    "Cursor": "Cursor",
    "Windsurf": "Windsurf",
}

# ---------------------------------------------------------------------------
# Agents
#
# config_files entries: (path, format, servers_key)
#   format     : json | jsonc | toml | yaml
#   servers_key: dotted key holding the server map; "claude_json" and
#                "opencode" select special handling in the scanner.
# ---------------------------------------------------------------------------
AGENTS: list[dict] = [
    {
        "name": "Claude Desktop",
        "vendor": "Anthropic",
        "category": "desktop_app",
        "apps": ["/Applications/Claude.app", "~/Applications/Claude.app"],
        "process_patterns": [r"/Claude\.app/Contents/MacOS/Claude$"],
        "config_files": [
            ("~/Library/Application Support/Claude/claude_desktop_config.json", "json", "mcpServers"),
        ],
        "desktop_extensions_dir": "~/Library/Application Support/Claude/Claude Extensions",
        "desktop_extensions_settings_dir": "~/Library/Application Support/Claude/Claude Extensions Settings",
    },
    {
        "name": "Claude Code",
        "vendor": "Anthropic",
        "category": "cli",
        "binaries": ["claude"],
        "extra_binary_paths": ["~/.claude/local/claude", "~/.local/bin/claude"],
        "brew": ["claude-code"],
        "npm": ["@anthropic-ai/claude-code"],
        "apps": ["~/Applications/Claude Code URL Handler.app"],
        "process_patterns": [r"(^|/)claude( |$)", r"@anthropic-ai/claude-code/cli\.js"],
        "config_files": [
            ("~/.claude.json", "json", "claude_json"),
            ("~/.claude/settings.json", "json", "settings_env"),
            ("/Library/Application Support/ClaudeCode/managed-mcp.json", "json", "mcpServers"),
            ("/Library/Application Support/ClaudeCode/managed-settings.json", "json", "settings_env"),
        ],
        "plugin_dirs": ["~/.claude/plugins"],
        "project_files": [(".mcp.json", "json", "mcpServers"), (".claude/settings.json", "json", "settings_env"),
                          (".claude/settings.local.json", "json", "settings_env")],
    },
    {
        "name": "Claude Code (VS Code extension)",
        "vendor": "Anthropic",
        "category": "ide_extension",
        "ide_extensions": ["anthropic.claude-code"],
        "shares_identity_with": "Claude Code",
    },
    {
        "name": "Cursor",
        "vendor": "Anysphere",
        "category": "ide",
        "apps": ["/Applications/Cursor.app", "~/Applications/Cursor.app"],
        "process_patterns": [r"/Cursor\.app/Contents/MacOS/Cursor$"],
        "config_files": [("~/.cursor/mcp.json", "json", "mcpServers")],
        "project_files": [(".cursor/mcp.json", "json", "mcpServers")],
    },
    {
        "name": "Cursor CLI",
        "vendor": "Anysphere",
        "category": "cli",
        "binaries": ["cursor-agent"],
        "extra_binary_paths": ["~/.local/bin/cursor-agent"],
        "process_patterns": [r"(^|/)cursor-agent( |$)"],
        "note": "Cursor CLI reads the same ~/.cursor/mcp.json as the Cursor IDE.",
    },
    {
        "name": "VS Code (GitHub Copilot)",
        "vendor": "Microsoft",
        "category": "ide",
        "apps": ["/Applications/Visual Studio Code.app", "~/Applications/Visual Studio Code.app"],
        "process_patterns": [r"/Visual Studio Code\.app/Contents/MacOS/(Electron|Code)$"],
        "config_files": [
            ("~/Library/Application Support/Code/User/mcp.json", "jsonc", "servers"),
            ("~/Library/Application Support/Code/User/settings.json", "jsonc", "mcp.servers"),
        ],
        "profile_glob": "~/Library/Application Support/Code/User/profiles/*/mcp.json",
        "ide_extensions": ["github.copilot-chat", "github.copilot"],
        "project_files": [(".vscode/mcp.json", "jsonc", "servers")],
    },
    {
        "name": "VS Code Insiders",
        "vendor": "Microsoft",
        "category": "ide",
        "apps": ["/Applications/Visual Studio Code - Insiders.app"],
        "config_files": [
            ("~/Library/Application Support/Code - Insiders/User/mcp.json", "jsonc", "servers"),
        ],
        "shares_identity_with": "VS Code (GitHub Copilot)",
    },
    {
        "name": "Windsurf",
        "vendor": "Cognition",
        "category": "ide",
        "apps": ["/Applications/Windsurf.app", "~/Applications/Windsurf.app"],
        "process_patterns": [r"/Windsurf\.app/Contents/MacOS/"],
        "config_files": [("~/.codeium/windsurf/mcp_config.json", "json", "mcpServers")],
    },
    {
        "name": "OpenAI Codex (CLI / ChatGPT desktop)",
        "vendor": "OpenAI",
        "category": "cli",
        "binaries": ["codex"],
        "brew": ["codex"],
        "npm": ["@openai/codex"],
        "apps": ["/Applications/ChatGPT.app", "~/Applications/ChatGPT.app", "/Applications/Codex.app"],
        "process_patterns": [r"(^|/)codex( |$)", r"/ChatGPT\.app/Contents/MacOS/ChatGPT$", r"/Codex\.app/Contents/MacOS/"],
        "config_files": [("~/.codex/config.toml", "toml", "mcp_servers")],
        "note": "ChatGPT desktop (bundle com.openai.*) and the Codex CLI share ~/.codex/config.toml. "
                "ChatGPT cloud connectors configured at chatgpt.com are not visible locally.",
    },
    {
        "name": "Gemini CLI",
        "vendor": "Google",
        "category": "cli",
        "binaries": ["gemini"],
        "brew": ["gemini-cli"],
        "npm": ["@google/gemini-cli"],
        "process_patterns": [r"(^|/)gemini( |$)", r"@google/gemini-cli"],
        "config_files": [("~/.gemini/settings.json", "json", "mcpServers")],
        "extensions_glob": "~/.gemini/extensions/*/gemini-extension.json",
        "project_files": [(".gemini/settings.json", "json", "mcpServers")],
    },
    {
        "name": "GitHub Copilot CLI",
        "vendor": "GitHub",
        "category": "cli",
        "binaries": ["copilot"],
        "npm": ["@github/copilot"],
        "config_files": [("~/.copilot/mcp-config.json", "json", "mcpServers")],
    },
    {
        "name": "Cline",
        "vendor": "Cline",
        "category": "ide_extension",
        "ide_extensions": ["saoudrizwan.claude-dev"],
        "ide_global_storage": ("saoudrizwan.claude-dev", "settings/cline_mcp_settings.json", "mcpServers"),
    },
    {
        "name": "Roo Code",
        "vendor": "Roo Code",
        "category": "ide_extension",
        "ide_extensions": ["rooveterinaryinc.roo-cline"],
        "ide_global_storage": ("rooveterinaryinc.roo-cline", "settings/mcp_settings.json", "mcpServers"),
        "project_files": [(".roo/mcp.json", "json", "mcpServers")],
    },
    {
        "name": "Kilo Code",
        "vendor": "Kilo Code",
        "category": "ide_extension",
        "ide_extensions": ["kilocode.kilo-code"],
        "ide_global_storage": ("kilocode.kilo-code", "settings/mcp_settings.json", "mcpServers"),
    },
    {
        "name": "Continue",
        "vendor": "Continue",
        "category": "ide_extension",
        "ide_extensions": ["continue.continue"],
        "config_files": [("~/.continue/config.yaml", "yaml", "mcpServers"),
                         ("~/.continue/config.json", "json", "experimental.modelContextProtocolServers")],
    },
    {
        "name": "Amazon Q Developer / Kiro",
        "vendor": "AWS",
        "category": "cli",
        "binaries": ["q", "kiro-cli"],
        "apps": ["/Applications/Kiro.app", "/Applications/Amazon Q.app"],
        "config_files": [("~/.aws/amazonq/mcp.json", "json", "mcpServers"),
                         ("~/.kiro/settings/mcp.json", "json", "mcpServers")],
        "project_files": [(".amazonq/mcp.json", "json", "mcpServers"), (".kiro/settings/mcp.json", "json", "mcpServers")],
    },
    {
        "name": "Zed",
        "vendor": "Zed Industries",
        "category": "ide",
        "apps": ["/Applications/Zed.app"],
        "config_files": [("~/.config/zed/settings.json", "jsonc", "context_servers")],
    },
    {
        "name": "opencode",
        "vendor": "SST",
        "category": "cli",
        "binaries": ["opencode"],
        "config_files": [("~/.config/opencode/opencode.json", "jsonc", "opencode")],
        "project_files": [("opencode.json", "jsonc", "opencode")],
    },
    {
        "name": "Goose",
        "vendor": "Block",
        "category": "desktop_app",
        "binaries": ["goose"],
        "apps": ["/Applications/Goose.app"],
        "config_files": [("~/.config/goose/config.yaml", "yaml", "extensions")],
    },
    {
        "name": "Amp",
        "vendor": "Sourcegraph",
        "category": "cli",
        "binaries": ["amp"],
        "config_files": [("~/.config/amp/settings.json", "jsonc", "amp.mcpServers")],
    },
    {
        "name": "LM Studio",
        "vendor": "Element Labs",
        "category": "desktop_app",
        "apps": ["/Applications/LM Studio.app"],
        "config_files": [("~/.lmstudio/mcp.json", "json", "mcpServers")],
    },
    {
        "name": "Aider",
        "vendor": "Aider",
        "category": "cli",
        "binaries": ["aider"],
    },
    {
        "name": "Ollama",
        "vendor": "Ollama",
        "category": "local_llm",
        "binaries": ["ollama"],
        "apps": ["/Applications/Ollama.app"],
        "process_patterns": [r"(^|/)ollama( |$)"],
    },
    {
        "name": "Microsoft Copilot",
        "vendor": "Microsoft",
        "category": "desktop_app",
        "apps": ["/Applications/Copilot.app", "/Applications/Microsoft Copilot.app"],
        "note": "Microsoft Copilot desktop has no local MCP configuration; its connectors are tenant-managed.",
    },
    {
        "name": "Perplexity",
        "vendor": "Perplexity",
        "category": "desktop_app",
        "apps": ["/Applications/Perplexity.app"],
    },
    {
        "name": "Warp",
        "vendor": "Warp",
        "category": "terminal",
        "apps": ["/Applications/Warp.app"],
        "note": "Warp agent MCP servers are stored in Warp's cloud-synced settings, not a local file.",
    },
    {
        "name": "JetBrains AI / Junie",
        "vendor": "JetBrains",
        "category": "ide",
        "app_globs": ["/Applications/IntelliJ IDEA*.app", "/Applications/PyCharm*.app", "/Applications/WebStorm*.app",
                      "/Applications/GoLand*.app", "~/Applications/JetBrains Toolbox/*.app"],
        "config_globs": ["~/.junie/mcp/mcp.json"],
    },
]

# ---------------------------------------------------------------------------
# MCP client identities (for aembit_client_workload)
# ---------------------------------------------------------------------------

# CIMD client_id URLs. The scanner re-fetches each one at run time and only
# trusts it when the served document's client_id equals the URL (the CIMD rule
# Aembit itself enforces). Verified manually on 2026-11-17.
CIMD_CLIENTS: dict[str, dict] = {
    "Claude Code": {
        "url": "https://claude.ai/oauth/claude-code-client-metadata",
        "client_name": "Claude Code",
        "covers": ["Claude Code", "Claude Code (VS Code extension)"],
    },
    "Claude Desktop": {
        "url": "https://claude.ai/oauth/mcp-oauth-client-metadata",
        "client_name": "Claude",
        "covers": ["Claude Desktop"],
        "note": "Claude Desktop, claude.ai and the Claude mobile apps share this client (remote connectors "
                "are brokered by claude.ai, redirect https://claude.ai/api/mcp/auth_callback).",
    },
    "VS Code (GitHub Copilot)": {
        "url": "https://vscode.dev/oauth/client-metadata.json",
        "client_name": "Visual Studio Code",
        "covers": ["VS Code (GitHub Copilot)", "VS Code Insiders"],
    },
}

# Redirect URIs documented by Aembit (docs.aembit.io > Client Workloads >
# Redirect URI). Used only when no CIMD document exists for the agent.
REDIRECT_URIS: dict[str, str] = {
    "Gemini CLI": "http://localhost:7777/oauth/callback",
}

# Hosts that are already Aembit MCP gateways / authorization servers.
AEMBIT_GATEWAY_HOST_RE = re.compile(r"(^|\.)aembit(-eng)?\.(io|com|cloud)$", re.I)

# ---------------------------------------------------------------------------
# Known upstream APIs, keyed by the env var that carries the credential.
#
# auth: (method, scheme, config) exactly as aembit_server_workload expects.
# basic_pair: (username_env_regex, password_env_regex) for Basic auth.
# base_url_env: env var whose value (a URL) overrides the default host.
# ---------------------------------------------------------------------------
BEARER = ("HTTP Authentication", "Bearer", None)


def _hdr(name: str) -> tuple:
    return ("API Key", "Header", name)


KNOWN_APIS: list[dict] = [
    {"service": "Anthropic API", "env": r"^ANTHROPIC_API_KEY$|^CLAUDE_API_KEY$", "host": "api.anthropic.com",
     "auth": _hdr("x-api-key"),
     "better": "Use an Aembit 'claude_wif' (Claude Workload Identity Federation) credential provider instead of a static key."},
    {"service": "Anthropic API (auth token)", "env": r"^ANTHROPIC_AUTH_TOKEN$", "host": "api.anthropic.com", "auth": BEARER},
    {"service": "OpenAI API", "env": r"^OPENAI_API_KEY$", "host": "api.openai.com", "auth": BEARER,
     "better": "Use an Aembit 'openai_wif' (OpenAI Workload Identity Federation) credential provider instead of a static key."},
    {"service": "Google Gemini API", "env": r"^(GEMINI|GOOGLE)_API_KEY$", "host": "generativelanguage.googleapis.com",
     "auth": _hdr("x-goog-api-key")},
    {"service": "Tavily API", "env": r"^TAVILY_API_KEY$", "host": "api.tavily.com", "auth": BEARER},
    {"service": "Semrush API", "env": r"^SEMRUSH_API_KEY$", "host": "api.semrush.com",
     "auth": ("API Key", "Query Parameter", "key")},
    {"service": "GitHub API", "env": r"^(GITHUB_TOKEN|GITHUB_PERSONAL_ACCESS_TOKEN|GH_TOKEN|GITHUB_PAT)$",
     "host": "api.github.com", "auth": BEARER},
    {"service": "GitLab API", "env": r"^(GITLAB_TOKEN|GITLAB_PERSONAL_ACCESS_TOKEN)$", "host": "gitlab.com",
     "auth": _hdr("PRIVATE-TOKEN"), "base_url_env": r"^GITLAB_(API_)?URL$"},
    {"service": "Gong API", "env": r"^GONG_ACCESS_KEY$", "host": "api.gong.io", "auth": ("HTTP Authentication", "Basic", None),
     "basic_pair": (r"^GONG_ACCESS_KEY$", r"^GONG_(ACCESS_)?(KEY_)?SECRET(_KEY)?$|^GONG_SECRET_KEY$"),
     "base_url_env": r"^GONG_(BASE_|API_)?URL$"},
    {"service": "Twilio API", "env": r"^TWILIO_(ACCOUNT_)?SID$", "host": "api.twilio.com",
     "auth": ("HTTP Authentication", "Basic", None),
     "basic_pair": (r"^TWILIO_(ACCOUNT_)?SID$", r"^TWILIO_(AUTH_)?TOKEN$")},
    {"service": "Slack API", "env": r"^SLACK_(BOT|USER)_TOKEN$|^SLACK_TOKEN$", "host": "slack.com", "auth": BEARER},
    {"service": "Notion API", "env": r"^NOTION_(API_KEY|TOKEN|API_TOKEN)$", "host": "api.notion.com", "auth": BEARER},
    {"service": "Linear API", "env": r"^LINEAR_API_KEY$", "host": "api.linear.app",
     "auth": ("HTTP Authentication", "Header", "Authorization")},
    {"service": "Brave Search API", "env": r"^BRAVE_(SEARCH_)?API_KEY$", "host": "api.search.brave.com",
     "auth": _hdr("X-Subscription-Token")},
    {"service": "Perplexity API", "env": r"^(PERPLEXITY|PPLX)_API_KEY$", "host": "api.perplexity.ai", "auth": BEARER},
    {"service": "Mistral API", "env": r"^MISTRAL_API_KEY$", "host": "api.mistral.ai", "auth": BEARER},
    {"service": "Groq API", "env": r"^GROQ_API_KEY$", "host": "api.groq.com", "auth": BEARER},
    {"service": "xAI API", "env": r"^XAI_API_KEY$", "host": "api.x.ai", "auth": BEARER},
    {"service": "DeepSeek API", "env": r"^DEEPSEEK_API_KEY$", "host": "api.deepseek.com", "auth": BEARER},
    {"service": "OpenRouter API", "env": r"^OPENROUTER_API_KEY$", "host": "openrouter.ai", "auth": BEARER},
    {"service": "Cohere API", "env": r"^(COHERE|CO)_API_KEY$", "host": "api.cohere.com", "auth": BEARER},
    {"service": "Hugging Face API", "env": r"^(HF_TOKEN|HUGGINGFACE_API_KEY|HUGGING_FACE_HUB_TOKEN)$",
     "host": "huggingface.co", "auth": BEARER},
    {"service": "Firecrawl API", "env": r"^FIRECRAWL_API_KEY$", "host": "api.firecrawl.dev", "auth": BEARER},
    {"service": "Exa API", "env": r"^EXA_API_KEY$", "host": "api.exa.ai", "auth": _hdr("x-api-key")},
    {"service": "SerpApi", "env": r"^SERP_?API_KEY$", "host": "serpapi.com", "auth": ("API Key", "Query Parameter", "api_key")},
    {"service": "ElevenLabs API", "env": r"^ELEVEN_?LABS_API_KEY$", "host": "api.elevenlabs.io", "auth": _hdr("xi-api-key")},
    {"service": "Stripe API", "env": r"^STRIPE_(SECRET|API)_KEY$", "host": "api.stripe.com", "auth": BEARER},
    {"service": "SendGrid API", "env": r"^SENDGRID_API_KEY$", "host": "api.sendgrid.com", "auth": BEARER},
    {"service": "HubSpot API", "env": r"^HUBSPOT_(ACCESS_TOKEN|API_KEY|PRIVATE_APP_TOKEN)$", "host": "api.hubapi.com", "auth": BEARER},
    {"service": "Replicate API", "env": r"^REPLICATE_API_(TOKEN|KEY)$", "host": "api.replicate.com", "auth": BEARER},
    {"service": "Together AI API", "env": r"^TOGETHER_API_KEY$", "host": "api.together.xyz", "auth": BEARER},
    {"service": "Fireworks AI API", "env": r"^FIREWORKS_API_KEY$", "host": "api.fireworks.ai", "auth": BEARER},
    {"service": "Vercel API", "env": r"^VERCEL_(TOKEN|API_TOKEN)$", "host": "api.vercel.com", "auth": BEARER},
    {"service": "Cloudflare API", "env": r"^CLOUDFLARE_API_TOKEN$", "host": "api.cloudflare.com", "auth": BEARER},
    {"service": "Sentry API", "env": r"^SENTRY_(AUTH_TOKEN|ACCESS_TOKEN)$", "host": "sentry.io", "auth": BEARER},
    {"service": "Airtable API", "env": r"^AIRTABLE_(API_KEY|TOKEN|PAT)$", "host": "api.airtable.com", "auth": BEARER},
    {"service": "Figma API", "env": r"^FIGMA_(API_KEY|ACCESS_TOKEN|TOKEN)$", "host": "api.figma.com", "auth": _hdr("X-Figma-Token")},
    {"service": "Pinecone API", "env": r"^PINECONE_API_KEY$", "host": None, "auth": _hdr("Api-Key"),
     "host_note": "Pinecone index hosts are per-index (*.pinecone.io); set the exact index host."},
    {"service": "Atlassian / Jira API", "env": r"^(JIRA|CONFLUENCE|ATLASSIAN)_API_TOKEN$", "host": None,
     "auth": ("HTTP Authentication", "Basic", None),
     "basic_pair": (r"^(JIRA|CONFLUENCE|ATLASSIAN)_(USERNAME|EMAIL|USER)$", r"^(JIRA|CONFLUENCE|ATLASSIAN)_API_TOKEN$"),
     "base_url_env": r"^(JIRA|CONFLUENCE|ATLASSIAN)_(BASE_)?URL$",
     "host_note": "Atlassian Cloud hosts are per-site (<site>.atlassian.net)."},
    {"service": "AWS", "env": r"^AWS_SECRET_ACCESS_KEY$", "host": None, "auth": ("HTTP Authentication", "AWS Signature v4", None),
     "host_note": "Use an Aembit 'aws_sts' credential provider (role federation) rather than static AWS keys.",
     "manual_only": True},
]

# Secrets an application uses internally (signing, encryption, sessions). They are
# a hygiene finding but never an outbound credential Aembit would broker.
APP_INTERNAL_SECRET_RE = re.compile(
    r"(JWT|SESSION|COOKIE|CSRF|SALT|ENCRYPTION|ENCRYPT|SIGNING|SIGNATURE|_IV$|CREDS_KEY|MASTER_KEY|NEXTAUTH_SECRET|"
    r"SECRET_KEY_BASE|^APP_KEY$|^APP_SECRET$|DJANGO_SECRET|FLASK_SECRET|^SECRET_KEY$|WEBHOOK_SECRET|REFRESH_SECRET)",
    re.I,
)

# Env var names whose values are destinations, not credentials.
URLISH_ENV_RE = re.compile(r"(_URL|_URI|_HOST|_ENDPOINT|_BASE|_BASE_URL|_DOMAIN|_TEMPLATE)$", re.I)

# Names that look like credentials.
SECRET_NAME_RE = re.compile(
    r"(API[_-]?KEY|APIKEY|ACCESS[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PWD$|CREDENTIAL|PRIVATE[_-]?KEY|"
    r"AUTH(ORIZATION)?$|BEARER|COOKIE|SESSION[_-]?KEY|CLIENT[_-]?SECRET|^PAT$|_PAT$|X-API-KEY)",
    re.I,
)
# Names that contain a secret-ish word but are not secrets.
NOT_SECRET_NAME_RE = re.compile(
    r"(_ID$|_URL$|_URI$|_HOST$|_PORT$|_PATH$|_FILE$|_DIR$|_TEMPLATE$|_ENDPOINT$|_TIMEOUT|_MS$|_REGION$|"
    r"_TYPE$|_MODE$|_ENABLED$|_NAME$|_HEADER$|_SHA256S?$|TRUSTED_|_EXPIRY$|_EXPIRES?(_IN)?$|_TTL$|_LIFETIME$|"
    r"_DURATION$|_LENGTH$|_COUNT$|_MAX$|_LIMIT$|_VERSION$|_ALGORITHM$|_ISSUER$|_AUDIENCE$|_SCOPES?$)",
    re.I,
)
SECRET_VALUE_PREFIX_RE = re.compile(
    r"^(sk-|sk_live_|sk_test_|rk_live_|sk-ant-|sk-proj-|ghp_|gho_|ghu_|ghs_|github_pat_|glpat-|xox[abposr]-|"
    r"AKIA|ASIA|AIza|ya29\.|hf_|pplx-|gsk_|xai-|tvly-|fc-|r8_|pk_live_|SG\.|ntn_|secret_|lin_api_|"
    r"eyJ[A-Za-z0-9_-]{10,}\.)"
)

# ---------------------------------------------------------------------------
# Custom agent / MCP server detection (manifest dependencies)
# ---------------------------------------------------------------------------
AGENT_SDKS = {
    # python
    "anthropic": "llm_sdk", "claude-agent-sdk": "agent_framework", "claude_agent_sdk": "agent_framework",
    "openai": "llm_sdk", "openai-agents": "agent_framework", "google-genai": "llm_sdk",
    "google-generativeai": "llm_sdk", "mistralai": "llm_sdk", "cohere": "llm_sdk", "groq": "llm_sdk",
    "langchain": "agent_framework", "langchain-core": "agent_framework", "langgraph": "agent_framework",
    "langchain-anthropic": "agent_framework", "langchain-openai": "agent_framework",
    "crewai": "agent_framework", "autogen": "agent_framework", "pyautogen": "agent_framework",
    "autogen-agentchat": "agent_framework", "llama-index": "agent_framework", "llama_index": "agent_framework",
    "pydantic-ai": "agent_framework", "smolagents": "agent_framework", "semantic-kernel": "agent_framework",
    "strands-agents": "agent_framework", "agno": "agent_framework", "dspy": "agent_framework",
    "google-adk": "agent_framework", "litellm": "llm_sdk",
    "mcp": "mcp_sdk", "fastmcp": "mcp_sdk",
    # javascript
    "@anthropic-ai/sdk": "llm_sdk", "@anthropic-ai/claude-agent-sdk": "agent_framework",
    "@openai/agents": "agent_framework", "@google/genai": "llm_sdk", "@google/generative-ai": "llm_sdk",
    "ai": "agent_framework", "@ai-sdk/anthropic": "agent_framework", "@ai-sdk/openai": "agent_framework",
    "@langchain/core": "agent_framework", "@langchain/langgraph": "agent_framework", "langchain-js": "agent_framework",
    "@mastra/core": "agent_framework", "llamaindex": "agent_framework",
    "@modelcontextprotocol/sdk": "mcp_sdk", "fastmcp-js": "mcp_sdk",
}

MANIFESTS = ["requirements.txt", "pyproject.toml", "package.json", "Pipfile", "setup.py", "environment.yml"]
ENV_FILE_NAMES = [".env", ".env.local", ".env.development", ".env.dev", ".env.production", ".env.prod"]
SHELL_PROFILES = ["~/.zshrc", "~/.zprofile", "~/.zshenv", "~/.bashrc", "~/.bash_profile", "~/.profile",
                  "~/.config/fish/config.fish"]

# Directories never descended into when looking for projects.
PRUNE_DIRS = {
    "node_modules", ".git", ".hg", ".svn", ".venv", "venv", "env", ".env", "__pycache__", ".cache", "Library",
    ".Trash", ".npm", ".cargo", ".rustup", ".pyenv", ".nvm", ".rbenv", "site-packages", "dist", "build",
    ".next", ".nuxt", "target", "Pictures", "Movies", "Music", "Applications", ".docker", "go", ".gradle",
    ".m2", "Photos Library.photoslibrary", ".terraform", "vendor", "Pods", "DerivedData", ".tox", ".mypy_cache",
    ".pytest_cache", "coverage", ".idea", "output",
}

# Known AI browser extensions (Chrome Web Store IDs are matched by manifest name instead).
BROWSER_PROFILES = {
    "Chrome": "~/Library/Application Support/Google/Chrome",
    "Edge": "~/Library/Application Support/Microsoft Edge",
    "Brave": "~/Library/Application Support/BraveSoftware/Brave-Browser",
    "Arc": "~/Library/Application Support/Arc/User Data",
}
AI_EXTENSION_NAME_RE = re.compile(
    r"\b(claude|chatgpt|openai|copilot|gemini|perplexity|monica|sider|merlin|mcp|harpa|maxai|glasp|"
    r"anthropic|comet|poe|grok|deepseek|ai assistant|ai agent)\b",
    re.I,
)

# Bridges that turn a stdio MCP entry into a client of a remote MCP server.
STDIO_BRIDGE_PACKAGES = re.compile(r"(mcp-remote|@modelcontextprotocol/inspector|supergateway|mcp-proxy|"
                                   r"@aembit/|aembit\b|mcp-gateway)", re.I)
