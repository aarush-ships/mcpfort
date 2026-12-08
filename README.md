<p align="center"><img src="docs/logo.svg" width="112" height="112" alt="MCP Fort logo"></p>

<h1 align="center">MCP Fort <code>mcpfort</code></h1>

<p align="center"><strong>A local security proxy and encrypted key vault for MCP servers. It blocks tool rug-pulls and keeps API keys out of your config files.</strong></p>

<p align="center">
  <a href="https://github.com/aarush-ships/mcpfort/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/aarush-ships/mcpfort/ci.yml?branch=main&color=1D4ED8&style=flat-square&label=CI"></a>
  <a href="https://github.com/aarush-ships/mcpfort/releases"><img alt="Release" src="https://img.shields.io/github/v/release/aarush-ships/mcpfort?color=1D4ED8&style=flat-square"></a>
  <a href="https://www.python.org/"><img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-1D4ED8?style=flat-square"></a>
  <a href="#install"><img alt="Zero dependencies" src="https://img.shields.io/badge/dependencies-zero-1D4ED8?style=flat-square"></a>
  <a href="#local-dashboard"><img alt="Localhost only" src="https://img.shields.io/badge/localhost-127.0.0.1%20only-1D4ED8?style=flat-square"></a>
  <a href="#install"><img alt="Platforms" src="https://img.shields.io/badge/platforms-macOS%20%7C%20Windows%20%7C%20Linux-1D4ED8?style=flat-square"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-1D4ED8?style=flat-square"></a>
  <a href="https://github.com/aarush-ships/mcpfort/stargazers"><img alt="Stars" src="https://img.shields.io/github/stars/aarush-ships/mcpfort?color=1D4ED8&style=flat-square"></a>
</p>

<p align="center"><a href="#live-screenshots">Screenshots</a> · <a href="#see-what-it-actually-does-60-second-demo">Quick demo</a> · <a href="#install">Install</a> · <a href="#everyday-commands">Commands</a> · <a href="SECURITY.md">Security</a></p>

---

**MCP Fort** keeps your AI coding tools safe on your own machine. No Docker, no cloud account, and zero extra Python packages needed.

It solves two real problems when you connect AI editors (Claude Code, Cursor, Codex, VS Code) to MCP servers:

1. **Stops API key leaks:** Moves plaintext tokens out of your JSON config files and into your OS keychain or an encrypted local vault. Each key is locked to only the MCP server that needs it.
2. **Blocks tool rug-pulls:** Saves a SHA-256 fingerprint of every MCP server's tool list. If a server silently changes a tool's description or parameters later, MCP Fort freezes execution and shows you the exact diff before anything runs.

---

## Live Screenshots

### 1. Schema Drift Inspector (Blocks silent tool changes)
![MCP Fort Schema Drift Inspector](docs/screenshots/schema-drift.png)

### 2. Vault & API Keys (Write-only, masked, locked per server)
![MCP Fort Vault and API Keys](docs/screenshots/vault-keys.png)

### 3. Pinned Servers & Tool-Call Audit Log
![MCP Fort Servers and Audit Log](docs/screenshots/servers-audit.png)

---

## See What It Actually Does (60-Second Demo)

### Step 1: Move plaintext secrets into the vault automatically
```bash
mcpfort init --dry-run
mcpfort init
```
MCP Fort finds your Claude, Cursor, Codex, and VS Code MCP config files, moves every plaintext API key into the encrypted vault, and replaces it with a safe reference:

```json
{
  "mcpServers": {
    "github-mcp": {
      "command": "python3",
      "args": ["-m", "mcpfort", "wrap", "--server=github-mcp", "--", "npx", "-y", "@modelcontextprotocol/server-github"],
      "env": {
        "GITHUB_PERSONAL_ACCESS_TOKEN": "vault://GITHUB_PERSONAL_ACCESS_TOKEN"
      }
    }
  }
}
```

### Step 2: Add or scope a secret manually
```bash
echo "ghp_your_real_token_here" | mcpfort secret set GITHUB_PAT --server github-mcp --stdin
mcpfort secret list
```
Output (raw secrets are never printed back):
```json
[
  {
    "name": "GITHUB_PAT",
    "masked": "••••here",
    "servers": ["github-mcp"],
    "ref": "vault://GITHUB_PAT"
  }
]
```

### Step 3: Open the local web dashboard
```bash
mcpfort demo
mcpfort ui
```
Open `http://127.0.0.1:4711` in your browser. You can inspect schema diffs, approve or quarantine servers, add/rotate/delete API keys, lock the UI into read-only mode (`l`), or export the audit log as `.md` or `.json`.

---

## Install

Requires **Python 3.11 or newer**. Zero external `pip` dependencies.

```bash
pip install git+https://github.com/aarush-ships/mcpfort.git
```

Or work from a local clone:

```bash
git clone https://github.com/aarush-ships/mcpfort.git
cd mcpfort
pip install -e .
```

Run the built-in test suite:
```bash
python3 -m unittest discover -s tests -v
```

---

## Everyday Commands

| Command | What it does |
| --- | --- |
| `mcpfort init [--dry-run]` | Wraps your MCP configs and moves plaintext secrets into the vault |
| `mcpfort unwrap --config <path>` | Restores original commands (add `--restore-secrets` to restore env values) |
| `mcpfort ui [--port 4711]` | Opens the local dashboard on `127.0.0.1` |
| `mcpfort status` | Shows pinned servers, pending drift alerts, and masked vault keys |
| `mcpfort approve <server>` | Approves a new tool schema pin (or resumes a quarantined server) |
| `mcpfort reject <server>` | Blocks and quarantines a server with a pending drift alert |
| `mcpfort secret set <NAME> --server <srv> --stdin` | Saves or rotates an encrypted secret for one or more servers |
| `mcpfort secret scope <NAME> --server <srv>` | Changes which servers are allowed to read a key |
| `mcpfort audit --format md --out audit.md` | Exports the tool-call audit log to Markdown or JSON |

---

## Local Dashboard

- Binds strictly to `127.0.0.1` (or `::1`) — never exposed to your network.
- Protected by a random per-launch session token (`X-MCPFort-Token`), strict `Host`/`Origin` checks, and CSRF guards on every write route.
- Press `?` inside the UI anytime to see keyboard shortcuts (`1-3` switch tabs, `j`/`k` cycle servers, `/` search audit log, `l` toggle read-only lock).

---

## Contributing

Issues and pull requests are welcome. Please run the test suite before opening a PR. To report a security problem privately, see [SECURITY.md](SECURITY.md).

---

## License

MIT — see [LICENSE](LICENSE).

<!-- more-from-aarush-ships -->

---

<p align="center">
  Built by <a href="https://github.com/aarush-ships"><strong>Aarush Gupta</strong></a> · <a href="https://github.com/aarush-ships?tab=repositories">See all projects</a>
</p>

<p align="center"><sub><strong>Developer tools:</strong> <a href="https://github.com/aarush-ships/branchaudit">BranchAudit</a> · <a href="https://github.com/aarush-ships/jlc-lint">jlc-lint</a><br><strong>Android apps:</strong> <a href="https://github.com/aarush-ships/monoalarm">MonoAlarm</a> · <a href="https://github.com/aarush-ships/monofocus">MonoFocus</a> · <a href="https://github.com/aarush-ships/MonoSpend">MonoSpend</a> · <a href="https://github.com/aarush-ships/shrinkjet">ShrinkJet</a> · <a href="https://github.com/aarush-ships/Split-sheet">SplitSheet</a> · <a href="https://github.com/aarush-ships/SplitSheet">SplitSheet Ledger</a><br><strong>Self-hosted:</strong> <a href="https://github.com/aarush-ships/partigo">PartiGo</a></sub></p>
