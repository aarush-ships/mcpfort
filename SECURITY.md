# Security Policy

MCP Fort runs entirely on your machine and binds only to `127.0.0.1` / `::1`.

## Threat model and known limits

MCP Fort is a local guard. It is meant to stop a compromised or malicious MCP server from quietly changing what the host model sees, and to keep API keys out of plaintext config files. It does not protect against malware already running as your user.

**Tool pinning.** MCP Fort pins the full `tools/list` manifest on first use and blocks any later change until you approve it. Every page of a paginated listing is checked against the pin *before* it reaches the host; a server cannot skip the check by adding `nextCursor`. Only tools are pinned. Prompts, resources and tool *results* are passed through unchecked, so a server can still put hostile text in a result.

**First use is trusted.** If a server is already malicious the first time you run it, that manifest becomes the pin. Use `--strict` with a pre-approved pin if you need to avoid this.

**Vault backends.**

| Backend | Protects secrets from |
| --- | --- |
| macOS Keychain, Windows DPAPI, Linux Secret Service | Other users and offline copies of your files |
| File vault with `MCPFORT_MASTER_KEY` set | Anyone who copies the vault file without the key |
| File vault without `MCPFORT_MASTER_KEY` | Casual viewing only. The key sits beside the ciphertext, so anyone who can read the MCP Fort folder can decrypt it. MCP Fort prints a warning in this mode. |

The file vault uses a stdlib-only construction (PBKDF2-SHA256, an HMAC-SHA256 keystream and encrypt-then-MAC) so the tool has no runtime dependencies. It has not been independently reviewed. Prefer an OS keychain wherever one is available.

## Reporting a vulnerability

Please don't open a public issue for security problems. Use GitHub's private reporting instead: **Security → Report a vulnerability** on [aarush-ships/mcpfort](https://github.com/aarush-ships/mcpfort/security/advisories/new).

Include steps to reproduce, the affected version, and your OS and Python version. You'll get a reply as soon as possible.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |
