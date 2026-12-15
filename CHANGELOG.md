# Changelog

## [Unreleased]

### Security

- **Wrapped server stderr is scrubbed.** The child's stderr used to be inherited directly, so a server that logged its environment printed resolved `vault://` secrets in clear. stderr is now piped and pumped line by line through `scrub_secrets()` on a daemon thread before reaching mcpfort's stderr.
- **UI sends a strict `Content-Security-Policy`.** `default-src 'none'`, and the inline script and style run only with a per-response nonce. `frame-ancestors 'none'`, `base-uri 'none'` and `form-action 'none'` are set as well.
- **`Host` must carry the exact bound port.** A portless `Host` (what a DNS-rebinding page on port 80 sends) is now rejected with 403.

## [0.1.1] - 2026-12-14

### Fixed

- **One bad server message no longer stops the proxy.** The server-to-host pump caught errors around its whole loop, so a single message that failed processing ended forwarding and left the host waiting. Each message is now handled on its own: a failed response is replaced with a JSON-RPC error for that request, and a failed `tools/list` leaves the session unverified (fail closed).

### Security

- **Fixed a drift-blocking bypass.** A server could deliver a changed tool to the host by adding `nextCursor` to its `tools/list` response, because non-final pages were forwarded before being compared with the pin. Each page is now checked against the pin before it is forwarded, and strict mode blocks unpinned paginated listings. A regression test covers the case.
- The file vault now warns when its key is stored beside the ciphertext. `SECURITY.md` documents the threat model and what each vault backend protects against.

## [0.1.0] - 2026-12-08

First public release of MCP Fort.

[0.1.1]: https://github.com/aarush-ships/mcpfort/compare/v0.1.0...main
[0.1.0]: https://github.com/aarush-ships/mcpfort/releases/tag/v0.1.0
