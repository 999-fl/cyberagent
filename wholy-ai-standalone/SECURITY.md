# Security notes

This release is designed for a single trusted local user.

- Bind to loopback (`127.0.0.1`) by default. The HTTP handler rejects unexpected Host headers and cross-origin browser requests.
- Do not expose the service to a LAN or the public internet. The application does not yet implement remote-user authentication or role-based access control.
- Provider credentials are encrypted with Fernet. The encryption key is stored separately as `master.key` with restrictive permissions where supported.
- Back up the master key securely. Losing it means provider credentials cannot be decrypted.
- Never include `.env`, `master.key`, the SQLite database or real provider keys in a source archive or bug report.
- Custom endpoints can target local services by design (for example Ollama). Only configure endpoints you trust.
- Task cancellation is cooperative at orchestration checkpoints; an in-flight provider HTTP request can continue until its request returns or times out.
- Code execution and filesystem operations by agents are not enabled in this release.
