# Security Policy

BringItBack parses untrusted and damaged disk images, mounts read-only virtual filesystems, and can run an elevated read-only helper process to access raw block devices. If you find a security issue, please report it privately rather than opening a public GitHub issue.

## Reporting a Vulnerability

Please use **[GitHub Private Vulnerability Reporting](https://github.com/justinehler/bringitback/security/advisories/new)** on this repository.

Helpful details to include:
- Affected component (e.g. a specific filesystem driver, image parser, carver, CLI, desktop preview server, or elevated helper)
- Steps to reproduce or a minimal synthetic proof-of-concept input
- OS and BringItBack version
- Potential impact (e.g. privilege escalation, arbitrary write, path traversal during export, out-of-memory crash, XSS in HTML reports)

## Scope Highlights

Issues we care most about:
- Anything that writes to or modifies a source disk or disk image
- Privilege escalation or unintended device access in the elevated read-only helper
- Path traversal or symlink escapes during recovery export
- Unbounded memory allocation, infinite loops, or panics triggered by crafted disk images or carved payloads
- Injection or script execution in generated HTML reports or desktop previews

Thanks for helping keep recovery tools safe to run on untrusted media.
