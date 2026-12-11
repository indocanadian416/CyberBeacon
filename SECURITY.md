# Security Policy

CyberBeacon is a security awareness tool, so we take its own security seriously.

## Reporting a vulnerability

**Please do not open a public issue for security problems.** Instead, use GitHub's private reporting:
**Security tab -> "Report a vulnerability"** on
[indocanadian416/CyberBeacon](https://github.com/indocanadian416/CyberBeacon/security/advisories/new).

Please include the firmware version (shown on the boot screen and in `/status`), your board/panel variant,
reproduction steps and the impact you expect. You can expect an acknowledgement within a few days. Fixes are
released as a new tagged version and credited in the changelog, unless you prefer to stay anonymous.

## Scope

In scope:
- The firmware: TLS validation, the OTA endpoint and its authentication, the captive portal, parsing of
  feed data (malformed or hostile JSON), and memory safety.
- The build and release pipeline (GitHub Actions) and the browser installer site.

Out of scope:
- Vulnerabilities in the upstream feeds themselves (report those to CISA / NIST).
- Physical attacks by someone with USB access: the serial console intentionally allows reconfiguration.
- Denial of service by flooding the device's Wi-Fi.

## Supported versions

Only the latest release receives fixes. Update over the air or from the
[releases page](https://github.com/indocanadian416/CyberBeacon/releases).

## Security design (summary)

- HTTPS to the feeds is verified against bundled public root CAs; `setInsecure()` is never used.
- No secrets in the repository. Credentials live in the device's NVS or in the git-ignored `include/secrets.h`.
- The setup portal uses a fresh random WPA2 password, shown only on the device's screen.
- OTA is disabled until a password (8+ characters) is set. It uses HTTP Digest auth only (Basic is refused),
  validates the image, and rolls back automatically if new firmware fails before its first successful poll.
- Release binaries carry SHA-256 checksums and GitHub build-provenance attestations.
