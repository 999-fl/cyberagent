# Changelog

## Unreleased
- Corrected Wi-Fi subnet discovery to use Android link properties, skip unusable/local addresses, and report when a subnet exceeds the bounded discovery size.
- Added subnet tests for /24, /25, /26, /30, oversized networks, and address exclusions; run them in Android CI before packaging the debug APK.
- Added a persistent local device inventory with evidence-backed ports/MACs, first/last-seen times, and explicit unknown identity fields.
- Added bounded foreground BLE advertisement discovery with runtime permission handling and session-only results.
- Added a tag-triggered signed-release workflow with APK signature verification and GitHub Release publication.
- Upgraded Android workflows to Node 24-based GitHub Actions releases.
- Added project build, network-discovery, and development-status documentation.

## 0.2-alpha — 2026-11-22
- Added bounded autonomous tool-calling loop for compatible chat-completion APIs.
- Registered DNS, TCP connect scan, and HTTP(S) inspection tools.
- Enforced hostname scope matching for tool arguments.
- Expanded web inspection to plain HTTP/HTTPS, redirects (bounded), headers and TLS cipher details.
- Added README update describing capabilities and limits.
- Build verification pending.
