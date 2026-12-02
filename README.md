# CyberAgent

CyberAgent is an Android-native security assessment workspace for authorised, non-destructive testing of systems you control or have explicit permission to assess.

## Current capabilities

- Local APK metadata inspection: package, version, target SDK, requested permissions and review-priority permissions.
- Network diagnostics: Wi-Fi/network information, DNS lookup, TCP connectivity checks, HTTP/HTTPS inspection, TLS certificate inspection and safe metadata discovery.
- Safe validation modules for common accidental exposures. Results distinguish confirmed evidence, discovered surfaces and inconclusive checks.
- Evidence and AI panels kept separate so provider output cannot be mistaken for collected evidence.
- Android Keystore-backed provider credential storage.
- Optional Termux interoperability is planned as an explicit, inspectable integration; the app does not assume root, Termux, package availability or privileged networking.

## Safety and platform limits

The app is designed for user-selected scopes and non-destructive validation. It does not provide brute force, credential stuffing, stealth/evasion, malware, persistence, destructive actions, interception of third-party traffic or security-control bypasses.

Android permissions, sandboxing, background execution, VPN/raw-socket limits and device/vendor behaviour can affect results. The app reports failures and limitations rather than treating an unavailable capability as a finding.

## Build

The GitHub Actions workflow runs Android lint, builds the debug APK and publishes a SHA-256 checksum alongside the artifact.

```bash
gradle lint
gradle assembleDebug
```

## Status

This is an active development project. Features are added incrementally and should be treated as assessment aids, not a replacement for specialist tooling or professional review.