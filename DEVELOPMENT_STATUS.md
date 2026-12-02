# Development status

## Latest verified change

- Added an on-device persistent inventory updated by local subnet discovery.
  It stores observed IP/subnet, reachable TCP ports, first/last-seen times, and
  MAC addresses only from complete Android neighbor entries; unsupported
  hostname/type/manufacturer data remains explicitly unidentified.
- Added inventory merge, serialization, validation, and schema tests.
- Added user-initiated BLE advertisement discovery with Android-version-aware
  permissions, a 10-second scan bound, in-session deduplication, and surfaced
  hardware/scanner errors. BLE observations are not persisted.
- Added a tag-triggered release pipeline that requires owner-configured signing
  secrets, verifies tagged commits are on `main`, checks the APK signature,
  and publishes the signed APK as an artifact and GitHub Release asset. The
  release workflow has not yet been run; no signed release is claimed.
- Upgraded Android workflows to Node 24-based GitHub Actions releases and
  retained Java compiler problem annotations.
- Fixed local Wi-Fi discovery to use the active network's `LinkProperties`
  IPv4 address and prefix, exclude the phone and network/broadcast addresses,
  and refuse subnets with more than 254 usable addresses.
- Wi-Fi inventory and subnet discovery now read active-link properties;
  Android 12+ Wi-Fi identity uses `NetworkCapabilities` transport information.
- Added subnet tests for /24, /25, /26, /30, oversized networks, and invalid
  prefixes; Android CI runs `testDebugUnitTest` before APK packaging.
- Verification: fourteen focused subnet/inventory/BLE-model tests pass with
  Kotlin/JUnit. GitHub Actions run
  [46862354517](https://github.com/999-fl/cyberagent/actions/runs/46862354517)
  succeeded at the action-upgrade commit, running
  `testDebugUnitTest assembleDebug`. Its `CyberAgent-debug-apk` artifact
  contains a validated `app-debug.apk` (10,907,700 bytes; expires 2026-12-16).
  CI verifies compilation and tests, not BLE radio behavior; physical-device
  BLE testing remains outstanding. Local Gradle verification remains
  unavailable because the environment cannot resolve the Android Gradle
  Plugin and lacks SDK 35. The CI run no longer emitted Node.js 20 deprecation
  notices. The signed-release workflow itself has not run: no version tag was
  created, and no signed APK or GitHub Release is claimed.

## Backlog

1. Enrich inventory with verifiable hostnames, manufacturers, and device
   categories where Android or network evidence supports them.
2. Add explicit assessment targets and authorization records linked to scans.
3. Import vulnerability definitions and correlate advisories with observed
   service/version evidence; distinguish candidate matches from validated
   findings.
4. Expand AI analysis into separate evidence-based reports and test provider
   timeout, malformed-response, and failure handling.
5. Add BLE hardware/UI tests and investigate external BLE adapter support.
6. Add broader automated UI and feature tests; run the signed-release workflow
   after owner-configured signing secrets and a protected `v*` tag are available.
   Debug APK artifact generation is verified by run 46862354517.

The application remains an early-stage workspace; passing the current subnet
tests is not evidence that these backlog items or the complete product
requirements are finished.
