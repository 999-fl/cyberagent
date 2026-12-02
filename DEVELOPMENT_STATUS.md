# Development status

## Latest verified change

- Added an on-device persistent inventory updated by local subnet discovery.
  It stores observed IP/subnet, reachable TCP ports, first/last-seen times, and
  MAC addresses only from complete Android neighbor entries; unsupported
  hostname/type/manufacturer data remains explicitly unidentified.
- Added inventory merge, serialization, validation, and schema tests.
- Fixed local Wi-Fi discovery to use the active network's `LinkProperties`
  IPv4 address and prefix, exclude the phone and network/broadcast addresses,
  and refuse subnets with more than 254 usable addresses.
- Wi-Fi inventory and subnet discovery now read active-link properties;
  Android 12+ Wi-Fi identity uses `NetworkCapabilities` transport information.
- Added subnet tests for /24, /25, /26, /30, oversized networks, and invalid
  prefixes; Android CI runs `testDebugUnitTest` before APK packaging.
- Verification: ten focused subnet/inventory tests pass with Kotlin/JUnit.
  GitHub Actions run
  [46857861790](https://github.com/999-fl/cyberagent/actions/runs/46857861790)
  succeeded at the inventory branch head, running
  `testDebugUnitTest assembleDebug`. Its `CyberAgent-debug-apk` artifact
  contains a validated `app-debug.apk` (10,891,096 bytes; expires 2026-12-16).
  Local Gradle verification remains unavailable because the environment cannot
  resolve the Android Gradle Plugin and lacks SDK 35.

## Backlog

1. Enrich inventory with verifiable hostnames, manufacturers, and device
   categories where Android or network evidence supports them.
2. Add explicit assessment targets and authorization records linked to scans.
3. Import vulnerability definitions and correlate advisories with observed
   service/version evidence; distinguish candidate matches from validated
   findings.
4. Expand AI analysis into separate evidence-based reports and test provider
   timeout, malformed-response, and failure handling.
5. Add BLE discovery where supported and document/test Android hardware and
   permission limitations.
6. Add broader automated UI and feature tests; verify a release-signed APK.
   Debug APK artifact generation is verified by run 46857861790.

The application remains an early-stage workspace; passing the current subnet
tests is not evidence that these backlog items or the complete product
requirements are finished.
