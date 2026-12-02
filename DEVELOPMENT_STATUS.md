# Development status

## Latest verified change

- Fixed local Wi-Fi discovery to use the active network's `LinkProperties`
  IPv4 address and prefix, exclude the phone and network/broadcast addresses,
  and refuse subnets with more than 254 usable addresses.
- Wi-Fi inventory and subnet discovery now read active-link properties;
  Android 12+ Wi-Fi identity uses `NetworkCapabilities` transport information.
- Added subnet tests for /24, /25, /26, /30, oversized networks, and invalid
  prefixes; Android CI runs `testDebugUnitTest` before APK packaging.
- Verification: all six subnet tests pass with Kotlin/JUnit. GitHub Actions
  run [46855752194](https://github.com/999-fl/cyberagent/actions/runs/46855752194)
  succeeded at commit `22807faf9fd7bffb0b3dce51b774b5476fc542a1`, running
  `testDebugUnitTest assembleDebug`. Its `CyberAgent-debug-apk` artifact was
  downloaded and verified as an APK; it expires 2026-12-16. The local
  environment still cannot resolve the Android Gradle Plugin and lacks SDK
  35, so the complete build was verified on GitHub's runner instead.

## Backlog

1. Persist discovered hosts and assessment evidence as a device inventory.
2. Add explicit assessment targets and authorization records linked to scans.
3. Import vulnerability definitions and correlate advisories with observed
   service/version evidence; distinguish candidate matches from validated
   findings.
4. Expand AI analysis into separate evidence-based reports and test provider
   timeout, malformed-response, and failure handling.
5. Add BLE discovery where supported and document/test Android hardware and
   permission limitations.
6. Add broader automated UI and feature tests; verify a release-signed APK.
   Debug APK artifact generation is verified by run 46855752194.

The application remains an early-stage workspace; passing the current subnet
tests is not evidence that these backlog items or the complete product
requirements are finished.
