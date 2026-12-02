# Development status

## Latest verified change

- Fixed local Wi-Fi discovery to use the active network's `LinkProperties`
  IPv4 address and prefix, exclude the phone and network/broadcast addresses,
  and refuse subnets with more than 254 usable addresses.
- Added subnet tests for /24, /25, /26, /30, oversized networks, and invalid
  prefixes; Android CI runs `testDebugUnitTest` before APK packaging.
- Verification: all six subnet tests pass when compiled and run with Kotlin
  and JUnit locally. The full Android Gradle build could not resolve the
  Android Gradle Plugin in this environment, Android SDK 35 is not installed,
  and the GitHub Actions run requires approval before any job starts.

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
6. Add broader automated UI and feature tests, then verify the release APK and
   artifact publication path.

The application remains an early-stage workspace; passing the current subnet
tests is not evidence that these backlog items or the complete product
requirements are finished.
