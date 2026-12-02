# CyberAgent

CyberAgent is an Android assessment workspace for network diagnostics, evidence
collection, CVE advisory lookups, APK metadata inspection, and configurable AI
analysis. It is intended for systems you are authorized to assess.

## Build

The project uses Gradle 8.9, Android Gradle Plugin 8.7.3, Kotlin 2.0.21, JDK
17, and Android SDK 35. With Gradle installed, run:

```sh
gradle testDebugUnitTest assembleDebug
```

GitHub Actions runs the unit tests and creates a debug APK artifact for pushes,
pull requests, and manual workflow dispatches.

## Network discovery limits

Subnet discovery uses the active Wi-Fi IPv4 address and DHCP subnet mask. It
probes TCP ports 22, 80, and 443 only, skips the phone's own address and
network/broadcast addresses, and is limited to subnets with at most 254 usable
addresses. Android may restrict Wi-Fi details depending on OS version,
permissions, and location settings; unavailable metadata is reported rather
than guessed.

The app does not require root. Wi-Fi scan results, MAC addresses, and some
network metadata may be unavailable on modern Android versions or device
hardware.