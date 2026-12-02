# CyberAgent

CyberAgent is an Android assessment workspace for network diagnostics, evidence
collection, CVE advisory lookups, APK metadata inspection, and configurable AI
analysis. It is intended for systems you are authorized to assess.

Local subnet discoveries are stored in a private on-device inventory with IP,
subnet, reachable TCP ports, observation times, and MAC addresses only when
Android exposes a complete neighbor entry. Hostnames, device types, and
manufacturers are shown as unidentified rather than guessed.

## Build

The project uses Gradle 8.9, Android Gradle Plugin 8.7.3, Kotlin 2.0.21, JDK
17, and Android SDK 35. With Gradle installed, run:

```sh
gradle testDebugUnitTest assembleDebug
```

GitHub Actions runs the unit tests and creates a debug APK artifact for pushes
to `main`, pull requests targeting `main`, and manual workflow dispatches.

## Signed releases

Pushing a `v*` tag runs `.github/workflows/android-release.yml`, tests the
project, builds a release APK, verifies its APK signature, uploads a retained
workflow artifact, and attaches the APK to a GitHub Release. Before creating a
tag, configure these repository Actions secrets with an owner-generated
release keystore and credentials:

- `ANDROID_KEYSTORE_BASE64`: Base64-encoded keystore file.
- `ANDROID_KEYSTORE_PASSWORD`: Keystore password.
- `ANDROID_KEY_ALIAS`: Signing key alias.
- `ANDROID_KEY_PASSWORD`: Signing key password.

The workflow fails explicitly if any secret is missing, if release signing is
incomplete, or if APK signature verification fails. The keystore is decoded
only into the ephemeral runner's temporary directory; credentials are read
from the environment and must not be committed. The release version name comes
from the tag, and version code comes from the workflow run number. No signing
key is included in this repository. Protect the `v*` tag pattern with a
repository ruleset so only release maintainers can trigger publication.

## Network discovery limits

Subnet discovery reads the active Wi-Fi link's IPv4 address and prefix from
Android `ConnectivityManager` / `LinkProperties` (with the app's declared
`ACCESS_NETWORK_STATE` permission), rather than deprecated Wi-Fi DHCP APIs. It
probes TCP ports 22, 80, and 443 only, skips the phone's own address and
network/broadcast addresses, and is limited to subnets with at most 254 usable
addresses. If Wi-Fi or IPv4 link metadata is unavailable, the discovery tool
reports why without affecting the other network tools.

Android 12 and later expose Wi-Fi connection details through
`NetworkCapabilities` transport information; older supported versions use the
legacy `WifiManager` connection-info API for SSID/BSSID details. Android can
redact those identifiers without location permission or when location settings
restrict access. The app already declares `ACCESS_NETWORK_STATE`, Wi-Fi state,
and location permissions; runtime location permission is requested for Wi-Fi
inventory.

API references: [WifiManager](https://developer.android.com/reference/android/net/wifi/WifiManager#getConnectionInfo()),
[NetworkCapabilities](https://developer.android.com/reference/android/net/NetworkCapabilities#getTransportInfo()),
[LinkProperties](https://developer.android.com/reference/android/net/LinkProperties#getLinkAddresses()),
and [LinkAddress](https://developer.android.com/reference/android/net/LinkAddress#getPrefixLength()).

The app does not require root. Wi-Fi scan results, MAC addresses, and some
network metadata may be unavailable on modern Android versions or device
hardware.

## Bluetooth LE discovery

The Sessions workspace can run a user-initiated, foreground BLE advertisement
scan for up to 10 seconds. It only listens for advertisements; it does not
connect, pair, or send data to discovered devices. Results (advertised name,
Bluetooth address, RSSI, and observation time) remain in the current screen
session and are not persisted or copied into assessment evidence automatically.
An address or advertised name is not authenticated device identity; devices
may use randomized addresses, omit names, or change identifiers, and RSSI is
not a reliable distance measurement.

Android 12 and later require the Nearby devices scan/connect permissions.
Android 8 through 11 require foreground location permission to scan, although
the app does not store or infer location; location services may also need to be
enabled for scan results. Android may filter some beacon
advertisements because the scan permission is declared with
`neverForLocation`. Bluetooth LE hardware is optional; missing hardware,
disabled Bluetooth, and permission errors are reported in the UI. External
USB Bluetooth adapters and Termux BLE integrations are not currently supported.