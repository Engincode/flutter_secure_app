## 1.0.11

* Fixed a false positive in `deviceIdSpoofing` on Android after an OS update. The check compared `Build.ID`, which identifies the OS build, and now uses `Settings.Secure.ANDROID_ID`. Values stored by earlier versions are ignored.
* Fixed `validAndroidSignatures` rejecting signatures written with `:` separators or in lower case.
* **Security:** `SslPinningInterceptor` now checks the host the request is sent to. Before, a request with an absolute URL was checked against `baseUrl` and could reach an unpinned host. If you call other hosts with the same `Dio` instance, add their fingerprints too.

## 1.0.10

* Verified with Flutter 3.50 / Dart 3.14. The minimum supported SDK is still Flutter 3.44 / Dart 3.12.
* Updated the Android build to Android Gradle Plugin 9.3.1 and Kotlin 2.4.20.
* Example: updated Gradle to 9.5.0 and migrated from `package:flutter/material.dart` to `material_ui`.

## 1.0.9

* Documentation: corrected the README feature descriptions, added the requirements, and explained how to get certificate fingerprints and SPKI hashes with `openssl`.

## 1.0.8

* **Breaking:** Minimum supported SDK is now Flutter 3.44 / Dart 3.12.
* Migrated the Android plugin to built-in Kotlin.
* Added Swift Package Manager support for iOS. CocoaPods is still supported.
* Removed the `http_certificate_pinning` dependency.
* `SslPinningInterceptor` fingerprints can now include `:` separators.
* `SslPinningInterceptor` now reports an untrusted certificate chain as an SSL pinning error.
* Added support for `flutter_secure_storage` 11.x.

## 1.0.7

* Fixed a false positive in `raspThreatDeviceId` on iOS release IPA builds. `identifierForVendor` (IDFV) can change after an app uninstall+reinstall while the Keychain retains the old value, causing a permanent mismatch. `_checkDeviceIdSpoofing` now skips iOS entirely; iOS device binding is already enforced by `_checkDeviceBinding` via the Keychain/SharedPreferences cross-check.

## 1.0.6

* Fixed a bug in `SecureHttpClientAdapter` where `bypassSpkiForLocalhost` did not work when the certificate was `null`. The localhost check is now evaluated before the null certificate check, ensuring local development bypass works correctly regardless of certificate availability.

## 1.0.5

* Release `1.0.5` to publish latest Flutter/Dart upgrade and SPKI pinning documentation updates.

## 1.0.4

* Bumped version for new package release.
* Confirmed Flutter/Dart support upgrade and highlighted `SSL SPKI Pinning Interceptor` feature.

## 1.0.3

* Updated README to highlight `SSL SPKI Pinning Interceptor` as a separate feature.
* Clarified SPKI pinning support and example usage for `SecureHttpClientAdapter`.

## 1.0.2

* SSL SPKI Pinning Interceptor Added (SSL Subject Public Key Info Control)
* Added optional SPKI pinning support to `SecureHttpClientAdapter` for public key validation.
* Kept existing SHA-256 certificate fingerprint pinning flow in `SslPinningInterceptor`.
* Added `asn1lib` and `crypto` dependencies to support SPKI extraction and hashing.
* Updated README and example usage for SPKI pinning integration.

## 1.0.1

* Updated README with detailed network security (Dio) features and pub.dev badges.

## 1.0.0

* Initial release.
* Integrated RASP features: Jailbreak/Root, Emulator, and Debugger detection.
* Integrated App Signature and iOS Team ID validation.
* Added SSL Pinning and SecureHttpClientAdapter for secure Dio requests.
