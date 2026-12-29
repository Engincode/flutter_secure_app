# Flutter Secure App

[![Pub Package](https://img.shields.io/pub/v/flutter_secure_app.svg)](https://pub.dev/packages/flutter_secure_app)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://opensource.org/licenses/MIT)

A comprehensive RASP (Runtime Application Self-Protection) and Anti-Tampering Flutter plugin natively bridging security rules for Android & iOS to the Dart layer. Ensure reverse-engineers, malware, and interceptors have a difficult time compromising your app's environment.

## Features

- **Jailbreak / Root Detection:** Detects compromised devices iOS Jailbreak and Android Rooting.
- **Simulator / Emulator Detection:** Detects when your app is running on an emulator or simulator.
- **Debugger Access Detection:** Detects when a debugger is attached.
- **App Signature Checks & Signature Validations:** Validates Android Signatures and iOS Apple Team IDs to prevent app repackaging and tampering.
- **Store Verification (Vending):** Checks if the app was downloaded from official stores (App Store / Google Play).
- **Device Binding & ID Spoofing Protections:** Prevents device identifiers from being spoofed.
- **SSL Pinning Interceptor:** Validates server certificates via SHA-256 fingerprints to defend against Man-in-the-Middle (MITM) attacks.
- **SPKI Pinning:** Optionally validates the server certificate's SubjectPublicKeyInfo (SPKI) SHA-256 hash for an extra layer of public key pinning.
- **Secure HTTP Client (Anti-Proxy):** Ignores system proxy settings to prevent network traffic sniffers and interception tools.

The plugin does not stop your app by itself. Every detected threat is reported through `onThreatDetected`, and you decide how to respond.

## Installation

Add this to your `pubspec.yaml`:

```yaml
dependencies:
  flutter_secure_app: ^1.0.11
```

**Requirements**

- Flutter 3.44+ / Dart 3.12+
- Android: minSdk 24
- iOS 13.0+ (Swift Package Manager and CocoaPods are both supported)

## Getting Started & Usage

Just import and initialize the plugin at the root of your application (preferably before starting the app logic):

```dart
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter_secure_app/flutter_secure_app.dart';

void main() async {
  WidgetsFlutterBinding.ensureInitialized();
  
  await FlutterSecureApp().init(
    isEnabled: true,
    isProdEnv: true, // Toggles specific logic like Store Verification check

    // Granular Threat Toggles (Disable during development):
    checkJailbreakOrHooking: !kDebugMode,
    checkEmulator: !kDebugMode,
    checkDebugger: !kDebugMode,
    checkAppSignature: !kDebugMode,
    checkOfficialStore: !kDebugMode,
    checkDeviceBinding: !kDebugMode,
    checkDeviceIdSpoofing: !kDebugMode,

    // XOR Obfuscator (String Hiding) - Reverse Engineering Protection:
    // Pass your plain or decoded signatures arrays dynamically.
    validIosTeamIds: [
      // e.g., '1234567890' or dynamic decoded strings
      MyGlobalSecureConfig.appleTeamId,
    ],
    validAndroidSignatures: [
      // SHA-256, e.g., 'A1:B2:C3...' or 'A1B2C3...'
      MyGlobalSecureConfig.androidSignature,
    ],
    onThreatDetected: (SecureAppThreatType threatType) {
      print('A security threat occurred: $threatType');
      // For example, terminate app gracefully or block login.
    },
    onException: (error, stackTrace) {
      print('Plugin internals threw an error: $error');
    }
  );

  runApp(MyApp());
}
```

### Configuration Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `isEnabled` | `bool` | `true` | Completely enables or disables the plugin engine. |
| `isProdEnv` | `bool` | `true` | Used to enforce production-only checks such as Official Store vending checks. |
| `checkJailbreakOrHooking` | `bool` | `true` | Validates if device is rooted/jailbroken or has hooking frameworks. |
| `checkEmulator` | `bool` | `true` | Validates if device is an emulator. |
| `checkDebugger` | `bool` | `true` | Validates if a debugger is attached. |
| `checkAppSignature` | `bool` | `true` | Checks if the app is repackaged or signed by unauthorized certificates. |
| `checkOfficialStore` | `bool` | `true` | Verifies installation source is App Store/Google Play (Ignored if `isProdEnv` is `false`). |
| `checkDeviceBinding` | `bool` | `true` | Detects app cloning or data migration by cross-checking Keychain vs SharedPreferences tokens. |
| `checkDeviceIdSpoofing` | `bool` | `true` | Detects hardware device ID manipulation (Android only — iOS is covered by `checkDeviceBinding`). |
| `validIosTeamIds` | `List<String>` | `[]` | List of approved Apple Team IDs. |
| `validAndroidSignatures` | `List<String>` | `[]` | List of approved Android App Signatures. |
| `validAndroidStores` | `List<String>` | see below | List of approved Android installer package names. Defaults to Play Store, Amazon, Samsung, Huawei, Xiaomi, OPPO, VIVO. |
| `onThreatDetected` | `Function` | `null` | Callback triggered when a threat is identified. |
| `onException` | `Function` | `null` | Callback for internal plugin exceptions/errors. |

### Network Security (Dio Integration)

The plugin provides ready-to-use tools for the popular `dio` package to secure your network layer against Man-in-the-Middle (MITM) attacks and malicious proxy sniffing.

**1. SSL Pinning Interceptor**  
Validates the SHA-256 fingerprint of the server's leaf certificate. If the fingerprint doesn't match, or the certificate chain is not trusted by the system, the request is rejected and `SecureAppThreatType.sslPinningError` is triggered.

**2. Secure HTTP Client Adapter (Anti-Proxy + optional SPKI pinning)**  
Forces the HTTP client to ignore system proxy configurations, making it extremely difficult to intercept traffic using tools like Charles Proxy or Burp Suite.
If `allowedSpkiHashes` is provided, it also validates the SHA-256 hash of the server certificate's SubjectPublicKeyInfo (SPKI) as an additional pinning layer.

Fingerprints and SPKI hashes are hex strings. Case is ignored, and `:` or space separators are allowed. You can get them with `openssl`:

```bash
# Certificate SHA-256 fingerprint (for SslPinningInterceptor)
echo | openssl s_client -connect api.example.com:443 -servername api.example.com 2>/dev/null \
  | openssl x509 -noout -fingerprint -sha256

# SPKI SHA-256 hash (for SecureHttpClientAdapter)
echo | openssl s_client -connect api.example.com:443 -servername api.example.com 2>/dev/null \
  | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 | awk '{print $2}'
```

> A certificate fingerprint changes every time the certificate is renewed. Add the new fingerprint to your app before the server certificate is rotated. SPKI hashes stay the same as long as the key pair is reused.

```dart
import 'package:dio/dio.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_secure_app/flutter_secure_app.dart';

final dio = Dio();

// 1. Add SSL Pinning Interceptor
dio.interceptors.add(SslPinningInterceptor(
  allowedFingerprints: [
    'YOUR_SERVER_SHA256_FINGERPRINT_1',
    'YOUR_SERVER_SHA256_FINGERPRINT_2',
  ],
  bypassForLocalhost: kDebugMode, // Bypass pinning for local API testing
));

// 2. Set Secure HTTP Adapter (Anti-Proxy) with optional SPKI pinning
dio.httpClientAdapter = SecureHttpClientAdapter.getAdapter(
  allowedSpkiHashes: [
    'YOUR_SERVER_SPKI_SHA256_HASH',
  ],
  bypassSpkiForLocalhost: kDebugMode,
);
```
