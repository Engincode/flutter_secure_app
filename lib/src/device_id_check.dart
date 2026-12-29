import 'package:flutter_secure_storage/flutter_secure_storage.dart';

/// Secure storage key of the `ANDROID_ID` seen on the first launch.
const androidIdKey = 'app_android_id';

/// Key used up to 1.0.10. It holds `Build.ID`, which identifies the installed
/// OS build and not the device, so it must never be compared with `ANDROID_ID`.
const legacyBuildIdKey = 'app_hardware_device_id';

/// Returns whether [currentId] is the device ID that was stored on the first
/// launch. Stores it if there is none yet.
Future<bool> isDeviceIdUnchanged(
  String? currentId,
  FlutterSecureStorage storage,
) async {
  // Bypass the check if the device ID is unreadable.
  if (currentId == null || currentId.isEmpty) return true;

  final storedId = await storage.read(key: androidIdKey);
  if (storedId == null) {
    await storage.write(key: androidIdKey, value: currentId);
    await storage.delete(key: legacyBuildIdKey);
    return true;
  }
  return storedId == currentId;
}
