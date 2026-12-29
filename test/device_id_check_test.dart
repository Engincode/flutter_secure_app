import 'package:flutter_secure_app/src/device_id_check.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  const storage = FlutterSecureStorage();

  test('stores the ID on the first launch and accepts it afterwards', () async {
    FlutterSecureStorage.setMockInitialValues({});
    expect(await isDeviceIdUnchanged('id-1', storage), isTrue);
    expect(await storage.read(key: androidIdKey), 'id-1');
    expect(await isDeviceIdUnchanged('id-1', storage), isTrue);
  });

  test('rejects a changed ID', () async {
    FlutterSecureStorage.setMockInitialValues({androidIdKey: 'id-1'});
    expect(await isDeviceIdUnchanged('id-2', storage), isFalse);
  });

  test('ignores the Build.ID stored by earlier versions', () async {
    FlutterSecureStorage.setMockInitialValues({legacyBuildIdKey: 'AP3A.1'});
    expect(await isDeviceIdUnchanged('id-1', storage), isTrue);
    expect(await storage.read(key: legacyBuildIdKey), isNull);
  });

  test('accepts an unreadable ID without storing it', () async {
    FlutterSecureStorage.setMockInitialValues({});
    expect(await isDeviceIdUnchanged(null, storage), isTrue);
    expect(await isDeviceIdUnchanged('', storage), isTrue);
    expect(await storage.read(key: androidIdKey), isNull);
  });
}
