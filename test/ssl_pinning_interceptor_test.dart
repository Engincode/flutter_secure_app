import 'dart:io';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:flutter_secure_app/flutter_secure_app.dart';
import 'package:flutter_test/flutter_test.dart';

class _RecordingAdapter implements HttpClientAdapter {
  final uris = <Uri>[];

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) async {
    uris.add(options.uri);
    return ResponseBody.fromString('ok', 200);
  }

  @override
  void close({bool force = false}) {}
}

void main() {
  late _RecordingAdapter adapter;

  Dio createDio(String baseUrl) => Dio(BaseOptions(baseUrl: baseUrl))
    ..httpClientAdapter = (adapter = _RecordingAdapter())
    ..interceptors.add(SslPinningInterceptor(allowedFingerprints: ['00']));

  test('checks the host of an absolute URL instead of baseUrl', () async {
    // Accepts connections and closes them, so a TLS handshake always fails.
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(server.close);
    var connections = 0;
    server.listen((socket) {
      connections++;
      socket.destroy();
    });

    // `127.0.0.2`-style hosts are not portable, so use the IPv4-mapped address:
    // it reaches the server but is not in the localhost bypass list.
    final dio = createDio('http://localhost');
    await expectLater(
      dio.get<void>('https://[::ffff:127.0.0.1]:${server.port}/x'),
      throwsA(isA<DioException>()),
    );
    expect(connections, 1);
    expect(adapter.uris, isEmpty);
  });

  test('bypasses localhost only for an exact host match', () async {
    await createDio('http://localhost:5000').get<void>('/x');
    expect(adapter.uris, hasLength(1));

    await expectLater(
      createDio('https://localhost.invalid').get<void>('/x'),
      throwsA(isA<DioException>()),
    );
    expect(adapter.uris, isEmpty);
  });
}
