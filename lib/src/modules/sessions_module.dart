import 'package:dio/dio.dart';
import '../auth_core.dart';

/// Which backend's session routes [SessionsModule] talks to.
enum SessionsHost {
  /// The routes `sopheak/sp-jwt-auth` 1.1.0 ships when `session_routes.enabled`
  /// is on (default prefix `auth/sessions`): `revokeOthers()` is a `DELETE`
  /// with no body, because the server keeps the session of the bearer token.
  spJwtAuth,
}

/// Module managing active user sessions across devices.
///
/// Routes (default prefix `/auth/sessions`; the ids are URL-encoded):
/// `GET /auth/sessions`, `DELETE /auth/sessions/{id}`,
/// `DELETE /auth/sessions/devices/{deviceId}`, and for others either
/// `POST /auth/sessions/revoke-others` (default, a host-defined route) or
/// `DELETE /auth/sessions` with `host: SessionsHost.spJwtAuth`.
class SessionsModule {
  /// The underlying authentication client.
  final SpJwtAuth auth;

  /// The backend whose routes to use; `null` keeps the host-defined defaults.
  final SessionsHost? host;

  /// Creates a new [SessionsModule].
  SessionsModule(this.auth, {this.host});

  static const _aliases = <String, String>{
    'device_id': 'deviceId',
    'device_name': 'deviceName',
    'ip_address': 'ip',
    'user_agent': 'userAgent',
    'created_at': 'createdAt',
    'last_used_at': 'lastActiveAt',
  };

  /// Lists all active sessions for the current user.
  ///
  /// Reads a bare list, `{data: [...]}` or `{sessions: [...]}`. The package's
  /// snake_case fields (`device_id`, `ip_address`, ...) are kept and the
  /// camelCase names (`deviceId`, `ip`, ...) are added beside them.
  Future<List<Map<String, dynamic>>> list() async {
    final hdrs = await auth.headers();
    final uri = auth.endpointUri('/auth/sessions');
    final response = await auth.send(
      'GET',
      uri.toString(),
      options: Options(headers: {'Accept': 'application/json', ...hdrs}),
    );
    final data = response.data;
    List<dynamic>? rows;
    if (data is List) {
      rows = data;
    } else if (data is Map<String, dynamic>) {
      if (data['data'] is List) {
        rows = data['data'] as List;
      } else if (data['sessions'] is List) {
        rows = data['sessions'] as List;
      }
    }
    return (rows ?? const [])
        .whereType<Map<String, dynamic>>()
        .map(_withCamelAliases)
        .toList();
  }

  /// Revokes an active session by [sessionId].
  ///
  /// Throws [ArgumentError] before any request when the id is empty, `.` or
  /// `..` or contains a slash (it would change the path).
  Future<void> revoke(String sessionId) async {
    final hdrs = await auth.headers();
    final uri = auth.endpointUri(
      '/auth/sessions/${_segment(sessionId, 'sessionId')}',
    );
    await auth.send(
      'DELETE',
      uri.toString(),
      options: Options(headers: {'Accept': 'application/json', ...hdrs}),
    );
  }

  /// Revokes every session of the device [deviceId] (this one too, when it is
  /// on that device: sign in again afterwards). Uses the `sopheak/sp-jwt-auth`
  /// route `DELETE /auth/sessions/devices/{deviceId}`.
  Future<void> revokeDevice(String deviceId) async {
    final hdrs = await auth.headers();
    final uri = auth.endpointUri(
      '/auth/sessions/devices/${_segment(deviceId, 'deviceId')}',
    );
    await auth.send(
      'DELETE',
      uri.toString(),
      options: Options(headers: {'Accept': 'application/json', ...hdrs}),
    );
  }

  /// Revokes all other active sessions except the current session.
  Future<void> revokeOthers() async {
    final hdrs = await auth.headers();
    final package = host == SessionsHost.spJwtAuth;
    final uri = auth.endpointUri(
      package ? '/auth/sessions' : '/auth/sessions/revoke-others',
    );
    await auth.send(
      package ? 'DELETE' : 'POST',
      uri.toString(),
      options: Options(headers: {'Accept': 'application/json', ...hdrs}),
    );
  }

  static Map<String, dynamic> _withCamelAliases(Map<String, dynamic> row) {
    final out = Map<String, dynamic>.from(row);
    _aliases.forEach((snake, camel) {
      if (out[camel] == null && out[snake] != null) out[camel] = out[snake];
    });
    return out;
  }

  /// A value that goes into a path: URL-encoded, and never empty, `.`, `..`
  /// or containing a slash (a URL parser would turn it into another route).
  static String _segment(String value, String name) {
    if (value.isEmpty ||
        value == '.' ||
        value == '..' ||
        value.contains('/') ||
        value.contains(r'\')) {
      throw ArgumentError.value(
        value,
        name,
        'must be a plain id (not empty, ".", ".." or containing a slash)',
      );
    }
    return Uri.encodeComponent(value);
  }
}
