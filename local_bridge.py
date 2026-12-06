"""Local-bridge security, pairing, port selection, and CORS/PNA middleware.

Allows a static/hosted web UI (HTTPS) to communicate directly and safely with
the local Open SEO Crawler agent running on 127.0.0.1:

  - Pairing token (~/.site-crawler-crawls/.agent-token, 0600) verified via
    X-OSC-Token or Authorization: Bearer <token>.
  - Dynamic port selection (preferred [5002, 5003, 5004, 5005, 5052])
    persisted to ~/.site-crawler-crawls/.agent-port.
  - DNS rebinding protection via strict Host header validation.
  - CORS + Chrome Private Network Access (PNA) preflight headers for allowed
    origins, with Vary: Origin.
"""

import hmac
import ipaddress
import os
import secrets
import socket
from urllib.parse import urlparse

from flask import jsonify, make_response, request

CRAWL_FOLDER = os.path.expanduser('~/.site-crawler-crawls')
TOKEN_PATH = os.path.join(CRAWL_FOLDER, '.agent-token')
PORT_PATH = os.path.join(CRAWL_FOLDER, '.agent-port')
DEFAULT_PORTS = (5002, 5003, 5004, 5005, 5052)


def get_or_create_token(token_path=None):
    """Return the persistent 256-bit pairing token, creating it if absent."""
    path = os.path.expanduser(token_path or TOKEN_PATH)
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    if os.path.exists(path):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                existing = f.read().strip()
            if existing:
                return existing
        except OSError:
            pass
    token = secrets.token_urlsafe(32)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(token + '\n')
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return token


def extract_request_token(req):
    """Extract pairing token from X-OSC-Token or Authorization: Bearer."""
    tok = (req.headers.get('X-OSC-Token') or '').strip()
    if tok:
        return tok
    auth = (req.headers.get('Authorization') or '').strip()
    if auth.lower().startswith('bearer '):
        return auth[7:].strip()
    return ''


def verify_token(req, expected_token=None):
    """Constant-time check of the request pairing token."""
    expected = expected_token if expected_token is not None else get_or_create_token()
    provided = extract_request_token(req)
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided, expected)


def is_port_free(port, host='127.0.0.1'):
    """Return True if (host, port) can be bound."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, int(port)))
        return True
    except OSError:
        return False
    finally:
        try:
            s.close()
        except OSError:
            pass


def pick_free_port(preferred=None, host='127.0.0.1', persist=True, port_path=None):
    """Pick the first available port from preferred list (or ephemeral) and persist it."""
    candidates = list(preferred) if preferred is not None else list(DEFAULT_PORTS)
    env_port = (os.environ.get('OSC_PORT') or '').strip()
    if env_port.isdigit():
        p = int(env_port)
        if p not in candidates:
            candidates.insert(0, p)

    chosen = None
    for p in candidates:
        if is_port_free(p, host=host):
            chosen = int(p)
            break

    if chosen is None:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind((host, 0))
            chosen = int(s.getsockname()[1])
        finally:
            s.close()

    if persist:
        path = os.path.expanduser(port_path or PORT_PATH)
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        try:
            with open(path, 'w', encoding='utf-8') as f:
                f.write(f'{chosen}\n')
        except OSError:
            pass

    return chosen


def read_saved_port(default=5002, port_path=None):
    """Read the last persisted agent port, falling back to default."""
    path = os.path.expanduser(port_path or PORT_PATH)
    try:
        with open(path, 'r', encoding='utf-8') as f:
            raw = f.read().strip()
        if raw.isdigit():
            return int(raw)
    except OSError:
        pass
    return default


def _split_host_port(host_header):
    """Split a Host header into (hostname, port_str) supporting IPv6 brackets."""
    h = (host_header or '').strip().lower()
    if not h:
        return '', ''
    if h.startswith('['):
        end = h.find(']')
        if end == -1:
            return '', ''
        hostname = h[1:end]
        rest = h[end + 1:]
        if rest.startswith(':'):
            return hostname, rest[1:]
        return hostname, ''
    if ':' in h:
        hostname, port_str = h.rsplit(':', 1)
        return hostname, port_str
    return h, ''


def is_valid_host_header(host_header, port, lan_mode=False):
    """Defend against DNS rebinding by validating the HTTP Host header."""
    hostname, port_str = _split_host_port(host_header)
    if not hostname:
        return False
    if port_str and port_str != str(port):
        return False
    if not port_str and int(port) not in (80, 443):
        return False

    if hostname in ('127.0.0.1', 'localhost', '::1'):
        return True

    if lan_mode:
        if hostname.endswith('.local'):
            return True
        try:
            addr = ipaddress.ip_address(hostname)
            return addr.is_private or addr.is_loopback or addr.is_link_local
        except ValueError:
            return False

    return False


def _parse_allowed_origins(allowed_origins=None):
    if allowed_origins is not None:
        return [o.strip().rstrip('/') for o in allowed_origins if o and o.strip()]
    raw = (os.environ.get('OSC_ALLOWED_ORIGINS') or '').strip()
    if not raw:
        return None
    return [o.strip().rstrip('/') for o in raw.split(',') if o.strip()]


def is_allowed_origin(origin, allowed_origins=None):
    """Return True if Origin is permitted to talk to the local bridge."""
    if not origin or origin == 'null':
        return False
    norm = origin.strip().rstrip('/')
    parsed = urlparse(norm)
    scheme = (parsed.scheme or '').lower()
    host = (parsed.hostname or '').lower()

    if scheme == 'http' and host in ('127.0.0.1', 'localhost', '::1'):
        return True

    allowlist = _parse_allowed_origins(allowed_origins)
    if allowlist is not None:
        return norm in allowlist

    return scheme == 'https' and bool(host)


def register_bridge_hooks(app, port, token=None, lan_mode=False, allowed_origins=None):
    """Attach DNS-rebinding, token-auth, CORS, and PNA preflight hooks to Flask."""
    active_token = token if token is not None else get_or_create_token()

    @app.before_request
    def _bridge_before_request():
        if not is_valid_host_header(request.host, port, lan_mode=lan_mode):
            return jsonify({'ok': False, 'error': 'Refused: invalid Host header.'}), 403

        if request.method == 'OPTIONS':
            return make_response('', 204)

        if request.method in ('GET', 'HEAD') and request.path == '/health':
            return None

        if not verify_token(request, expected_token=active_token):
            return jsonify({'ok': False, 'error': 'Unauthorized: missing or invalid pairing token.'}), 401

        return None

    @app.after_request
    def _bridge_after_request(resp):
        origin = request.headers.get('Origin')
        if origin and is_allowed_origin(origin, allowed_origins=allowed_origins):
            resp.headers['Access-Control-Allow-Origin'] = origin
            resp.headers['Vary'] = 'Origin'
            resp.headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS'
            resp.headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization, X-OSC-Token'
            resp.headers['Access-Control-Max-Age'] = '600'
            if (request.headers.get('Access-Control-Request-Private-Network') or '').lower() == 'true':
                resp.headers['Access-Control-Allow-Private-Network'] = 'true'
        return resp

    return active_token
