#!/usr/bin/env python3
"""Static HTTP server for FastDL-WON on Windows (and any Python 3 host).

Mirrors server/web/fastdl.conf and server/web/fastdl-common.inc:
  - Requires User-Agent starting with FastDL-WON/ (otherwise 404)
  - Allows GET and HEAD only (otherwise 405)
  - No directory listing, dot-paths blocked, traversal/backslashes/NUL/device names rejected
  - Exact allowlist of game asset paths and fastdl.manifest
  - Exact case-sensitive path matching even on case-insensitive NTFS
  - Refuses symlinks and NTFS reparse points/junctions inside each tree
  - Security headers: application/octet-stream, nosniff, CSP sandbox, Cache-Control: no-cache
  - Per-IP connection limit, global worker pool cap, request rate limit, single-range limit, bandwidth cap
  - Compact access log (no file names) for FastDL-WON clients, rejected requests to stderr

Usage:
  fastdl_httpd.py --root PATH [--bind 0.0.0.0] [--port 27980] [--log-file PATH]
  fastdl_httpd.py --env server/.env
"""
import argparse
import collections
import concurrent.futures
import http.client
import http.server
import os
import re
import select
import signal
import socket
import ssl
import stat
import sys
import threading
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER_ROOT = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import fastdl_manifest as fm  # noqa: E402
import mkfastdl  # noqa: E402

TREE_SEG_RE = re.compile(r'^[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,31}\Z')
UA_RE = re.compile(r'^FastDL-WON/')
INVALID_WIN_CHARS = frozenset('*?"<>|')

# Exact allowlist mirroring server/web/fastdl-common.inc
ALLOWED_REL_PATTERNS = (
    re.compile(r'^fastdl\.manifest\Z'),
    re.compile(r'^[^/]+\.wad\Z', re.IGNORECASE),
    re.compile(r'^maps/[^/]+\.(bsp|res|txt)\Z', re.IGNORECASE),
    re.compile(r'^models/.+\.(mdl|bmp)\Z', re.IGNORECASE),
    re.compile(r'^sound/.+\.(wav|mp3)\Z', re.IGNORECASE),
    re.compile(r'^media/.+\.mp3\Z', re.IGNORECASE),
    re.compile(r'^sprites/.+\.(spr|txt)\Z', re.IGNORECASE),
    re.compile(r'^gfx/.+\.(tga|bmp)\Z', re.IGNORECASE),
    re.compile(r'^overviews/[^/]+\.(bmp|tga|txt)\Z', re.IGNORECASE),
)

RANGE_RE = re.compile(r'^bytes=(\d*)-(\d*)\Z')

MAX_REQUEST_LINE = 1024
MAX_HEADER_BYTES = 2048
MAX_HEADERS = 32
MAX_BODY_BYTES = 1024
HEADER_TIMEOUT = 10.0
SEND_TIMEOUT = 20.0
KEEPALIVE_TIMEOUT = 15.0
KEEPALIVE_MAX_REQUESTS = 1000
CHUNK_SIZE = 65536
DEFAULT_MAX_WORKERS = 128
MAX_LINGER_CONNS = 64
LINGER_TIMEOUT = 0.5
LINGER_MAX_DRAIN = 4096

_RESP_429 = (
    b'HTTP/1.1 429 Too Many Requests\r\n'
    b'Server: FastDL-WON\r\n'
    b'X-Content-Type-Options: nosniff\r\n'
    b"Content-Security-Policy: default-src 'none'; sandbox\r\n"
    b'Cache-Control: no-cache\r\n'
    b'Content-Length: 0\r\n'
    b'Connection: close\r\n\r\n'
)

if os.name == 'nt':
    import ctypes
    import ctypes.wintypes as _wt

    _k32 = ctypes.WinDLL('kernel32', use_last_error=True)

    class _WIN32_FIND_DATAW(ctypes.Structure):
        _fields_ = [
            ('dwFileAttributes', _wt.DWORD),
            ('ftCreationTime', _wt.FILETIME),
            ('ftLastAccessTime', _wt.FILETIME),
            ('ftLastWriteTime', _wt.FILETIME),
            ('nFileSizeHigh', _wt.DWORD),
            ('nFileSizeLow', _wt.DWORD),
            ('dwReserved0', _wt.DWORD),
            ('dwReserved1', _wt.DWORD),
            ('cFileName', _wt.WCHAR * 260),
            ('cAlternateFileName', _wt.WCHAR * 14),
        ]

    _k32.FindFirstFileW.argtypes = [_wt.LPCWSTR, ctypes.POINTER(_WIN32_FIND_DATAW)]
    _k32.FindFirstFileW.restype = _wt.HANDLE
    _k32.FindClose.argtypes = [_wt.HANDLE]
    _k32.FindClose.restype = _wt.BOOL

    _INVALID_HANDLE = _wt.HANDLE(-1).value
    _ATTR_DIR = 0x0010
    _ATTR_DEVICE = 0x0040
    _ATTR_REPARSE = 0x0400

    def _win_ext_path(path):
        if path.startswith('\\\\?\\'):
            return path
        if path.startswith('\\\\'):
            return '\\\\?\\UNC\\' + path[2:]
        return '\\\\?\\' + path

    def _win_lookup_child(directory, name):
        """O(1) NTFS lookup returning (child_path, dwFileAttributes) only on exact case match."""
        candidate = os.path.join(directory, name)
        wfd = _WIN32_FIND_DATAW()
        h = _k32.FindFirstFileW(_win_ext_path(candidate), ctypes.byref(wfd))
        if h == _INVALID_HANDLE:
            return None, 0
        _k32.FindClose(h)
        if wfd.cFileName != name:
            return None, 0
        return candidate, wfd.dwFileAttributes


def _is_allowed_rel(rel_path):
    return any(p.match(rel_path) for p in ALLOWED_REL_PATTERNS)


def _find_exact_child_posix(directory, name):
    """Exact-case child lookup for potentially case-insensitive POSIX volumes (e.g. macOS)."""
    try:
        with os.scandir(directory) as it:
            for entry in it:
                if entry.name == name:
                    return entry.path
    except OSError:
        return None
    return None


def resolve_safe_file(webroot_real, tree_name, rel_parts):
    """Resolve webroot/tree_name/rel_parts safely in O(depth) syscalls.

    Follows only the top-level tree symlink/junction (which must stay inside webroot_real).
    Inside the resolved tree directory, every component must match exact case, must not be
    a symlink or NTFS reparse point, and the final target must be a regular file.
    """
    if os.name == 'nt':
        tree_entry, t_attrs = _win_lookup_child(webroot_real, tree_name)
        if not tree_entry or not (t_attrs & _ATTR_DIR) or (t_attrs & _ATTR_DEVICE):
            return None
    elif sys.platform == 'darwin':
        tree_entry = _find_exact_child_posix(webroot_real, tree_name)
        if not tree_entry:
            return None
    else:
        tree_entry = os.path.join(webroot_real, tree_name)
        if not os.path.lexists(tree_entry):
            return None

    tree_real = os.path.realpath(tree_entry)
    try:
        common = os.path.commonpath([webroot_real, tree_real])
    except ValueError:
        return None
    if os.path.normcase(common) != os.path.normcase(webroot_real):
        return None
    if not os.path.isdir(tree_real):
        return None

    cur = tree_real
    last_idx = len(rel_parts) - 1
    if os.name == 'nt':
        for idx, comp in enumerate(rel_parts):
            nxt, attrs = _win_lookup_child(cur, comp)
            if not nxt or (attrs & (_ATTR_REPARSE | _ATTR_DEVICE)):
                return None
            if idx < last_idx:
                if not (attrs & _ATTR_DIR):
                    return None
            else:
                if attrs & _ATTR_DIR:
                    return None
            cur = nxt
        return cur

    for idx, comp in enumerate(rel_parts):
        if sys.platform == 'darwin':
            nxt = _find_exact_child_posix(cur, comp)
            if not nxt:
                return None
        else:
            nxt = os.path.join(cur, comp)
        try:
            st = os.lstat(nxt)
        except OSError:
            return None
        if fm.is_reparse_stat(st):
            return None
        if idx < last_idx:
            if not stat.S_ISDIR(st.st_mode):
                return None
        else:
            if not stat.S_ISREG(st.st_mode):
                return None
        cur = nxt
    return cur


class RateLimiter:
    """Thread-safe per-IP and global connection counter plus token-bucket request limiter."""

    def __init__(self, max_conn=8, max_total_conn=DEFAULT_MAX_WORKERS, req_rate=50.0, req_burst=200.0):
        self.max_conn = max_conn
        self.max_total_conn = max_total_conn
        self.req_rate = float(req_rate)
        self.req_burst = float(req_burst)
        self._lock = threading.Lock()
        self._conns = collections.Counter()
        self._total_conns = 0
        self._buckets = {}  # ip -> (tokens, last_monotonic)

    def acquire_conn(self, ip):
        with self._lock:
            if self.max_total_conn > 0 and self._total_conns >= self.max_total_conn:
                return False
            if self.max_conn > 0 and self._conns[ip] >= self.max_conn:
                return False
            self._conns[ip] += 1
            self._total_conns += 1
            return True

    def release_conn(self, ip):
        with self._lock:
            cur = self._conns.get(ip, 0)
            if cur > 1:
                self._conns[ip] = cur - 1
            elif cur == 1:
                del self._conns[ip]
            if self._total_conns > 0:
                self._total_conns -= 1

    def allow_request(self, ip):
        if self.req_rate <= 0:
            return True
        now = time.monotonic()
        with self._lock:
            if len(self._buckets) > 4096:
                cutoff = now - 60.0
                self._buckets = {k: v for k, v in self._buckets.items() if v[1] >= cutoff}
                if len(self._buckets) > 4096:
                    # Evict oldest half under multi-IP flood to bound memory
                    keep = sorted(self._buckets.items(), key=lambda kv: kv[1][1])[-2048:]
                    self._buckets = dict(keep)
            tokens, last = self._buckets.get(ip, (self.req_burst, now))
            tokens = min(self.req_burst, tokens + (now - last) * self.req_rate)
            if tokens < 1.0:
                self._buckets[ip] = (tokens, now)
                return False
            self._buckets[ip] = (tokens - 1.0, now)
            return True


def _sanitize_log_field(val):
    """Strip control characters and escape backslashes and double quotes for safe log lines."""
    out = []
    for ch in val:
        code = ord(ch)
        if code < 0x20 or code == 0x7f:
            continue
        if ch == '\\':
            out.append('\\\\')
        elif ch == '"':
            out.append('\\"')
        else:
            out.append(ch)
    return ''.join(out)


class AccessLogger:
    """Thread-safe compact access log writer (mirrors fastdl_dash + fastdl_main)."""

    def __init__(self, dash_path=None, quiet=False):
        self.dash_path = dash_path
        self.quiet = quiet
        self._lock = threading.Lock()
        self._fp = None
        if dash_path:
            os.makedirs(os.path.dirname(os.path.abspath(dash_path)), exist_ok=True)
            self._fp = open(dash_path, 'a', encoding='utf-8', buffering=1)

    def close(self):
        with self._lock:
            if self._fp is not None:
                try:
                    self._fp.close()
                except OSError:
                    pass
                self._fp = None

    def log(self, client_ip, status, tree, ua, request_line, body_bytes, is_client):
        if is_client and self.dash_path:
            ts = f'{time.time():.3f}'
            safe_ua = _sanitize_log_field(ua)
            line = f'{ts} {client_ip} {status} {tree} "{safe_ua}"\n'
            with self._lock:
                try:
                    if self._fp is None:
                        self._fp = open(self.dash_path, 'a', encoding='utf-8', buffering=1)
                    self._fp.write(line)
                except OSError:
                    pass
        if not self.quiet and status not in (200, 204, 206, 304):
            now_str = time.strftime('%d/%b/%Y:%H:%M:%S +0000', time.gmtime())
            safe_req = _sanitize_log_field(request_line)
            safe_ua = _sanitize_log_field(ua)
            msg = f'{client_ip} [{now_str}] "{safe_req}" {status} {body_bytes} "{safe_ua}"\n'
            with self._lock:
                try:
                    sys.stderr.write(msg)
                    sys.stderr.flush()
                except OSError:
                    pass


class FastDLRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'FastDL-WON'
    sys_version = ''

    def version_string(self):
        return 'FastDL-WON'

    def log_message(self, fmt, *args):
        # Handled explicitly by AccessLogger
        pass

    def handle(self):
        self._req_count = 0
        try:
            self.close_connection = True
            self.handle_one_request()
            while (
                not self.close_connection
                and self._req_count < KEEPALIVE_MAX_REQUESTS
                and not self.server._stop_event.is_set()
            ):
                self.connection.settimeout(KEEPALIVE_TIMEOUT)
                self.handle_one_request()
        except (socket.timeout, ConnectionResetError, ConnectionAbortedError, BrokenPipeError, ssl.SSLError, OSError):
            pass

    def _send_security_headers(self):
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Security-Policy', "default-src 'none'; sandbox")
        self.send_header('Cache-Control', 'no-cache')

    def _finish_empty(self, status, extra_headers=None, close=False, tree='-', ua='', is_client=False):
        if close or self._req_count >= KEEPALIVE_MAX_REQUESTS:
            self.close_connection = True
        self.send_response(status)
        self._send_security_headers()
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        if status != 204:
            self.send_header('Content-Length', '0')
        if self.close_connection:
            self.send_header('Connection', 'close')
        self.end_headers()
        self.server.logger.log(
            self.client_address[0], status, tree, ua, getattr(self, 'requestline', ''), 0, is_client
        )

    def handle_one_request(self):
        self._req_count += 1
        self.connection.settimeout(HEADER_TIMEOUT if self._req_count == 1 else KEEPALIVE_TIMEOUT)
        try:
            raw_line = self.rfile.readline(MAX_REQUEST_LINE + 2)
        except socket.timeout:
            self.close_connection = True
            return
        if not raw_line:
            self.close_connection = True
            return
        if len(raw_line) > MAX_REQUEST_LINE + 1:
            self.requestline = ''
            self.request_version = 'HTTP/1.1'
            self.command = ''
            self._finish_empty(414, close=True)
            return

        self.raw_requestline = raw_line
        if not self._parse_limited_request():
            return
        self._dispatch()

    def _parse_limited_request(self):
        """Parse request line and headers with strict size, line, CRLF, and deadline caps."""
        self.command = ''
        self.request_version = 'HTTP/1.1'
        self.close_connection = True

        raw = self.raw_requestline
        if raw.endswith(b'\r\n'):
            raw = raw[:-2]
        elif raw.endswith(b'\n'):
            raw = raw[:-1]
        if b'\r' in raw or b'\n' in raw or b'\x00' in raw:
            self.requestline = ''
            self._finish_empty(400, close=True)
            return False

        try:
            line = raw.decode('iso-8859-1')
        except Exception:
            self.requestline = ''
            self._finish_empty(400, close=True)
            return False
        self.requestline = line
        words = line.split(' ')
        if len(words) != 3 or not words[0] or not words[1] or not words[2].startswith('HTTP/'):
            self._finish_empty(400, close=True)
            return False
        cmd, path, ver = words
        self.request_version = ver
        self.close_connection = (ver != 'HTTP/1.1')
        self.command = cmd
        self.path = path

        # Read headers with strict size, count, CRLF, and total deadline caps
        deadline = time.monotonic() + HEADER_TIMEOUT
        header_lines = []
        total_bytes = 0
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                self.close_connection = True
                return False
            self.connection.settimeout(rem)
            try:
                hline = self.rfile.readline(MAX_HEADER_BYTES + 2)
            except socket.timeout:
                self.close_connection = True
                return False
            if not hline:
                self.close_connection = True
                return False
            if hline in (b'\r\n', b'\n'):
                break
            stripped = hline[:-2] if hline.endswith(b'\r\n') else (hline[:-1] if hline.endswith(b'\n') else hline)
            if b'\r' in stripped or b'\x00' in stripped or stripped[:1] in (b' ', b'\t'):
                self._finish_empty(400, close=True)
                return False
            total_bytes += len(hline)
            if total_bytes > MAX_HEADER_BYTES or len(header_lines) >= MAX_HEADERS:
                self._finish_empty(431, close=True)
                return False
            header_lines.append(hline)

        self.headers = http.client.parse_headers(
            _BytesLinesReader(header_lines)
        )
        conn_hdr = (self.headers.get('Connection') or '').lower()
        if conn_hdr:
            tokens = {t.strip() for t in conn_hdr.split(',')}
            if 'close' in tokens:
                self.close_connection = True
            elif 'keep-alive' in tokens and self.request_version == 'HTTP/1.1':
                self.close_connection = False
        return True

    def _dispatch(self):
        client_ip = self.client_address[0]
        ua = self.headers.get('User-Agent') or ''
        is_client = bool(UA_RE.match(ua))

        # Request body limit (client_max_body_size 1k)
        te = self.headers.get('Transfer-Encoding')
        cl_all = self.headers.get_all('Content-Length')
        if te:
            self._finish_empty(413, close=True, ua=ua, is_client=is_client)
            return
        if cl_all:
            if len(cl_all) > 1:
                self._finish_empty(400, close=True, ua=ua, is_client=is_client)
                return
            try:
                cl = int(cl_all[0].strip())
            except ValueError:
                self._finish_empty(400, close=True, ua=ua, is_client=is_client)
                return
            if cl < 0:
                self._finish_empty(400, close=True, ua=ua, is_client=is_client)
                return
            if cl > MAX_BODY_BYTES:
                self._finish_empty(413, close=True, ua=ua, is_client=is_client)
                return
            if cl > 0:
                self.connection.settimeout(HEADER_TIMEOUT)
                body_read = self.rfile.read(cl)
                if len(body_read) < cl:
                    self._finish_empty(400, close=True, ua=ua, is_client=is_client)
                    return

        # Rate limit per IP
        if not self.server.limiter.allow_request(client_ip):
            self._finish_empty(429, close=True, ua=ua, is_client=is_client)
            return

        # Method check (GET / HEAD only)
        if self.command not in ('GET', 'HEAD'):
            self._finish_empty(405, extra_headers={'Allow': 'GET, HEAD'}, ua=ua, is_client=is_client)
            return

        # User-Agent check (runs before locations, matching server/web/fastdl-common.inc)
        if not is_client:
            self._finish_empty(404, ua=ua, is_client=False)
            return

        raw_target = self.path
        raw_path = raw_target.split('?', 1)[0]

        # Healthcheck endpoint (localhost only, no access log)
        if raw_path == '/healthz':
            if client_ip not in ('127.0.0.1', '::1'):
                self._finish_empty(404, ua=ua, is_client=True)
                return
            self.send_response(204)
            self._send_security_headers()
            if self.close_connection:
                self.send_header('Connection', 'close')
            self.end_headers()
            return

        # Reject NUL bytes (raw or percent-encoded) and control characters with 400
        if '%00' in raw_path.lower() or '\x00' in raw_path or any(ord(c) < 0x20 or ord(c) == 0x7f for c in raw_path):
            self._finish_empty(400, close=True, ua=ua, is_client=True)
            return

        try:
            decoded = urllib.parse.unquote(raw_path, encoding='utf-8', errors='strict')
        except UnicodeDecodeError:
            self._finish_empty(400, close=True, ua=ua, is_client=True)
            return

        if '\x00' in decoded or any(ord(c) < 0x20 or ord(c) == 0x7f for c in decoded):
            self._finish_empty(400, close=True, ua=ua, is_client=True)
            return

        # Reject backslashes, drive/ADS colons, double slashes, trailing slash, missing leading slash
        if (
            not decoded.startswith('/')
            or decoded.endswith('/')
            or '\\' in decoded
            or ':' in decoded
            or '//' in decoded
        ):
            self._finish_empty(404, ua=ua, is_client=True)
            return

        parts = decoded[1:].split('/')
        if len(parts) < 2:
            self._finish_empty(404, ua=ua, is_client=True)
            return

        # Reject dot-paths, traversal, trailing dots/spaces, wildcards, and Windows device names
        for seg in parts:
            if (
                not seg
                or seg[0] == '.'
                or seg[-1] in ('.', ' ')
                or seg in ('.', '..')
                or any(c in INVALID_WIN_CHARS for c in seg)
                or seg.split('.', 1)[0].rstrip(' ').lower() in fm.DEVICES
            ):
                self._finish_empty(404, ua=ua, is_client=True)
                return

        tree_name = parts[0]
        if not TREE_SEG_RE.match(tree_name):
            self._finish_empty(404, ua=ua, is_client=True)
            return

        rel_parts = parts[1:]
        rel_path = '/'.join(rel_parts)
        if not _is_allowed_rel(rel_path):
            self._finish_empty(404, tree=tree_name, ua=ua, is_client=True)
            return

        file_path = resolve_safe_file(self.server.webroot_real, tree_name, rel_parts)
        if not file_path:
            self._finish_empty(404, tree=tree_name, ua=ua, is_client=True)
            return

        try:
            if os.name == 'nt':
                fh = open(_win_ext_path(file_path), 'rb', buffering=0)
            else:
                fd = os.open(file_path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
                fh = os.fdopen(fd, 'rb', buffering=0)
        except OSError:
            self._finish_empty(404, tree=tree_name, ua=ua, is_client=True)
            return

        try:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                self._finish_empty(404, tree=tree_name, ua=ua, is_client=True)
                return
            total_size = st.st_size

            # Single-range support (mirrors max_ranges 1)
            start, end = 0, total_size - 1
            status = 200
            range_hdr = self.headers.get('Range')
            if range_hdr and ',' not in range_hdr:
                m = RANGE_RE.match(range_hdr.strip())
                if m:
                    s_str, e_str = m.group(1), m.group(2)
                    if s_str == '' and e_str == '':
                        pass
                    elif s_str == '':
                        suffix = int(e_str)
                        if suffix <= 0 or total_size == 0:
                            self._finish_empty(
                                416,
                                extra_headers={'Content-Range': f'bytes */{total_size}'},
                                tree=tree_name, ua=ua, is_client=True,
                            )
                            return
                        start = max(0, total_size - suffix)
                        end = total_size - 1
                        status = 206
                    else:
                        start = int(s_str)
                        end = int(e_str) if e_str else total_size - 1
                        if start >= total_size or start > end:
                            self._finish_empty(
                                416,
                                extra_headers={'Content-Range': f'bytes */{total_size}'},
                                tree=tree_name, ua=ua, is_client=True,
                            )
                            return
                        end = min(end, total_size - 1)
                        status = 206

            length = (end - start + 1) if total_size > 0 else 0
            if self._req_count >= KEEPALIVE_MAX_REQUESTS:
                self.close_connection = True

            self.send_response(status)
            self._send_security_headers()
            self.send_header('Content-Type', 'application/octet-stream')
            self.send_header('Accept-Ranges', 'bytes')
            self.send_header('Content-Length', str(length))
            if status == 206:
                self.send_header('Content-Range', f'bytes {start}-{end}/{total_size}')
            if self.close_connection:
                self.send_header('Connection', 'close')
            self.end_headers()

            sent = 0
            if self.command == 'GET' and length > 0:
                self.wfile.flush()
                self.connection.settimeout(SEND_TIMEOUT)
                rate_bps = self.server.rate_limit_bps
                if rate_bps <= 0 and self.server._tls_ctx is None:
                    sent = self.connection.sendfile(fh, offset=start, count=length)
                    if sent < length:
                        self.close_connection = True
                else:
                    if start > 0:
                        fh.seek(start)
                    chunk_sz = min(CHUNK_SIZE, length)
                    if rate_bps > 0:
                        chunk_sz = min(chunk_sz, max(4096, rate_bps // 16))
                    buf = bytearray(chunk_sz)
                    mv = memoryview(buf)
                    remaining = length
                    t0 = time.monotonic()
                    stop_ev = self.server._stop_event
                    while remaining > 0:
                        to_read = chunk_sz if remaining >= chunk_sz else remaining
                        got = fh.readinto(mv[:to_read])
                        if not got:
                            self.close_connection = True
                            break
                        self.connection.sendall(mv[:got])
                        sent += got
                        remaining -= got
                        if rate_bps > 0 and remaining > 0:
                            expected = sent / rate_bps
                            elapsed = time.monotonic() - t0
                            if expected > elapsed and stop_ev.wait(expected - elapsed):
                                self.close_connection = True
                                break

            self.server.logger.log(
                client_ip, status, tree_name, ua, self.requestline, sent, True
            )
        finally:
            fh.close()


class _BytesLinesReader:
    """Minimal file-like adapter for http.client.parse_headers."""

    def __init__(self, lines):
        self._lines = list(lines) + [b'\r\n']
        self._idx = 0

    def readline(self, _limit=None):
        if self._idx < len(self._lines):
            val = self._lines[self._idx]
            self._idx += 1
            return val
        return b''


class _LingeringCloser:
    """Bounded non-blocking socket drainer for graceful 429 teardown without TCP RST.

    Implements RFC 9112 Section 9.6 lingering close on a single background thread so
    FastDLHTTPServer.process_request() never blocks the accept loop and never spawns
    per-connection threads when rejecting excess connections.
    """

    def __init__(self, max_conns=MAX_LINGER_CONNS, timeout=LINGER_TIMEOUT, max_drain=LINGER_MAX_DRAIN):
        self._max_conns = max_conns
        self._timeout = timeout
        self._max_drain = max_drain
        self._lock = threading.Lock()
        self._wake = threading.Condition(self._lock)
        self._closed = False
        self._socks = collections.OrderedDict()  # sock -> [deadline, drained_bytes]
        self._thread = None

    def _close_quiet(self, sock):
        try:
            sock.close()
        except OSError:
            pass

    def add(self, sock):
        """Half-close write side and schedule non-blocking read drain until client EOF or timeout."""
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            self._close_quiet(sock)
            return
        try:
            sock.setblocking(False)
        except OSError:
            self._close_quiet(sock)
            return

        evict = None
        with self._lock:
            if self._closed:
                evict = sock
            else:
                if len(self._socks) >= self._max_conns:
                    evict, _ = self._socks.popitem(last=False)
                self._socks[sock] = [time.monotonic() + self._timeout, 0]
                if self._thread is None:
                    self._thread = threading.Thread(
                        target=self._run, name='fastdl-linger', daemon=True
                    )
                    self._thread.start()
                self._wake.notify()
        if evict is not None:
            self._close_quiet(evict)

    def close(self):
        with self._lock:
            self._closed = True
            pending = list(self._socks.keys())
            self._socks.clear()
            self._wake.notify_all()
            thread = self._thread
        for sock in pending:
            self._close_quiet(sock)
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=1.0)

    def _run(self):
        while True:
            with self._lock:
                while not self._socks and not self._closed:
                    self._wake.wait()
                if self._closed:
                    return
                now = time.monotonic()
                expired = [s for s, meta in self._socks.items() if now >= meta[0]]
                for s in expired:
                    self._socks.pop(s, None)
                active = list(self._socks.keys())
                if active:
                    min_rem = min(max(0.0, self._socks[s][0] - now) for s in active)
                    wait = min(0.05, min_rem)
                else:
                    wait = 0.0
            for s in expired:
                self._close_quiet(s)
            if not active:
                continue

            try:
                readable, _, errored = select.select(active, [], active, wait)
            except (OSError, ValueError):
                to_close = []
                with self._lock:
                    for s in list(self._socks.keys()):
                        if s.fileno() < 0:
                            self._socks.pop(s, None)
                            to_close.append(s)
                for s in to_close:
                    self._close_quiet(s)
                continue

            done = set(errored)
            for s in readable:
                try:
                    data = s.recv(4096)
                except BlockingIOError:
                    continue
                except OSError:
                    done.add(s)
                    continue
                if not data:
                    done.add(s)
                else:
                    with self._lock:
                        meta = self._socks.get(s)
                        if meta is not None:
                            meta[1] += len(data)
                            if meta[1] >= self._max_drain:
                                done.add(s)

            if done:
                with self._lock:
                    for s in done:
                        self._socks.pop(s, None)
                for s in done:
                    self._close_quiet(s)


class FastDLHTTPServer(http.server.HTTPServer):
    allow_reuse_address = (os.name != 'nt')
    request_queue_size = 128

    def __init__(self, server_address, webroot, log_file=None, quiet=False,
                 max_conn=8, max_workers=DEFAULT_MAX_WORKERS, req_rate=50.0, req_burst=200.0,
                 rate_limit_bps=2 * 1024 * 1024, tls_cert=None, tls_key=None):
        self.webroot_real = os.path.realpath(webroot)
        self.max_workers = max(1, int(max_workers))
        self.limiter = RateLimiter(
            max_conn=max_conn,
            max_total_conn=self.max_workers,
            req_rate=req_rate,
            req_burst=req_burst,
        )
        self.logger = AccessLogger(dash_path=log_file, quiet=quiet)
        self.rate_limit_bps = int(rate_limit_bps)
        self._stop_event = threading.Event()
        self._linger = _LingeringCloser()
        self._pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=self.max_workers,
            thread_name_prefix='fastdl-worker',
        )
        self._tls_ctx = None
        if tls_cert and tls_key:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(certfile=tls_cert, keyfile=tls_key)
            self._tls_ctx = ctx
        super().__init__(server_address, FastDLRequestHandler)

    def server_bind(self):
        if os.name == 'nt' and hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def process_request(self, request, client_address):
        try:
            request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        client_ip = client_address[0]
        if not self.limiter.acquire_conn(client_ip):
            if self._tls_ctx is None:
                sent_429 = False
                try:
                    request.setblocking(False)
                    try:
                        request.recv(1024)
                    except OSError:
                        pass
                    request.sendall(_RESP_429)
                    sent_429 = True
                except OSError:
                    pass
                if sent_429:
                    self._linger.add(request)
                    return
            self.shutdown_request(request)
            return
        try:
            self._pool.submit(self._handle_conn, request, client_address, client_ip)
        except RuntimeError:
            self.limiter.release_conn(client_ip)
            self.shutdown_request(request)

    def _handle_conn(self, request, client_address, client_ip):
        conn = request
        try:
            if self._tls_ctx is not None:
                conn.settimeout(HEADER_TIMEOUT)
                conn = self._tls_ctx.wrap_socket(conn, server_side=True)
            self.finish_request(conn, client_address)
        except (socket.timeout, ConnectionResetError, ConnectionAbortedError, BrokenPipeError, ssl.SSLError, OSError):
            pass
        except Exception:
            self.handle_error(conn, client_address)
        finally:
            self.shutdown_request(conn)
            self.limiter.release_conn(client_ip)

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (socket.timeout, ConnectionResetError, ConnectionAbortedError, BrokenPipeError, ssl.SSLError, OSError)):
            return
        super().handle_error(request, client_address)

    def shutdown(self):
        self._stop_event.set()
        super().shutdown()

    def server_close(self):
        self._stop_event.set()
        self._linger.close()
        try:
            self._pool.shutdown(wait=False, cancel_futures=True)
        except TypeError:
            self._pool.shutdown(wait=False)
        super().server_close()
        self.logger.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description='Static HTTP server for FastDL-WON.')
    parser.add_argument('--env', dest='env_file', default=None, help='Load defaults from .env file')
    parser.add_argument('--root', default=None, help='Web root directory (default: DATA_DIR/fastdl-won/dl)')
    parser.add_argument('--bind', default='0.0.0.0', help='Bind IP address (default: 0.0.0.0)')
    parser.add_argument('--port', type=int, default=None, help='TCP port (default: PORT from .env or 27980)')
    parser.add_argument('--log-file', default=None, help='Compact FastDL client access log path')
    parser.add_argument('--max-conn', type=int, default=8, help='Max concurrent connections per IP (default: 8)')
    parser.add_argument('--max-workers', type=int, default=DEFAULT_MAX_WORKERS,
                        help=f'Max total concurrent connections / worker threads (default: {DEFAULT_MAX_WORKERS})')
    parser.add_argument('--req-rate', type=float, default=50.0, help='Max requests/sec per IP (default: 50)')
    parser.add_argument('--req-burst', type=float, default=200.0, help='Request burst per IP (default: 200)')
    parser.add_argument('--rate-limit', type=int, default=2 * 1024 * 1024,
                        help='Max bytes/sec per connection (default: 2097152, 0 = unlimited)')
    parser.add_argument('--tls-cert', default=None, help='PEM certificate chain for HTTPS')
    parser.add_argument('--tls-key', default=None, help='PEM private key for HTTPS')
    parser.add_argument('--quiet', action='store_true', help='Do not log rejected requests to stderr')
    args = parser.parse_args(argv)

    env_path = args.env_file if args.env_file is not None else os.path.join(SERVER_ROOT, '.env')
    env = mkfastdl.load_dotenv(env_path)

    data_default = os.path.abspath(os.path.join(SERVER_ROOT, '..', 'config'))
    data_dir = os.path.abspath(env.get('FASTDL_DATA') or env.get('DATA_DIR') or data_default)
    work_dir = os.path.join(data_dir, env.get('FASTDL_DIR') or 'fastdl-won')

    webroot = os.path.abspath(args.root or env.get('FASTDL_OUT') or os.path.join(work_dir, 'dl'))
    log_file = args.log_file if args.log_file is not None else os.path.join(work_dir, 'logs', 'access.log')
    port = args.port if args.port is not None else int(env.get('PORT') or 27980)

    tls_cert, tls_key = args.tls_cert, args.tls_key
    if not tls_cert and not tls_key and env.get('TLS_DIR'):
        cand_cert = os.path.join(env['TLS_DIR'], 'fullchain.pem')
        cand_key = os.path.join(env['TLS_DIR'], 'privkey.pem')
        if os.path.isfile(cand_cert) and os.path.isfile(cand_key):
            tls_cert, tls_key = cand_cert, cand_key
            if args.port is None and env.get('TLS_PORT'):
                port = int(env['TLS_PORT'])

    if not os.path.isdir(webroot):
        sys.exit(f'web root not found: {webroot} (run mkfastdl build first)')

    httpd = FastDLHTTPServer(
        (args.bind, port),
        webroot=webroot,
        log_file=log_file,
        quiet=args.quiet,
        max_conn=args.max_conn,
        max_workers=args.max_workers,
        req_rate=args.req_rate,
        req_burst=args.req_burst,
        rate_limit_bps=args.rate_limit,
        tls_cert=tls_cert,
        tls_key=tls_key,
    )

    stopping = threading.Event()

    def _shutdown(_signum, _frame):
        if stopping.is_set():
            return
        stopping.set()
        httpd._stop_event.set()
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _shutdown)
    if hasattr(signal, 'SIGTERM'):
        signal.signal(signal.SIGTERM, _shutdown)
    if hasattr(signal, 'SIGBREAK'):
        signal.signal(signal.SIGBREAK, _shutdown)

    scheme = 'https' if (tls_cert and tls_key) else 'http'
    print(f'FastDL-WON HTTP server listening on {scheme}://{args.bind}:{port} (root: {httpd.webroot_real})', flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == '__main__':
    main()
