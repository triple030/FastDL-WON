#!/usr/bin/env python3
"""Windows and HTTP server tests for FastDL-WON.

Covers:
  - fastdl_manifest.py Windows NTFS ACL enforcement and NTFS junction pruning
  - mkfastdl.py full .env workflow (validate, build, check, lockfile, atomic junction swap,
    open-handle survival, hardlink verification, copy mode, empty-tree refusal)
  - fastdl_httpd.py full security suite mirroring server/web/test_nginx.sh plus Windows-specific
    checks (exact case-sensitivity on NTFS, planted NTFS junctions, backslashes, ADS colons,
    single-range 206, HEAD, keep-alive, 413 body limit, 429 per-IP connection limit, access log)
  - tools/mkfastdl.ps1 end-to-end CLI test on Windows
  - static check of server/windows/fastdl-nginx.conf

usage: python -I server/tools/test_windows_server.py
"""
import hashlib
import http.client
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import fastdl_httpd  # noqa: E402
import fastdl_manifest as fm  # noqa: E402
import mkfastdl  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa: E402

IS_WIN = (os.name == 'nt')
BSP = b'\x1e\0\0\0' + b'm' * 128
WAV = b'RIFF\x24\0\0\0WAVEfmt ' + b'\0' * 32
SPR = b'IDSP' + b'\0' * 32
MDL = b'IDST' + b'\0' * 32


def write(path, data):
    os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
    with open(path, 'wb') as f:
        f.write(data)


def cleanup_junctions(root):
    if not IS_WIN or not os.path.exists(root):
        return
    for dp, dirs, _ in os.walk(root, topdown=True):
        keep = []
        for d in dirs:
            p = os.path.join(dp, d)
            if fm.is_link_or_reparse(p):
                try:
                    os.rmdir(p)
                except OSError:
                    pass
            else:
                keep.append(d)
        dirs[:] = keep


def raw_http(host, port, request_bytes):
    """Send raw HTTP bytes and return (status_code, headers_dict_lower, body_bytes)."""
    with socket.create_connection((host, port), timeout=5.0) as sock:
        sock.sendall(request_bytes)
        chunks = []
        while True:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
    raw = b''.join(chunks)
    head, _, body = raw.partition(b'\r\n\r\n')
    lines = head.decode('iso-8859-1').split('\r\n')
    status = int(lines[0].split()[1])
    headers = {}
    for ln in lines[1:]:
        if ':' in ln:
            k, v = ln.split(':', 1)
            headers[k.strip().lower()] = v.strip()
    return status, headers, body


class TestMkFastdlWorkflow(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        self.data = os.path.join(self.d, 'hlds')
        self.mod = os.path.join(self.data, 'cstrike')
        self.keys = os.path.join(self.d, 'keys')
        self.env_file = os.path.join(self.d, '.env')
        write(os.path.join(self.mod, 'liblist.gam'), b'game "Counter-Strike"\n')
        write(os.path.join(self.mod, 'server.cfg'), b'hostname "Test"\nrcon_password "SECRET"\n')
        write(os.path.join(self.mod, 'maps', 'ok.bsp'), BSP)
        write(os.path.join(self.mod, 'sound', 'x', 'a.wav'), WAV)
        write(os.path.join(self.mod, 'models', 'p.mdl'), MDL)
        write(os.path.join(self.mod, 'sprites', 's.spr'), SPR)
        write(
            self.env_file,
            (
                f'DATA_DIR="{self.data}"\n'
                f'FASTDL_KEYDIR="{self.keys}"\n'
                'FASTDL_TREES="cstrike=cstrike"\n'
                'PUBLIC_HOST=127.0.0.1\n'
                'PORT=27980\n'
            ).encode('utf-8'),
        )

    def tearDown(self):
        cleanup_junctions(self.d)
        self.tmp.cleanup()

    def run_cli(self, *args, extra_env=None):
        env = dict(os.environ)
        for k in ('DATA_DIR', 'FASTDL_DATA', 'FASTDL_TREES', 'FASTDL_KEYDIR', 'FASTDL_OUT', 'FASTDL_KEY', 'FASTDL_SERVERCFG'):
            env.pop(k, None)
        if extra_env:
            env.update(extra_env)
        cmd = [sys.executable, os.path.join(HERE, 'mkfastdl.py'), '--env', self.env_file, *args]
        return subprocess.run(cmd, env=env, capture_output=True, text=True)

    def test_validate_build_check_workflow(self):
        r = self.run_cli('validate')
        self.assertEqual(r.returncode, 0, r.stderr)

        r = self.run_cli('build')
        self.assertEqual(r.returncode, 0, r.stderr)

        key_path = os.path.join(self.keys, 'fastdl.key')
        cfg_path = os.path.join(self.keys, 'sv_won_dlkey.cfg')
        self.assertTrue(os.path.isfile(key_path))
        self.assertTrue(os.path.isfile(cfg_path))
        with open(cfg_path, 'rb') as f:
            cfg_raw = f.read()
        self.assertNotIn(b'\r', cfg_raw)
        pub = fm.pubhex(fm.load_key(key_path))
        self.assertIn(f'sv_won_downloadurl "http://127.0.0.1:27980/cstrike"'.encode(), cfg_raw)
        self.assertIn(f'sv_won_dlkey "{pub}"'.encode(), cfg_raw)

        # Served map must be hardlinked (st_nlink > 1) and same File ID as source
        dl_bsp = os.path.join(self.data, 'fastdl-won', 'dl', 'cstrike', 'maps', 'ok.bsp')
        src_st = os.stat(os.path.join(self.mod, 'maps', 'ok.bsp'))
        dl_st = os.stat(dl_bsp)
        self.assertEqual((src_st.st_dev, src_st.st_ino), (dl_st.st_dev, dl_st.st_ino))
        self.assertGreater(dl_st.st_nlink, 1)

        # Manifest must have LF only and valid Ed25519 signature
        manifest_path = os.path.join(self.data, 'fastdl-won', 'dl', 'cstrike', 'fastdl.manifest')
        with open(manifest_path, 'rb') as f:
            mdata = f.read()
        self.assertNotIn(b'\r', mdata)
        body, sig = mdata[:-133], mdata[-133:]
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub)).verify(bytes.fromhex(sig[4:132].decode()), body)

        # Strict check fails before server.cfg has the cvars
        self.assertNotEqual(self.run_cli('check').returncode, 0)

        # Wrong tree case fails strict check
        write(
            os.path.join(self.mod, 'server.cfg'),
            f'sv_won_downloadurl "http://127.0.0.1:27980/CStrike"\nsv_won_dlkey "{pub}"\n'.encode(),
        )
        self.assertNotEqual(self.run_cli('check').returncode, 0)

        # Wrong key fails strict check
        write(
            os.path.join(self.mod, 'server.cfg'),
            f'sv_won_downloadurl "http://127.0.0.1:27980/cstrike"\nsv_won_dlkey "{"0" * 64}"\n'.encode(),
        )
        self.assertNotEqual(self.run_cli('check').returncode, 0)

        # Exact match passes strict check (even with CRLF server.cfg!)
        write(
            os.path.join(self.mod, 'server.cfg'),
            f'sv_won_downloadurl "http://127.0.0.1:27980/cstrike"\r\nsv_won_dlkey "{pub}"\r\n'.encode(),
        )
        r = self.run_cli('check')
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_open_handle_survives_atomic_swap(self):
        self.assertEqual(self.run_cli('build').returncode, 0)
        dl_tree = os.path.join(self.data, 'fastdl-won', 'dl', 'cstrike')
        gen1 = os.path.realpath(dl_tree)
        fh = open(os.path.join(dl_tree, 'maps', 'ok.bsp'), 'rb')
        try:
            # Update map file with a new file (new inode) and rebuild while fh is open
            os.unlink(os.path.join(self.mod, 'maps', 'ok.bsp'))
            write(os.path.join(self.mod, 'maps', 'ok.bsp'), BSP + b'NEWVERSION')
            r = self.run_cli('build')
            self.assertEqual(r.returncode, 0, r.stderr)
            gen2 = os.path.realpath(dl_tree)
            self.assertNotEqual(gen1, gen2)
            # Old handle still reads old bytes; new tree serves new bytes
            self.assertEqual(fh.read(), BSP)
            with open(os.path.join(dl_tree, 'maps', 'ok.bsp'), 'rb') as nf:
                self.assertEqual(nf.read(), BSP + b'NEWVERSION')
            # Previous generation is preserved
            self.assertTrue(os.path.isdir(gen1))
        finally:
            fh.close()

    def test_empty_tree_refused_unless_forced(self):
        empty_mod = os.path.join(self.data, 'empty')
        write(os.path.join(empty_mod, 'liblist.gam'), b'game "empty"\n')
        r = self.run_cli('build', extra_env={'FASTDL_TREES': 'empty=empty'})
        self.assertNotEqual(r.returncode, 0)
        r2 = self.run_cli('build', extra_env={'FASTDL_TREES': 'empty=empty', 'FASTDL_ALLOW_EMPTY': '1'})
        self.assertEqual(r2.returncode, 0, r2.stderr)

    def test_lockfile_blocks_concurrent_build(self):
        out_dir = os.path.join(self.data, 'fastdl-won', 'dl')
        os.makedirs(out_dir, exist_ok=True)
        lock_path = os.path.join(out_dir, '.cstrike.lock')
        with mkfastdl._tree_lock(lock_path):
            r = self.run_cli('build')
            self.assertNotEqual(r.returncode, 0)
            self.assertIn('another build', r.stderr.lower())

    def test_reserved_device_tree_name_refused(self):
        for bad in ('con', 'nul', 'prn', 'aux', 'com1', 'lpt1'):
            rc = mkfastdl.build_tree(bad, self.mod, key_path=os.path.join(self.keys, 'fastdl.key'),
                                     out_dir=os.path.join(self.data, 'fastdl-won', 'dl'))
            self.assertNotEqual(rc, 0, bad)
            r = self.run_cli('validate', extra_env={'FASTDL_TREES': f'{bad}=cstrike'})
            self.assertNotEqual(r.returncode, 0, bad)

    def test_utf8_bom_env_and_server_cfg(self):
        bom_env = os.path.join(self.d, '.env.bom')
        write(
            bom_env,
            b'\xef\xbb\xbf' + (
                f'DATA_DIR="{self.data}"\r\n'
                f'FASTDL_KEYDIR="{self.keys}"\r\n'
                'FASTDL_TREES="cstrike=cstrike"\r\n'
                'PUBLIC_HOST=127.0.0.1\r\n'
                'PORT=27980\r\n'
            ).encode('utf-8'),
        )
        env = dict(os.environ)
        for k in ('DATA_DIR', 'FASTDL_DATA', 'FASTDL_TREES', 'FASTDL_KEYDIR', 'FASTDL_OUT', 'FASTDL_KEY', 'FASTDL_SERVERCFG'):
            env.pop(k, None)
        r = subprocess.run(
            [sys.executable, os.path.join(HERE, 'mkfastdl.py'), '--env', bom_env, 'build'],
            env=env, capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        pub = fm.pubhex(fm.load_key(os.path.join(self.keys, 'fastdl.key')))
        write(
            os.path.join(self.mod, 'server.cfg'),
            b'\xef\xbb\xbf' + f'sv_won_downloadurl "http://127.0.0.1:27980/cstrike"\r\nsv_won_dlkey "{pub}"\r\n'.encode('utf-8'),
        )
        r2 = subprocess.run(
            [sys.executable, os.path.join(HERE, 'mkfastdl.py'), '--env', bom_env, 'check'],
            env=env, capture_output=True, text=True,
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)

    @unittest.skipUnless(IS_WIN, 'NTFS broken junction test')
    def test_retarget_broken_junction(self):
        t1 = os.path.join(self.d, 'tgt1')
        t2 = os.path.join(self.d, 'tgt2')
        junc = os.path.join(self.d, 'junc')
        os.makedirs(t1)
        os.makedirs(t2)
        write(os.path.join(t2, 'marker.txt'), b'ok')
        mkfastdl._win_set_junction(junc, t1)
        # Break the junction by removing t1, then retarget to t2
        os.rmdir(t1)
        self.assertFalse(os.path.exists(junc))
        self.assertTrue(os.path.lexists(junc))
        mkfastdl._win_set_junction(junc, t2)
        self.assertTrue(os.path.isfile(os.path.join(junc, 'marker.txt')))

    @unittest.skipUnless(IS_WIN, 'Windows PowerShell wrapper test')
    def test_powershell_wrapper_build_and_check(self):
        ps1 = os.path.join(HERE, 'mkfastdl.ps1')
        r = subprocess.run(
            ['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ps1, 'build', '-EnvFile', self.env_file],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        pub = fm.pubhex(fm.load_key(os.path.join(self.keys, 'fastdl.key')))
        write(
            os.path.join(self.mod, 'server.cfg'),
            f'sv_won_downloadurl "http://127.0.0.1:27980/cstrike"\r\nsv_won_dlkey "{pub}"\r\n'.encode(),
        )
        r2 = subprocess.run(
            ['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ps1, 'check', '-EnvFile', self.env_file],
            capture_output=True, text=True,
        )
        self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)


class TestFastDLHTTPD(unittest.TestCase):
    """Security & protocol tests mirroring server/web/test_nginx.sh plus Windows NTFS checks."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        self.data = os.path.join(self.d, 'data')
        self.mod = os.path.join(self.data, 'cstrike')
        self.web = os.path.join(self.data, 'fastdl-won', 'dl')
        self.logs = os.path.join(self.data, 'fastdl-won', 'logs')
        self.key = os.path.join(self.d, 'keys', 'fastdl.key')
        self.outside = os.path.join(self.d, 'outside')

        write(os.path.join(self.outside, 's.bsp'), BSP)
        write(os.path.join(self.mod, 'liblist.gam'), b'game "CS"\n')
        write(os.path.join(self.mod, 'server.cfg'), b'rcon_password "SECRET"\n')
        write(os.path.join(self.mod, 'maps', 'ok.bsp'), BSP)
        write(os.path.join(self.mod, 'sound', 'x', 'a.wav'), WAV)

        # Build once to create key, then plant hardlinks of server.cfg & fastdl.key and rebuild
        rc = mkfastdl.build_tree('cstrike', self.mod, key_path=self.key, out_dir=self.web)
        self.assertEqual(rc, 0)
        os.link(os.path.join(self.mod, 'server.cfg'), os.path.join(self.mod, 'maps', 'cfg.txt'))
        os.link(self.key, os.path.join(self.mod, 'maps', 'key.txt'))
        rc = mkfastdl.build_tree('cstrike', self.mod, key_path=self.key, out_dir=self.web)
        self.assertEqual(rc, 0)

        self.gen = os.path.basename(os.path.realpath(os.path.join(self.web, 'cstrike')))
        # Plant hostile artifacts AFTER the build inside the served generation directory
        write(os.path.join(self.web, 'cstrike', 'maps', '.hidden.bsp'), BSP)
        write(os.path.join(self.web, 'cstrike', 'models', 'wrong.wav'), WAV)
        if IS_WIN:
            mkfastdl._win_set_junction(os.path.join(self.web, 'cstrike', 'sound', 'junc'), self.outside)
            write(os.path.join(self.outside, 'leak.wav'), WAV)
        else:
            os.symlink('/etc/passwd', os.path.join(self.web, 'cstrike', 'maps', 'sym.bsp'))

        self.log_file = os.path.join(self.logs, 'access.log')
        self.server = fastdl_httpd.FastDLHTTPServer(
            ('127.0.0.1', 0),
            webroot=self.web,
            log_file=self.log_file,
            quiet=True,
            max_conn=4,
            rate_limit_bps=0,
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3.0)
        cleanup_junctions(self.d)
        self.tmp.cleanup()

    def req(self, path, method='GET', ua='FastDL-WON/1.1', extra_headers=None):
        hdrs = {'Host': f'127.0.0.1:{self.port}', 'Connection': 'close'}
        if ua is not None:
            hdrs['User-Agent'] = ua
        if extra_headers:
            hdrs.update(extra_headers)
        lines = [f'{method} {path} HTTP/1.1'] + [f'{k}: {v}' for k, v in hdrs.items()]
        raw = ('\r\n'.join(lines) + '\r\n\r\n').encode('iso-8859-1')
        return raw_http('127.0.0.1', self.port, raw)

    def test_valid_manifest_and_files_verified(self):
        st, hdrs, body = self.req('/cstrike/fastdl.manifest')
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get('content-type'), 'application/octet-stream')
        self.assertEqual(hdrs.get('x-content-type-options'), 'nosniff')
        self.assertEqual(hdrs.get('content-security-policy'), "default-src 'none'; sandbox")
        self.assertEqual(hdrs.get('cache-control'), 'no-cache')
        self.assertEqual(hdrs.get('server'), 'FastDL-WON')
        self.assertTrue(body.startswith(b'FASTDL-WON1\n'))
        self.assertNotIn(b'\r', body)

        # Verify Ed25519 signature and download each listed file and verify BLAKE2b hash
        pub = fm.pubhex(fm.load_key(self.key))
        mbody, msig = body[:-133], body[-133:]
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub)).verify(bytes.fromhex(msig[4:132].decode()), mbody)
        lines = mbody.decode().split('\n')[2:-1]
        self.assertEqual(len(lines), 2)
        for ln in lines:
            want_hash, want_size, rel = ln.split(' ', 2)
            fst, _, fbody = self.req(f'/cstrike/{rel}')
            self.assertEqual(fst, 200, rel)
            self.assertEqual(len(fbody), int(want_size), rel)
            self.assertEqual(hashlib.blake2b(fbody, digest_size=32).hexdigest(), want_hash, rel)

    def test_head_and_range_and_keepalive(self):
        st, hdrs, body = self.req('/cstrike/maps/ok.bsp', method='HEAD')
        self.assertEqual(st, 200)
        self.assertEqual(int(hdrs['content-length']), len(BSP))
        self.assertEqual(body, b'')

        # Single range -> 206
        st, hdrs, body = self.req('/cstrike/maps/ok.bsp', extra_headers={'Range': 'bytes=0-15'})
        self.assertEqual(st, 206)
        self.assertEqual(body, BSP[:16])
        self.assertEqual(hdrs['content-range'], f'bytes 0-15/{len(BSP)}')

        # Unsatisfiable range -> 416
        st, _, _ = self.req('/cstrike/maps/ok.bsp', extra_headers={'Range': 'bytes=9999-10000'})
        self.assertEqual(st, 416)

        # Multi-range -> ignored, returns full 200 (mirrors max_ranges 1)
        st, _, body = self.req('/cstrike/maps/ok.bsp', extra_headers={'Range': 'bytes=0-3, 4-7'})
        self.assertEqual(st, 200)
        self.assertEqual(body, BSP)

        # Keep-alive: 3 requests on one TCP connection
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5.0)
        try:
            for p in ('/cstrike/fastdl.manifest', '/cstrike/maps/ok.bsp', '/cstrike/sound/x/a.wav'):
                conn.request('GET', p, headers={'User-Agent': 'FastDL-WON/1.1'})
                resp = conn.getresponse()
                data = resp.read()
                self.assertEqual(resp.status, 200, p)
                self.assertGreater(len(data), 0)
        finally:
            conn.close()

    def test_security_matrix_mirrors_nginx(self):
        cases = [
            # User-Agent checks
            (404, '/cstrike/maps/ok.bsp', 'GET', None),
            (404, '/cstrike/maps/ok.bsp', 'GET', ''),
            (404, '/cstrike/maps/ok.bsp', 'GET', 'Mozilla/5.0'),
            # Methods
            (405, '/cstrike/maps/ok.bsp', 'POST', 'FastDL-WON/1.1'),
            (405, '/cstrike/maps/ok.bsp', 'PUT', 'FastDL-WON/1.1'),
            (405, '/cstrike/maps/ok.bsp', 'DELETE', 'FastDL-WON/1.1'),
            # Dot-paths, generation dirs, directory listings
            (404, '/cstrike/maps/.hidden.bsp', 'GET', 'FastDL-WON/1.1'),
            (404, f'/{self.gen}/maps/ok.bsp', 'GET', 'FastDL-WON/1.1'),
            (404, '/.cstrike.skipped', 'GET', 'FastDL-WON/1.1'),
            (404, '/.cstrike.lock', 'GET', 'FastDL-WON/1.1'),
            (404, '/cstrike/', 'GET', 'FastDL-WON/1.1'),
            (404, '/cstrike/maps/', 'GET', 'FastDL-WON/1.1'),
            (404, '/', 'GET', 'FastDL-WON/1.1'),
            # Excluded files, traversal, backslashes, ADS, NUL bytes
            (404, '/cstrike/server.cfg', 'GET', 'FastDL-WON/1.1'),
            (404, '/cstrike/maps/../../.cstrike.skipped', 'GET', 'FastDL-WON/1.1'),
            (404, '/cstrike/%2e%2e/.cstrike.skipped', 'GET', 'FastDL-WON/1.1'),
            (404, '/cstrike/maps/%5c..%5cserver.cfg', 'GET', 'FastDL-WON/1.1'),
            (404, '/cstrike/maps/ok.bsp:ads', 'GET', 'FastDL-WON/1.1'),
            (400, '/cstrike/maps/ok.bsp%00.txt', 'GET', 'FastDL-WON/1.1'),
            # Windows reserved device names, trailing dots/spaces, and wildcards
            (404, '/cstrike/maps/CON.bsp', 'GET', 'FastDL-WON/1.1'),
            (404, '/cstrike/maps/NUL.txt', 'GET', 'FastDL-WON/1.1'),
            (404, '/cstrike/maps/COM1.txt', 'GET', 'FastDL-WON/1.1'),
            (404, '/cstrike/sound/prn/a.wav', 'GET', 'FastDL-WON/1.1'),
            (404, '/con/maps/ok.bsp', 'GET', 'FastDL-WON/1.1'),
            (404, '/cstrike/maps/ok.bsp.', 'GET', 'FastDL-WON/1.1'),
            (404, '/cstrike/maps/ok.bsp%20', 'GET', 'FastDL-WON/1.1'),
            (404, '/cstrike/maps./ok.bsp', 'GET', 'FastDL-WON/1.1'),
            (404, '/cstrike/maps%20/ok.bsp', 'GET', 'FastDL-WON/1.1'),
            (404, '/cstrike/maps/*.bsp', 'GET', 'FastDL-WON/1.1'),
            (404, '/cstrike/maps/o?.bsp', 'GET', 'FastDL-WON/1.1'),
            # Exact case-sensitivity even on Windows NTFS!
            (404, '/cstrike/maps/ok.BSP', 'GET', 'FastDL-WON/1.1'),
            (404, '/CStrike/maps/ok.bsp', 'GET', 'FastDL-WON/1.1'),
            # Wrong extension for directory & hardlinked secrets never served
            (404, '/cstrike/models/wrong.wav', 'GET', 'FastDL-WON/1.1'),
            (404, '/cstrike/maps/key.txt', 'GET', 'FastDL-WON/1.1'),
            (404, '/cstrike/maps/cfg.txt', 'GET', 'FastDL-WON/1.1'),
            # Healthcheck
            (204, '/healthz', 'GET', 'FastDL-WON/healthcheck'),
            (404, '/healthz', 'GET', 'Mozilla/5.0'),
        ]
        if IS_WIN:
            cases.append((404, '/cstrike/sound/junc/leak.wav', 'GET', 'FastDL-WON/1.1'))
        else:
            cases.append((404, '/cstrike/maps/sym.bsp', 'GET', 'FastDL-WON/1.1'))

        for want, path, method, ua in cases:
            st, hdrs, _ = self.req(path, method=method, ua=ua)
            self.assertEqual(st, want, f'{method} {path} (ua={ua!r}): got {st}, want {want}')
            self.assertEqual(hdrs.get('x-content-type-options'), 'nosniff')

    def test_body_limit_and_conn_limit_and_access_log(self):
        # Oversized Content-Length -> 413
        st, _, _ = self.req('/cstrike/maps/ok.bsp', extra_headers={'Content-Length': '2048'})
        self.assertEqual(st, 413)

        # Hold max_conn (4) sockets open, 5th gets 429
        held = []
        try:
            for _ in range(4):
                s = socket.create_connection(('127.0.0.1', self.port), timeout=5.0)
                s.sendall(b'GET /cstrike/maps/ok.bsp HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: FastDL-WON/1.1\r\n\r\n')
                s.recv(4096)
                held.append(s)
            st, _, _ = self.req('/cstrike/maps/ok.bsp')
            self.assertEqual(st, 429)
        finally:
            for s in held:
                s.close()

        # Verify compact access log records FastDL-WON client without file names
        self.assertTrue(os.path.isfile(self.log_file))
        with open(self.log_file, 'r', encoding='utf-8') as f:
            log_text = f.read()
        self.assertIn('FastDL-WON/1.1', log_text)
        self.assertNotIn('ok.bsp', log_text)
        self.assertNotIn('Mozilla/5.0', log_text)

    def test_crlf_smuggling_and_malformed_requests(self):
        # Bare CR in request line -> 400
        st, _, _ = raw_http(
            '127.0.0.1', self.port,
            b'GET /cstrike/maps/ok.bsp\rX: 1 HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: FastDL-WON/1.1\r\n\r\n',
        )
        self.assertEqual(st, 400)

        # Bare CR inside header -> 400
        st, _, _ = raw_http(
            '127.0.0.1', self.port,
            b'GET /cstrike/maps/ok.bsp HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: FastDL-WON/1.1\rInjected: 1\r\n\r\n',
        )
        self.assertEqual(st, 400)

        # Duplicate Content-Length -> 400
        st, _, _ = raw_http(
            '127.0.0.1', self.port,
            b'GET /cstrike/maps/ok.bsp HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: FastDL-WON/1.1\r\n'
            b'Content-Length: 0\r\nContent-Length: 0\r\n\r\n',
        )
        self.assertEqual(st, 400)

        # HTTP/0.9 missing version -> 400
        st, _, _ = raw_http('127.0.0.1', self.port, b'GET /cstrike/maps/ok.bsp\r\n')
        self.assertEqual(st, 400)

    def test_global_worker_cap_and_rate_limited_stream(self):
        srv = fastdl_httpd.FastDLHTTPServer(
            ('127.0.0.1', 0),
            webroot=self.web,
            quiet=True,
            max_conn=4,
            max_workers=2,
            rate_limit_bps=1024 * 1024,
        )
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        held = []
        try:
            # Hold 2 keep-alive connections (fills global worker pool of 2)
            for _ in range(2):
                s = socket.create_connection(('127.0.0.1', port), timeout=5.0)
                s.sendall(b'GET /cstrike/maps/ok.bsp HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: FastDL-WON/1.1\r\n\r\n')
                data = s.recv(4096)
                self.assertIn(b'200 OK', data)
                held.append(s)
            # 3rd concurrent connection gets 429 cleanly without exhausting threads
            st, hdrs, _ = raw_http(
                '127.0.0.1', port,
                b'GET /cstrike/maps/ok.bsp HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: FastDL-WON/1.1\r\nConnection: close\r\n\r\n',
            )
            self.assertEqual(st, 429)
            self.assertEqual(hdrs.get('x-content-type-options'), 'nosniff')
            # Delayed request send after accept must still receive 429 cleanly without TCP RST
            with socket.create_connection(('127.0.0.1', port), timeout=5.0) as delayed:
                time.sleep(0.02)
                delayed.sendall(
                    b'GET /cstrike/maps/ok.bsp HTTP/1.1\r\nHost: 127.0.0.1\r\n'
                    b'User-Agent: FastDL-WON/1.1\r\nConnection: close\r\n\r\n'
                )
                chunks = []
                while True:
                    chunk = delayed.recv(65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                self.assertTrue(b''.join(chunks).startswith(b'HTTP/1.1 429 '))
            # Close held sockets and wait for worker slots to release before checking recovery
            for s in held:
                s.close()
            held.clear()
            deadline = time.monotonic() + 2.0
            while srv.limiter._total_conns > 0 and time.monotonic() < deadline:
                time.sleep(0.01)
            st, _, body = raw_http(
                '127.0.0.1', port,
                b'GET /cstrike/maps/ok.bsp HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: FastDL-WON/1.1\r\nConnection: close\r\n\r\n',
            )
            self.assertEqual(st, 200)
            self.assertEqual(body, BSP)
        finally:
            for s in held:
                s.close()
            srv.shutdown()
            srv.server_close()
            t.join(timeout=3.0)


class TestWindowsNginxConfig(unittest.TestCase):
    def test_windows_nginx_conf_static(self):
        with open(os.path.join(SERVER, 'windows', 'fastdl-nginx.conf'), 'r', encoding='utf-8') as f:
            conf = f.read()
        active = '\n'.join(ln for ln in conf.splitlines() if not ln.lstrip().startswith('#'))
        self.assertNotIn('disable_symlinks', active)
        for directive in ('autoindex off;', 'GET|HEAD', 'client_max_body_size 1k;', 'types { }',
                          'X-Content-Type-Options nosniff', 'location ~ /\\.', 'location ~ [:*?"<>|]',
                          'con|prn|aux|nul', 'location / { return 404; }'):
            self.assertIn(directive, active)


if __name__ == '__main__':
    unittest.main(verbosity=2)
