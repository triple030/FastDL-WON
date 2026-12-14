#!/usr/bin/env python3
"""Tests for the server tools: fastdl_manifest.py rules and build, mkfastdl.sh against a hostile
mod folder, and static checks of the compose and nginx files.  usage: python3 -I tools/test_fastdl_manifest.py"""
import hashlib, os, stat, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import fastdl_manifest as fm  # noqa: E402
import mkfastdl  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa: E402

IS_WIN = (os.name == 'nt')


def _grant_everyone_read(path):
    """Windows test helper: grant Everyone (S-1-1-0) read access to simulate mode 0644."""
    r = subprocess.run(['icacls', path, '/grant', '*S-1-1-0:(R)'], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f'icacls failed: {r.stdout} {r.stderr}')


def _try_symlink(src, dst, target_is_directory=False):
    """Create a symlink if permitted; on unprivileged Windows, create an NTFS junction for dirs."""
    try:
        os.symlink(src, dst, target_is_directory=target_is_directory)
        return True
    except OSError:
        if IS_WIN and target_is_directory:
            mkfastdl._win_set_junction(dst, src)
            return True
        return False


def write(path, data=b'x', mode=None):
    os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
    with open(path, 'wb') as f:
        f.write(data)
    if mode is not None:
        os.chmod(path, mode)


def parse(manifest_path, key):
    """verify like the client and return [(hash, size, path)]"""
    with open(manifest_path, 'rb') as f:
        data = f.read()
    body, sigline = data[:-133], data[-133:]
    assert b'\r' not in data, 'manifest must use LF line endings only'
    assert sigline.startswith(b'sig ') and sigline.endswith(b'\n')
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(fm.pubhex(key))).verify(bytes.fromhex(sigline[4:132].decode()), body)
    lines = body.decode().split('\n')
    assert lines[0] == 'FASTDL-WON1' and lines[1].startswith('tree ') and lines[-1] == ''
    return [(h, int(s), p) for h, s, p in (ln.split(' ', 2) for ln in lines[2:-1])]


BSP = b'\x1e\0\0\0' + b'm' * 60


class Rules(unittest.TestCase):
    def test_limit_for_refuses(self):
        for p in ['autoexec.cfg', 'maps/x.cfg', 'liblist.gam', 'cl_dlls/client.dll', 'dlls/mp.dll', 'fastdl.asi',
                  'addons/x.wav', 'maps/../x.bsp', '../x.wad', '/x.wad', 'C:x.wad', 'maps/x.bsp:ads', 'maps/con.bsp',
                  'maps/COM1.bsp', 'maps/lpt0.x.bsp', 'aux/x.wav', 'maps/a b.bsp', 'maps/LONGNA~1.BSP', 'maps/.x.bsp',
                  'maps/x.bsp.', 'maps/x.bsp ', 'maps//x.bsp', 'maps/sub/x.bsp', 'x.bsp', 'models/x.wav', 'sound/x.txt',
                  'maps/x', '', '!MD5' + '0' * 32, 'maps/ä.bsp', 'maps/x\\y.bsp', 'maps/x\n.bsp', 'maps/x%41.bsp',
                  'a/b/c/d/e/f/g/h/i.wav', 'maps/' + 'a' * 192 + '.bsp', 'fastdl.manifest', 'maps/x.key', 'keys/fastdl.key']:
            self.assertIsNone(fm.limit_for(p), p)

    def test_limit_for_allows(self):
        for p, lim in [('maps/de_dust.bsp', 64 << 20), ('MAPS/DE_DUST.BSP', 64 << 20), ('x.wad', 64 << 20),
                       ('maps/x.txt', 256 << 10), ('sound/a/b/c/d/e/f/g.wav', 16 << 20), ('models/p/a/a.bmp', 4 << 20),
                       ('gfx/env/a.tga', 16 << 20), ('overviews/a.txt', 256 << 10), ('maps/' + 'a' * 191 + '.bsp', 64 << 20)]:
            self.assertEqual(fm.limit_for(p), lim, p)

    def test_tree_name_newline_refused(self):
        # TREE uses \Z instead of '$', so a trailing newline is rejected
        self.assertIsNone(fm.TREE.match('a\n'))

    def test_tree_names(self):
        for t in ['', '.x', 'a/b', 'a b', 'a' * 33, '..', '-x/']:
            self.assertIsNone(fm.TREE.match(t), repr(t))
        for t in ['-', 'cstrike', 'cs_1.5', 'a~b', 'a' * 32]:
            self.assertIsNotNone(fm.TREE.match(t), t)


class Build(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        self.key = os.path.join(self.d, 'keys', 'fastdl.key')
        with open(os.devnull, 'w') as null:
            old, sys.stdout = sys.stdout, null
            try:
                fm.keygen(self.key)
            finally:
                sys.stdout = old
        self.k = fm.load_key(self.key)
        self.root = os.path.join(self.d, 'tree')
        os.makedirs(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def build(self, prune=True, tree='t'):
        with open(os.devnull, 'w', errors='backslashreplace') as null:     # like sys.stderr
            old = sys.stdout, sys.stderr
            sys.stdout = sys.stderr = null
            try:
                fm.build(self.root, self.key, tree, prune=prune)
            finally:
                sys.stdout, sys.stderr = old
        return parse(os.path.join(self.root, 'fastdl.manifest'), self.k)

    def test_keygen(self):
        if not IS_WIN:
            self.assertEqual(stat.S_IMODE(os.stat(self.key).st_mode), 0o600)
        else:
            fm._win_check_key_acl(self.key)
        with self.assertRaises(SystemExit):
            fm.keygen(self.key)          # never overwrites a key

    def test_hostile_tree(self):
        r = self.root
        outside = os.path.join(self.d, 'outside.bsp')
        write(outside, BSP)
        write(f'{r}/maps/ok.bsp', BSP)
        if not IS_WIN:
            write(f'{r}/maps/A.BSP', BSP)
        write(f'{r}/maps/a.bsp', BSP + b'2')                  # case collision: lowercase kept
        write(f'{r}/maps/empty.bsp', b'')
        write(f'{r}/maps/x.cfg', b'rcon_password x')
        write(f'{r}/maps/a b.bsp', BSP)
        if not IS_WIN:
            write(f'{r}/maps/n\nl.bsp', BSP)
        write(f'{r}/sound/x.txt', b'x')
        write(f'{r}/cl_dlls/client.wav', b'RIFF')
        _try_symlink(outside, f'{r}/maps/link.bsp', target_is_directory=False)  # symlinked file
        _try_symlink(self.d, f'{r}/sound/up', target_is_directory=True)         # symlinked/junction dir pointing above tree
        if not IS_WIN:
            os.mkfifo(f'{r}/maps/fifo.bsp')
        with open(f'{r}/maps/big.bsp', 'wb') as f:             # sparse, one byte over the limit
            f.truncate(64 * 1024 * 1024 + 1)
        if not IS_WIN:
            fb = os.fsencode(r) + b'/maps/\xff\xfe.bsp'
            with open(fb, 'wb') as f:
                f.write(BSP)
        entries = self.build()
        self.assertEqual([p for _, _, p in entries], ['maps/a.bsp', 'maps/ok.bsp'])
        self.assertEqual(entries[0][0], hashlib.blake2b(BSP + b'2', digest_size=32).hexdigest())
        left = sorted(os.path.relpath(os.path.join(dp, f), r).replace(os.sep, '/') for dp, _, fs in os.walk(r) for f in fs)
        self.assertEqual(left, ['fastdl.manifest', 'maps/a.bsp', 'maps/ok.bsp'])   # pruned, symlinks/junctions too
        self.assertTrue(os.path.exists(outside))
        if not IS_WIN:
            self.assertEqual(stat.S_IMODE(os.stat(f'{r}/fastdl.manifest').st_mode), 0o644)

    def test_order_matches_client(self):
        names = ['maps/a-b.bsp', 'maps/a.bsp', 'maps/a_b.bsp', 'maps/A0.bsp', 'maps/ab.bsp', 'sound/a-b.wav',
                 'sound/a.wav', 'sound/a/b.wav', 'sound/a_b.wav', 'sound/[x].wav', 'sound/(x).wav', 'sound/~x.wav']
        for n in names:
            write(os.path.join(self.root, n), b'RIFF' if n.endswith('.wav') else BSP)
        paths = [p for _, _, p in self.build()]
        low = [p.lower() for p in paths]
        self.assertEqual(low, sorted(low, key=lambda s: s.encode()))        # fdl_path_cmp order
        self.assertNotIn('sound/~x.wav', low)                               # '~' never fetched

    def test_bad_tree_name(self):
        for t in ['', '.x', 'a/b', 'a' * 33]:
            with self.assertRaises(SystemExit):
                self.build(tree=t)

    def test_content_matches_type(self):
        # a config renamed to an allowed type must be skipped by the builder
        write(f'{self.root}/maps/backup.bsp', b'rcon_password "secret"\n')
        write(f'{self.root}/maps/ok.bsp', BSP)
        self.assertEqual([p for _, _, p in self.build()], ['maps/ok.bsp'])

    def test_world_readable_key_refused(self):
        if IS_WIN:
            _grant_everyone_read(self.key)
        else:
            os.chmod(self.key, 0o644)
        write(f'{self.root}/maps/ok.bsp', BSP)
        with self.assertRaises(SystemExit):
            self.build()


class MkFastdl(unittest.TestCase):
    """tools/mkfastdl.sh (POSIX) / tools/mkfastdl.py (Windows) end to end on a hostile mod folder"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.d = self.tmp.name
        m = self.mod = os.path.join(d, 'data', 'cstrike')
        self.out = os.path.join(d, 'data', 'fastdl-won', 'dl')
        self.key = os.path.join(d, 'data', 'fastdl-won', 'keys', 'fastdl.key')
        write(f'{d}/outside/secret.bsp', BSP)
        write(f'{m}/liblist.gam', b'game "x"')
        write(f'{m}/server.cfg', b'rcon_password "SECRET"\n', 0o644)
        write(f'{m}/maps/ok.bsp', BSP)
        write(f'{m}/maps/-rf.bsp', BSP)
        write(f'{m}/sound/x/$(touch PWNED).wav', b'RIFF')
        write(f'{m}/sound/x/`touch PWNED2`.wav', b'RIFF')
        write(f'{m}/sprites/;id;.spr', b'IDSP')
        write(f'{m}/maps/x.cfg', b'x')
        write(f'{m}/addons/amxmodx/x.wav', b'RIFF')
        write(f'{m}/logs/l.txt', b'x')
        _try_symlink(f'{d}/outside/secret.bsp', f'{m}/maps/link.bsp', target_is_directory=False)
        _try_symlink(f'{d}/outside', f'{m}/maps/outdir', target_is_directory=True)

    def tearDown(self):
        if IS_WIN:
            # Remove junctions cleanly before TemporaryDirectory cleanup
            for p in (os.path.join(self.mod, 'maps', 'outdir'), os.path.join(self.out, 'cstrike')):
                if fm.is_link_or_reparse(p) and os.path.isdir(p):
                    try:
                        os.rmdir(p)
                    except OSError:
                        pass
        self.tmp.cleanup()

    def run_mk(self, name='cstrike'):
        env = dict(os.environ, FASTDL_KEY=self.key, FASTDL_OUT=self.out)
        if IS_WIN:
            cmd = [sys.executable, os.path.join(HERE, 'mkfastdl.py'), 'tree', name, self.mod]
        else:
            cmd = [os.path.join(HERE, 'mkfastdl.sh'), name, self.mod]
        return subprocess.run(cmd, env=env, cwd=self.d, capture_output=True, text=True)

    def tree_files(self):
        t = os.path.join(self.out, 'cstrike')
        return sorted(
            os.path.relpath(os.path.join(dp, f), t).replace(os.sep, '/')
            for dp, _, fs in os.walk(t, followlinks=False) for f in fs
        )

    def test_hostile_folder(self):
        r = self.run_mk()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.tree_files(), ['fastdl.manifest', 'maps/-rf.bsp', 'maps/ok.bsp'])
        for p in (self.d, self.mod, self.out, os.path.join(self.mod, 'sound', 'x')):
            self.assertFalse(os.path.exists(os.path.join(p, 'PWNED')) or os.path.exists(os.path.join(p, 'PWNED2')))
        if not IS_WIN:
            self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(self.key)).st_mode) & 0o077, 0)
        else:
            fm._win_check_key_acl(self.key)
        gen = os.path.realpath(os.path.join(self.out, 'cstrike'))
        if not IS_WIN:
            self.assertEqual(stat.S_IMODE(os.stat(gen).st_mode), 0o755)
        # second and third build: the previous generation is kept, older ones are removed
        first = gen
        self.assertEqual(self.run_mk().returncode, 0)
        second = os.path.realpath(os.path.join(self.out, 'cstrike'))
        self.assertTrue(os.path.isdir(first))
        self.assertEqual(self.run_mk().returncode, 0)
        self.assertFalse(os.path.exists(first))
        self.assertTrue(os.path.isdir(second))

    def test_bad_name_refused(self):
        for n in ['../x', 'a/b', 'A', '', 'x' * 33, 'a b', '.x', 'a\nb']:
            r = self.run_mk(name=n)
            self.assertNotEqual(r.returncode, 0, n)

    def test_hardlinked_config_not_published(self):
        # a hardlink of server.cfg (rcon_password) under an allowed name must not be published
        os.link(f'{self.mod}/server.cfg', f'{self.mod}/maps/notes.txt')
        os.link(f'{self.mod}/server.cfg', f'{self.mod}/maps/fake.bsp')
        self.assertEqual(self.run_mk().returncode, 0)
        self.assertEqual(self.tree_files(), ['fastdl.manifest', 'maps/-rf.bsp', 'maps/ok.bsp'])

    def test_hardlinked_key_not_published(self):
        self.assertEqual(self.run_mk().returncode, 0)        # creates the key
        os.link(self.key, f'{self.mod}/maps/k.txt')
        self.assertEqual(self.run_mk().returncode, 0)
        self.assertNotIn('maps/k.txt', self.tree_files())

    def test_compose_check_case_sensitive_tree(self):
        self.assertEqual(self.run_mk().returncode, 0)
        pub = fm.pubhex(fm.load_key(self.key))
        data = os.path.join(self.d, 'data')
        write(f'{self.mod}/server.cfg', f'sv_won_downloadurl "http://example.org:27980/CStrike"\nsv_won_dlkey "{pub}"\n'.encode())
        env = dict(os.environ, FASTDL_DATA=data, FASTDL_KEYDIR=os.path.dirname(self.key), FASTDL_TREES='cstrike=cstrike')
        if IS_WIN:
            check_cmd = [sys.executable, os.path.join(HERE, 'mkfastdl.py'), '--env', '', 'check']
        else:
            check_cmd = [os.path.join(HERE, 'fastdl-compose.sh'), 'check']
        r = subprocess.run(check_cmd, env=env, capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0, 'uppercase tree segment must fail check')
        write(f'{self.mod}/server.cfg', f'sv_won_downloadurl "http://example.org:27980/cstrike"\nsv_won_dlkey "{pub}"\n'.encode())
        r = subprocess.run(check_cmd, env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


class Deployment(unittest.TestCase):
    """static checks of what docker-compose.yml and fastdl.conf expose"""

    def read(self, rel):
        with open(os.path.join(SERVER, rel), 'r', encoding='utf-8') as f:
            return f.read()

    def test_compose(self):
        c = self.read('docker-compose.yml')
        web = c[c.index('\n  web:'):]
        build = c[c.index('\n  build:'):c.index('\n  web:')]
        for part in (web, build):
            self.assertIn('cap_drop: [ALL]', part)
            self.assertIn('no-new-privileges:true', part)
            self.assertIn('read_only: true', part)
        self.assertIn('user: "101:101"', web)
        self.assertIn('network_mode: none', build)
        self.assertRegex(web, r'source: "[^"]*/fastdl-won/dl", target: /usr/share/nginx/html, read_only: true')
        self.assertIn('fastdl-common.inc', web)
        # the build starts as root only to chown the web service's new mount folders, then drops to the owner
        self.assertIn('cap_add: [CHOWN, SETUID, SETGID]', build)
        self.assertNotIn('cap_add', web)
        self.assertNotIn('keys', web.split('healthcheck')[0])             # the key never reaches nginx
        self.assertIn('@sha256:', web)

    def test_nginx(self):
        common = self.read('web/fastdl-common.inc')
        locs = [ln.strip() for ln in common.splitlines() if ln.strip().startswith('location')]
        regex = [ln for ln in locs if ln.startswith('location ~')]
        self.assertTrue(regex[0].startswith('location ~ /\\.'))            # dot files first: generations, .skipped
        self.assertEqual(locs[-1], 'location / { return 404; }')
        for k in ('autoindex off;', 'disable_symlinks on', 'GET|HEAD', 'client_max_body_size 1k;', 'types { }'):
            self.assertIn(k, common)
        for f in ('web/fastdl.conf', 'web/fastdl-tls.conf'):
            self.assertIn('include /etc/nginx/fastdl-common.inc;', self.read(f), f)


if __name__ == '__main__':
    unittest.main(verbosity=1)
