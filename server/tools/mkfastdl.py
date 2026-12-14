#!/usr/bin/env python3
"""Cross-platform FastDL-WON tree builder and configuration checker (Windows + Linux).

Mirrors tools/mkfastdl.sh and tools/fastdl-compose.sh without requiring bash, GNU coreutils,
or Docker. On Windows, uses NTFS hardlinks, NTFS File IDs (st_dev, st_ino, st_nlink),
protected NTFS DACLs for keys, and atomic in-place NTFS directory junctions for generation swaps.

Usage:
  mkfastdl.py tree NAME GAMEDIR              build a single tree (env: FASTDL_KEY, FASTDL_OUT)
  mkfastdl.py [--env FILE] build [TREE ...]  validate .env and build all (or named) trees
  mkfastdl.py [--env FILE] check             validate .env and verify each server.cfg
  mkfastdl.py [--env FILE] validate          validate .env only
"""
import argparse
import collections
import contextlib
import datetime
import io
import os
import re
import secrets
import shlex
import shutil
import stat
import struct
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER_ROOT = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import fastdl_manifest as fm  # noqa: E402

TREE_NAME_RE = re.compile(r'^[a-z0-9_-]{1,32}\Z')
SERIAL_RE = re.compile(r'^tree [^ ]+ ([0-9]{1,19})$')
GEN_DIR_RE_FMT = r'^\.{name}\.([0-9].*|legacy)\Z'
ALLOWED_ANYWHERE_EXTS = {'.bsp', '.wad', '.wav', '.mdl', '.spr', '.tga', '.bmp', '.res', '.mp3'}
ALLOWED_TXT_DIRS = {'maps', 'sprites', 'overviews'}

if os.name == 'nt':
    import ctypes
    import ctypes.wintypes as _wt
    import msvcrt

    _k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    _k32.CreateFileW.argtypes = [
        _wt.LPCWSTR, _wt.DWORD, _wt.DWORD, ctypes.c_void_p, _wt.DWORD, _wt.DWORD, _wt.HANDLE
    ]
    _k32.CreateFileW.restype = _wt.HANDLE
    _k32.DeviceIoControl.argtypes = [
        _wt.HANDLE, _wt.DWORD, ctypes.c_void_p, _wt.DWORD,
        ctypes.c_void_p, _wt.DWORD, ctypes.POINTER(_wt.DWORD), ctypes.c_void_p,
    ]
    _k32.DeviceIoControl.restype = _wt.BOOL
    _k32.CloseHandle.argtypes = [_wt.HANDLE]
else:
    import fcntl


def _is_valid_tree_name(name):
    return bool(TREE_NAME_RE.match(name)) and name.lower() not in fm.DEVICES


def _win_set_junction(link_dir, target_dir):
    """Create or atomically retarget an NTFS directory junction in place (no admin required)."""
    target_abs = os.path.abspath(target_dir)
    if target_abs.startswith('\\\\?\\UNC\\'):
        sub_str = '\\??\\UNC\\' + target_abs[8:]
        prt_str = '\\\\' + target_abs[8:]
    elif target_abs.startswith('\\\\?\\'):
        sub_str = '\\??\\' + target_abs[4:]
        prt_str = target_abs[4:]
    elif target_abs.startswith('\\\\'):
        sub_str = '\\??\\UNC\\' + target_abs[2:]
        prt_str = target_abs
    else:
        sub_str = '\\??\\' + target_abs
        prt_str = target_abs

    created = not os.path.lexists(link_dir)
    if created:
        os.mkdir(link_dir)
    sub = sub_str.encode('utf-16le')
    prt = prt_str.encode('utf-16le')
    # REPARSE_DATA_BUFFER for IO_REPARSE_TAG_MOUNT_POINT (0xA0000003)
    data_len = 8 + len(sub) + 2 + len(prt) + 2
    buf = (
        struct.pack('<IHHHHHH', 0xA0000003, data_len, 0, 0, len(sub), len(sub) + 2, len(prt))
        + sub + b'\x00\x00' + prt + b'\x00\x00'
    )
    # GENERIC_WRITE, FILE_SHARE_READ|WRITE|DELETE, OPEN_EXISTING,
    # FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
    handle = _k32.CreateFileW(link_dir, 0x40000000, 7, None, 3, 0x02200000, None)
    if handle == _wt.HANDLE(-1).value:
        err = ctypes.get_last_error()
        if created:
            try:
                os.rmdir(link_dir)
            except OSError:
                pass
        raise ctypes.WinError(err)
    try:
        returned = _wt.DWORD(0)
        # FSCTL_SET_REPARSE_POINT = 0x000900A4
        if not _k32.DeviceIoControl(handle, 0x000900A4, buf, len(buf), None, 0, ctypes.byref(returned), None):
            err = ctypes.get_last_error()
            if created:
                _k32.CloseHandle(handle)
                handle = None
                try:
                    os.rmdir(link_dir)
                except OSError:
                    pass
            raise ctypes.WinError(err)
    finally:
        if handle is not None:
            _k32.CloseHandle(handle)


@contextlib.contextmanager
def _tree_lock(lock_path):
    """Acquire a non-blocking exclusive lock on lock_path for the duration of a tree build."""
    os.makedirs(os.path.dirname(lock_path) or '.', exist_ok=True)
    fp = open(lock_path, 'a+b')
    try:
        if os.name == 'nt':
            fp.seek(0)
            try:
                msvcrt.locking(fp.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError:
                raise RuntimeError('locked')
        else:
            try:
                fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise RuntimeError('locked')
        yield
    finally:
        try:
            if os.name == 'nt':
                fp.seek(0)
                try:
                    msvcrt.locking(fp.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            else:
                fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
        finally:
            fp.close()


def _is_candidate_rel(rel_posix):
    """Mirror mkfastdl.sh SEL filter on a slash-separated relative path."""
    low = rel_posix.lower()
    if low.startswith(('addons/', 'logs/', 'maps/_disabled/')):
        return False
    _, ext = os.path.splitext(low)
    if ext in ALLOWED_ANYWHERE_EXTS:
        return True
    if ext == '.txt':
        first = low.split('/', 1)[0] if '/' in low else ''
        return first in ALLOWED_TXT_DIRS
    return False


def _walk_regular_files(base_dir, skip_dir_abs=None):
    """Yield (full_path, rel_posix, lstat_result) without following symlinks or NTFS junctions."""
    skip_norm = os.path.normcase(os.path.abspath(skip_dir_abs)) if skip_dir_abs else None
    for dirpath, dirs, files in os.walk(base_dir, followlinks=False):
        keep = []
        for d in dirs:
            dfull = os.path.join(dirpath, d)
            if skip_norm and os.path.normcase(os.path.abspath(dfull)) == skip_norm:
                continue
            try:
                dst = os.lstat(dfull)
            except OSError:
                continue
            if fm.is_reparse_stat(dst) or not stat.S_ISDIR(dst.st_mode):
                continue
            keep.append(d)
        dirs[:] = keep
        for name in files:
            full = os.path.join(dirpath, name)
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if fm.is_reparse_stat(st) or not stat.S_ISREG(st.st_mode):
                continue
            rel = os.path.relpath(full, base_dir).replace(os.sep, '/')
            yield full, rel, st


def _read_prev_serial(manifest_path):
    try:
        with open(manifest_path, 'rb') as f:
            _ = f.readline()
            line2 = f.readline().decode('ascii', 'ignore').rstrip('\r\n')
        m = SERIAL_RE.match(line2)
        return int(m.group(1)) if m else 0
    except OSError:
        return 0


def _format_size_human(total):
    for unit in ('B', 'K', 'M', 'G'):
        if total < 1024 or unit == 'G':
            return f'{total}{unit}' if unit == 'B' else f'{total:.1f}{unit}'
        total /= 1024.0
    return f'{total}B'


def build_tree(name, gamedir, key_path=None, out_dir=None, allow_copy=False, allow_empty=False, shared_dirs=None):
    """Build one FastDL tree into out_dir/name from gamedir. Returns 0 on success."""
    if not _is_valid_tree_name(name):
        print('bad name', file=sys.stderr)
        return 1
    if not gamedir or not os.path.isdir(gamedir):
        print(f"game dir '{gamedir}' not found", file=sys.stderr)
        return 1

    src = os.path.realpath(gamedir)
    key = os.path.abspath(key_path or os.environ.get('FASTDL_KEY') or os.path.join(SERVER_ROOT, 'keys', 'fastdl.key'))
    out = os.path.abspath(out_dir or os.environ.get('FASTDL_OUT') or os.path.join(SERVER_ROOT, 'dl'))
    os.makedirs(out, exist_ok=True)

    lock_path = os.path.join(out, f'.{name}.lock')
    try:
        lock_ctx = _tree_lock(lock_path)
        lock_ctx.__enter__()
    except RuntimeError:
        print(f'another build of {name} is running', file=sys.stderr)
        return 1

    gen_path = None
    skipped_new = None
    link_tmp = None
    switched = False
    try:
        if not os.path.isfile(key):
            with contextlib.redirect_stdout(io.StringIO()):
                fm.keygen(key)
            print(
                f'created a NEW signing key {key} - every server using this tree needs the sv_won_dlkey below',
                file=sys.stderr,
            )
        elif os.name != 'nt':
            try:
                os.chmod(os.path.dirname(key), 0o700)
            except OSError:
                pass

        # Verify key is valid and has safe permissions before doing work
        key_obj = fm.load_key(key)
        key_st = os.stat(key)

        # Same-volume check for hardlinks
        if os.stat(src).st_dev != os.stat(out).st_dev and not allow_copy:
            print(
                f'{out} and {src} are on different file systems (or different volumes): '
                'the tree cannot hardlink the game files.',
                file=sys.stderr,
            )
            print(
                'Put the web root on the same drive/filesystem as the mod folders, '
                'or set FASTDL_ALLOW_COPY=1 to copy.',
                file=sys.stderr,
            )
            return 1

        # Build deny set: signing key + every excluded file inside the mod folder
        deny = {(key_st.st_dev, key_st.st_ino)}
        known = collections.Counter()
        candidates = []

        for full, rel, st in _walk_regular_files(src):
            fid = (st.st_dev, st.st_ino)
            known[fid] += 1
            if _is_candidate_rel(rel):
                candidates.append((full, rel, st))
            else:
                deny.add(fid)

        prev_serial = _read_prev_serial(os.path.join(out, name, 'fastdl.manifest'))
        serial = max(int(time.time()), prev_serial + 1)

        stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d%H%M%S')
        gen_name = f'.{name}.{stamp}.{secrets.token_hex(2)}'
        gen_path = os.path.join(out, gen_name)
        os.makedirs(gen_path, mode=0o755, exist_ok=False)
        if os.name != 'nt':
            os.chmod(gen_path, 0o755)

        # Count known links in existing generations inside out (excluding gen_path) and optional shared dirs
        for _, _, st in _walk_regular_files(out, skip_dir_abs=gen_path):
            known[(st.st_dev, st.st_ino)] += 1
        for sd in (shared_dirs or ()):
            if sd and os.path.isdir(sd):
                for _, _, st in _walk_regular_files(sd):
                    known[(st.st_dev, st.st_ino)] += 1

        # Hardlink (or copy) accepted candidates into gen_path
        for full, rel, st in candidates:
            fid = (st.st_dev, st.st_ino)
            if fid in deny:
                print(f'skipped {rel}: same file as an excluded file or the key (hardlink)', file=sys.stderr)
                continue
            if st.st_nlink != known.get(fid, 0):
                print(
                    f'skipped {rel}: also linked from outside the mod folder '
                    f'({st.st_nlink} links, {known.get(fid, 0)} known)',
                    file=sys.stderr,
                )
                continue
            dst_file = os.path.join(gen_path, rel.replace('/', os.sep))
            os.makedirs(os.path.dirname(dst_file), exist_ok=True)
            try:
                os.link(full, dst_file, follow_symlinks=False)
            except OSError:
                if not allow_copy:
                    print(
                        f'cannot hardlink {rel}: the web root and {src} must be on one file system '
                        '(FASTDL_ALLOW_COPY=1 copies instead)',
                        file=sys.stderr,
                    )
                    return 1
                shutil.copy2(full, dst_file, follow_symlinks=False)

        # Build and sign manifest with --prune, capturing skipped warnings
        skipped_new = os.path.join(out, f'.{name}.skipped.new')
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            fm.build(gen_path, key, name, prune=True, serial=serial)
        with open(skipped_new, 'wb') as sf:
            sf.write(err_buf.getvalue().replace('\r\n', '\n').encode('utf-8', 'replace'))
        summary = out_buf.getvalue().replace(gen_path, os.path.join(out, name))
        if summary:
            sys.stdout.write(summary)

        # Count remaining non-manifest regular files and total size in one pass
        file_count = 0
        total_bytes = 0
        for _, rel, st in _walk_regular_files(gen_path):
            total_bytes += st.st_size
            if rel != 'fastdl.manifest':
                file_count += 1
        if file_count == 0 and not allow_empty:
            print(f'no files for {name} - not switching (FASTDL_ALLOW_EMPTY=1 to force)', file=sys.stderr)
            return 1

        dst_path = os.path.join(out, name)
        prev_gen = None
        if fm.is_link_or_reparse(dst_path):
            try:
                prev_gen = os.path.basename(os.path.realpath(dst_path))
            except OSError:
                prev_gen = None
        elif os.path.isdir(dst_path):
            legacy = os.path.join(out, f'.{name}.legacy')
            if os.path.exists(legacy):
                shutil.rmtree(legacy, ignore_errors=True)
            os.replace(dst_path, legacy)
            prev_gen = f'.{name}.legacy'

        if os.name == 'nt':
            _win_set_junction(dst_path, gen_path)
        else:
            link_tmp = os.path.join(out, f'.{name}.link')
            if os.path.lexists(link_tmp):
                os.unlink(link_tmp)
            os.symlink(gen_name, link_tmp)
            os.replace(link_tmp, dst_path)
            link_tmp = None

        os.replace(skipped_new, os.path.join(out, f'.{name}.skipped'))
        skipped_new = None
        switched = True

        # Keep current generation and previous generation, prune older ones
        gen_pat = re.compile(GEN_DIR_RE_FMT.format(name=re.escape(name)))
        for entry in os.listdir(out):
            if not gen_pat.match(entry):
                continue
            if entry == gen_name or entry == prev_gen:
                continue
            old_dir = os.path.join(out, entry)
            if os.path.isdir(old_dir) and not fm.is_link_or_reparse(old_dir):
                try:
                    shutil.rmtree(old_dir)
                except OSError as exc:
                    print(f'warning: could not remove old generation {entry}: {exc}', file=sys.stderr)

        print(f'{dst_path} -> {gen_name}: {file_count} files, {_format_size_human(total_bytes)}; skipped list: {os.path.join(out, f".{name}.skipped")}')
        print(f'server.cfg: sv_won_dlkey "{fm.pubhex(key_obj)}"')
        return 0
    finally:
        if not switched:
            if skipped_new and os.path.isfile(skipped_new):
                try:
                    with open(skipped_new, 'r', encoding='utf-8', errors='replace') as sf:
                        sys.stderr.write(sf.read())
                except OSError:
                    pass
                try:
                    os.unlink(skipped_new)
                except OSError:
                    pass
            if link_tmp and os.path.lexists(link_tmp):
                try:
                    os.unlink(link_tmp)
                except OSError:
                    pass
            if gen_path and os.path.isdir(gen_path):
                shutil.rmtree(gen_path, ignore_errors=True)
        lock_ctx.__exit__(None, None, None)


def load_dotenv(env_path):
    """Load key=value pairs from a .env file without overriding existing environment variables."""
    env = dict(os.environ)
    if not env_path or not os.path.isfile(env_path):
        return env
    with open(env_path, 'r', encoding='utf-8-sig', errors='replace') as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith('#') or '=' not in line:
                continue
            k, v = line.split('=', 1)
            k = k.strip()
            v = v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
                v = v[1:-1]
            if k and k not in env:
                env[k] = v
    return env


def _is_subpath(child, parent):
    try:
        return os.path.normcase(os.path.commonpath([os.path.realpath(child), os.path.realpath(parent)])) == os.path.normcase(os.path.realpath(parent))
    except ValueError:
        return False


def _cfg_val(cfg_path, cvar):
    """Last line setting cvar in server.cfg: quoted value up to closing quote, else first word."""
    last = ''
    pat = re.compile(rf'^\s*{re.escape(cvar)}(?:\s|$)')
    with open(cfg_path, 'r', encoding='utf-8-sig', errors='replace') as f:
        for raw in f:
            line = raw.rstrip('\r\n')
            if pat.match(line):
                last = line
    if not last:
        return ''
    idx = last.find(cvar)
    val = last[idx + len(cvar):].lstrip()
    if val.startswith('"'):
        end = val.find('"', 1)
        return val[1:end] if end != -1 else val[1:]
    return val.split(None, 1)[0] if val else ''


class Runner:
    """Equivalent of server/tools/fastdl-compose.sh for Windows and native hosts."""

    def __init__(self, env):
        self.env = env
        data_default = os.path.abspath(os.path.join(SERVER_ROOT, '..', 'config'))
        self.data = os.path.abspath(env.get('FASTDL_DATA') or env.get('DATA_DIR') or data_default)
        self.work = os.path.join(self.data, env.get('FASTDL_DIR') or 'fastdl-won')
        self.keydir = os.path.abspath(env.get('FASTDL_KEYDIR') or os.path.join(SERVER_ROOT, 'keys'))
        self.key = os.path.join(self.keydir, 'fastdl.key')
        self.out = os.path.join(self.work, 'dl')
        self.logs = os.path.join(self.work, 'logs')
        self.dirs = {}
        self.cfgs = {}
        self.order = []
        self.errors = 0
        self.warnings = 0
        self.soft = False

    def err(self, msg):
        if self.soft:
            self.warn(msg)
        else:
            print(f'ERROR: {msg}', file=sys.stderr)
            self.errors += 1

    def warn(self, msg):
        print(f'WARNING: {msg}', file=sys.stderr)
        self.warnings += 1

    def _split_items(self, raw):
        if not raw:
            return []
        try:
            return shlex.split(raw, posix=(os.name != 'nt'))
        except ValueError:
            return raw.split()

    def validate(self):
        trees_raw = (self.env.get('FASTDL_TREES') or '').strip()
        if not trees_raw:
            self.err('FASTDL_TREES is empty (e.g. FASTDL_TREES="cstrike=cstrike")')
            return
        seen = {}
        for item in self._split_items(trees_raw):
            if len(item) >= 2 and item[0] == item[-1] and item[0] in ('"', "'"):
                item = item[1:-1]
            if '=' not in item:
                self.err(f"FASTDL_TREES: '{item}' is not name=dir")
                continue
            name, raw_dir = item.split('=', 1)
            raw_dir = raw_dir.strip('"').strip("'")
            if not raw_dir:
                self.err(f"FASTDL_TREES: '{item}' is not name=dir")
                continue
            if not _is_valid_tree_name(name):
                self.err(f"tree '{name}': name must be 1-32 of a-z 0-9 _ - and not a reserved Windows device name")
                continue
            if name in self.dirs:
                self.err(f"tree '{name}' is listed twice")
                continue
            full_dir = raw_dir if os.path.isabs(raw_dir) else os.path.join(self.data, raw_dir)
            if not os.path.isdir(full_dir):
                self.err(f"tree '{name}': {full_dir} is not a directory (DATA_DIR must contain the mod folder)")
                continue
            if not os.access(full_dir, os.R_OK):
                self.err(f"tree '{name}': {full_dir} is not readable")
                continue
            real = os.path.realpath(full_dir)
            if not _is_subpath(real, self.data):
                self.err(f"tree '{name}': {full_dir} is not inside DATA_DIR ({self.data})")
                continue
            if _is_subpath(real, self.keydir):
                self.err(f"tree '{name}': {full_dir} is inside the key folder")
                continue
            if _is_subpath(real, self.work):
                self.err(f"tree '{name}': {full_dir} is inside FastDL-WON's own folder {self.work}")
                continue
            if _is_subpath(self.work, real):
                self.err(f"tree '{name}': FastDL-WON's folder {self.work} is inside the mod folder {full_dir} (set FASTDL_DIR)")
                continue
            real_key = os.path.normcase(real)
            if real_key in seen:
                self.warn(f"trees '{seen[real_key]}' and '{name}' use the same folder {real}")
            seen[real_key] = name
            if not os.path.isfile(os.path.join(full_dir, 'liblist.gam')):
                self.warn(f"tree '{name}': {full_dir} has no liblist.gam - is it a mod folder?")
            self.dirs[name] = full_dir
            self.order.append(name)

        for item in self._split_items((self.env.get('FASTDL_SERVERCFG') or '').strip()):
            if '=' not in item:
                self.err(f"FASTDL_SERVERCFG: '{item}' is not name=path")
                continue
            name, cfg = item.split('=', 1)
            cfg = cfg.strip('"').strip("'")
            if name not in self.dirs:
                self.err(f"FASTDL_SERVERCFG: '{name}' is not a tree in FASTDL_TREES")
                continue
            self.cfgs[name] = cfg if os.path.isabs(cfg) else os.path.join(self.data, cfg)

        if os.path.isfile(self.key):
            try:
                fm.load_key(self.key)
            except SystemExit as exc:
                self.err(str(exc))
        else:
            print(f'no signing key yet: {self.key} is created by the first build')

    def check(self):
        if not os.path.isfile(self.key):
            self.err(f'no signing key {self.key} - run the build first')
            return
        try:
            pub = fm.pubhex(fm.load_key(self.key))
        except SystemExit as exc:
            self.err(str(exc))
            return
        for name in self.order:
            cfg = self.cfgs.get(name, os.path.join(self.dirs[name], 'server.cfg'))
            if not os.path.isfile(cfg):
                if name in self.cfgs:
                    self.err(f"tree '{name}': {cfg} not found")
                else:
                    self.warn(f"tree '{name}': no {cfg} - not checked")
                continue
            url = _cfg_val(cfg, 'sv_won_downloadurl')
            key = _cfg_val(cfg, 'sv_won_dlkey')
            before = self.errors + self.warnings
            if not url:
                self.err(f'{cfg}: sv_won_downloadurl is not set')
                continue
            stripped = url.rstrip('/')
            seg = stripped.rsplit('/', 1)[-1] if '/' in stripped else ''
            if not re.match(r'^https?://[^/]+/', url.lower()):
                self.err(f'{cfg}: sv_won_downloadurl "{url}" must be http://host[:port]/{name}')
            elif seg != name:
                self.err(f'{cfg}: sv_won_downloadurl "{url}" ends in \'{seg}\', but this server\'s tree is \'{name}\' (case-sensitive)')
            if not key:
                self.err(f'{cfg}: sv_won_dlkey is not set')
            elif key.lower() != pub:
                self.err(f'{cfg}: sv_won_dlkey does not match the signing key ({pub})')
            if self.errors + self.warnings == before:
                print(f"ok: {cfg} -> tree '{name}', key matches")

    def build(self, names):
        todo = list(names) if names else list(self.order)
        for name in todo:
            if name not in self.dirs:
                self.err(f"'{name}' is not a tree in FASTDL_TREES")
        if self.errors:
            return
        os.makedirs(self.out, exist_ok=True)
        os.makedirs(self.logs, exist_ok=True)
        keydir_existed = os.path.isdir(self.keydir)
        os.makedirs(self.keydir, mode=0o700, exist_ok=True)
        if os.name == 'nt' and not keydir_existed:
            fm._win_protect_key_path(self.keydir, is_dir=True)
        elif os.name != 'nt':
            try:
                os.chmod(self.keydir, 0o700)
            except OSError:
                pass

        allow_copy = bool(self.env.get('FASTDL_ALLOW_COPY'))
        allow_empty = bool(self.env.get('FASTDL_ALLOW_EMPTY'))
        shared_raw = self.env.get('FASTDL_SHARED_DIRS') or ''
        shared = [s for s in shared_raw.split(os.pathsep) if s] if shared_raw else []

        built_ok = []
        for name in todo:
            rc = build_tree(
                name,
                self.dirs[name],
                key_path=self.key,
                out_dir=self.out,
                allow_copy=allow_copy,
                allow_empty=allow_empty,
                shared_dirs=shared,
            )
            if rc != 0:
                self.err(f"tree '{name}': build failed")
            else:
                built_ok.append(name)

        # Served files must be hardlinks of the game files (st_nlink > 1), unless FASTDL_ALLOW_COPY is set
        if not allow_copy:
            for name in built_ok:
                tdir = os.path.join(self.out, name)
                if not os.path.isdir(tdir):
                    continue
                unlinked = []
                for _, rel, st in _walk_regular_files(tdir):
                    if rel == 'fastdl.manifest':
                        continue
                    if st.st_nlink <= 1:
                        unlinked.append(rel)
                        if len(unlinked) >= 3:
                            break
                if unlinked:
                    self.err(f"tree '{name}': not hardlinked: {', '.join(unlinked)}")

        if os.path.isfile(self.key):
            pub = fm.pubhex(fm.load_key(self.key))
            scheme = (self.env.get('PUBLIC_SCHEME') or 'http').strip().lower()
            port = (self.env.get('PUBLIC_PORT') or self.env.get('PORT') or '27980').strip()
            host = (self.env.get('PUBLIC_HOST') or '<this host>').strip()
            if scheme not in ('http', 'https'):
                self.err(f'PUBLIC_SCHEME must be http or https (got {scheme!r})')
                return
            if not port.isdigit() or not (1 <= int(port) <= 65535):
                self.err(f'PORT / PUBLIC_PORT must be 1-65535 (got {port!r})')
                return
            if any(ord(c) < 0x20 or ord(c) == 0x7f or c in '"\r\n' for c in host):
                self.err(f'PUBLIC_HOST contains invalid characters: {host!r}')
                return
            if (scheme == 'http' and port == '80') or (scheme == 'https' and port == '443'):
                portpart = ''
            else:
                portpart = f':{port}'
            lines = []
            for name in self.order:
                lines.append(f'// {name} ({self.dirs[name]})\n')
                lines.append(f'sv_won_downloadurl "{scheme}://{host}{portpart}/{name}"\n')
                lines.append(f'sv_won_dlkey "{pub}"\n')
            cfg_out = os.path.join(self.keydir, 'sv_won_dlkey.cfg')
            with open(cfg_out, 'wb') as f:
                f.write(''.join(lines).encode('utf-8'))
            sys.stdout.write(''.join(lines))

        if not self.errors:
            print("--- server.cfg check (warnings only here, 'check' gives a strict result)")
            self.soft = True
            self.check()
            self.soft = False


def main(argv=None):
    parser = argparse.ArgumentParser(description='FastDL-WON tree builder and config checker.')
    parser.add_argument('--env', dest='env_file', default=None, help='Path to .env file (default: server/.env)')
    sub = parser.add_subparsers(dest='cmd', required=True)

    p_tree = sub.add_parser('tree', help='Build a single tree: tree NAME GAMEDIR')
    p_tree.add_argument('name')
    p_tree.add_argument('gamedir')

    p_val = sub.add_parser('validate', help='Validate configuration only')
    p_chk = sub.add_parser('check', help='Validate configuration and check each server.cfg')
    p_bld = sub.add_parser('build', help='Validate configuration and build all (or named) trees')
    p_bld.add_argument('trees', nargs='*')

    args = parser.parse_args(argv)
    if args.cmd == 'tree':
        shared_raw = os.environ.get('FASTDL_SHARED_DIRS') or ''
        shared = [s for s in shared_raw.split(os.pathsep) if s] if shared_raw else []
        rc = build_tree(
            args.name,
            args.gamedir,
            allow_copy=bool(os.environ.get('FASTDL_ALLOW_COPY')),
            allow_empty=bool(os.environ.get('FASTDL_ALLOW_EMPTY')),
            shared_dirs=shared,
        )
        sys.exit(rc)

    env_path = args.env_file if args.env_file is not None else os.path.join(SERVER_ROOT, '.env')
    env = load_dotenv(env_path)
    runner = Runner(env)
    runner.validate()
    if runner.errors:
        print(f'configuration invalid: {runner.errors} error(s)', file=sys.stderr)
        sys.exit(1)

    if args.cmd == 'validate':
        print(f'configuration ok: {len(runner.order)} tree(s)')
        sys.exit(0)
    elif args.cmd == 'check':
        runner.check()
    elif args.cmd == 'build':
        runner.build(args.trees)

    if runner.errors:
        print(f'{runner.errors} error(s)', file=sys.stderr)
        sys.exit(1)
    if runner.warnings:
        print(f'{runner.warnings} warning(s)')
    sys.exit(0)


if __name__ == '__main__':
    main()
