#!/usr/bin/env python3
"""Signed file manifest for FastDL-WON.

  fastdl_manifest.py keygen KEYFILE           create an Ed25519 key (mode 0600), print the public key
  fastdl_manifest.py pubkey KEYFILE           print the public key (value for sv_won_dlkey)
  fastdl_manifest.py build [--prune] WEBROOT KEYFILE TREE
                                              write WEBROOT/fastdl.manifest for the tree (URL) name
                                              TREE = last path segment of sv_won_downloadurl, "-" for none
                                              --prune: delete every file and symlink the manifest does not
                                              list (only for a generated tree of hardlinks/copies)

The manifest lists BLAKE2b-256, size and path of every file the client may fetch and is signed with
the key; the client only downloads files that are listed and match. Path rules and size limits mirror
client/core.c (fdl_classify) - files outside them are skipped with a warning, because the
client would reject the whole manifest otherwise.
"""
import argparse, hashlib, os, re, stat, sys, tempfile, time

_REPARSE_FLAG = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x0400)
_WIN_BROAD_SIDS = frozenset({
    'S-1-1-0',       # Everyone
    'S-1-5-7',       # Anonymous Logon
    'S-1-5-11',      # Authenticated Users
    'S-1-5-32-545',  # BUILTIN\Users
    'S-1-5-32-546',  # BUILTIN\Guests
})


def _import_crypto():
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
    except ModuleNotFoundError:
        sys.exit('Python package "cryptography" is required - run: python -m pip install cryptography')
    return Ed25519PrivateKey, serialization

if os.name == 'nt':
    import ctypes
    import ctypes.wintypes as _wt

    _advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)
    _kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)

    _kernel32.GetCurrentProcess.restype = _wt.HANDLE
    _kernel32.CloseHandle.argtypes = [_wt.HANDLE]
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]

    _advapi32.OpenProcessToken.argtypes = [_wt.HANDLE, _wt.DWORD, ctypes.POINTER(_wt.HANDLE)]
    _advapi32.OpenProcessToken.restype = _wt.BOOL
    _advapi32.GetTokenInformation.argtypes = [_wt.HANDLE, _wt.DWORD, ctypes.c_void_p, _wt.DWORD, ctypes.POINTER(_wt.DWORD)]
    _advapi32.GetTokenInformation.restype = _wt.BOOL
    _advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_wt.LPWSTR)]
    _advapi32.ConvertSidToStringSidW.restype = _wt.BOOL
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        _wt.LPCWSTR, _wt.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(_wt.ULONG)
    ]
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = _wt.BOOL
    _advapi32.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(_wt.BOOL), ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(_wt.BOOL)
    ]
    _advapi32.GetSecurityDescriptorDacl.restype = _wt.BOOL
    _advapi32.SetNamedSecurityInfoW.argtypes = [
        _wt.LPWSTR, _wt.DWORD, _wt.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p
    ]
    _advapi32.SetNamedSecurityInfoW.restype = _wt.DWORD
    _advapi32.GetNamedSecurityInfoW.argtypes = [
        _wt.LPCWSTR, _wt.DWORD, _wt.DWORD,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    _advapi32.GetNamedSecurityInfoW.restype = _wt.DWORD
    _advapi32.GetAclInformation.argtypes = [ctypes.c_void_p, ctypes.c_void_p, _wt.DWORD, _wt.DWORD]
    _advapi32.GetAclInformation.restype = _wt.BOOL
    _advapi32.GetAce.argtypes = [ctypes.c_void_p, _wt.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    _advapi32.GetAce.restype = _wt.BOOL

    class _ACL_SIZE_INFORMATION(ctypes.Structure):
        _fields_ = [('AceCount', _wt.DWORD), ('AclBytesInUse', _wt.DWORD), ('AclBytesFree', _wt.DWORD)]

    class _ACE_HEADER(ctypes.Structure):
        _fields_ = [('AceType', ctypes.c_ubyte), ('AceFlags', ctypes.c_ubyte), ('AceSize', ctypes.c_ushort)]

    def _win_sid_to_str(psid):
        s = _wt.LPWSTR()
        if not _advapi32.ConvertSidToStringSidW(psid, ctypes.byref(s)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return s.value
        finally:
            _kernel32.LocalFree(s)

    def _win_current_user_sid():
        tok = _wt.HANDLE()
        if not _advapi32.OpenProcessToken(_kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(tok)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            need = _wt.DWORD(0)
            _advapi32.GetTokenInformation(tok, 1, None, 0, ctypes.byref(need))
            if need.value == 0:
                raise ctypes.WinError(ctypes.get_last_error())
            buf = ctypes.create_string_buffer(need.value)
            if not _advapi32.GetTokenInformation(tok, 1, buf, need.value, ctypes.byref(need)):
                raise ctypes.WinError(ctypes.get_last_error())
            psid = ctypes.c_void_p.from_buffer_copy(buf.raw[:ctypes.sizeof(ctypes.c_void_p)])
            return _win_sid_to_str(psid)
        finally:
            _kernel32.CloseHandle(tok)

    def _win_protect_key_path(path, is_dir=False):
        """Restrict NTFS DACL to current user, SYSTEM (S-1-5-18), and Administrators (S-1-5-32-544)."""
        usid = _win_current_user_sid()
        flags = 'OICI' if is_dir else ''
        sddl = f'D:P(A;{flags};FA;;;{usid})(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)'
        sd = ctypes.c_void_p()
        if not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(sd), None):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            present, defaulted = _wt.BOOL(), _wt.BOOL()
            dacl = ctypes.c_void_p()
            if not _advapi32.GetSecurityDescriptorDacl(sd, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)):
                raise ctypes.WinError(ctypes.get_last_error())
            # SE_FILE_OBJECT=1, DACL_SECURITY_INFORMATION=4 | PROTECTED_DACL_SECURITY_INFORMATION=0x80000000
            err = _advapi32.SetNamedSecurityInfoW(path, 1, 0x80000004, None, None, dacl, None)
            if err:
                raise ctypes.WinError(err)
        finally:
            _kernel32.LocalFree(sd)

    def _win_check_key_acl(path):
        """Refuse a signing key if its NTFS DACL allows read/write access by other users."""
        if is_link_or_reparse(path):
            sys.exit(f'{path} is a symlink or reparse point - refusing to load signing key')
        owner, dacl, sd = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
        # SE_FILE_OBJECT=1, OWNER_SECURITY_INFORMATION=1 | DACL_SECURITY_INFORMATION=4
        err = _advapi32.GetNamedSecurityInfoW(
            path, 1, 0x00000005, ctypes.byref(owner), None, ctypes.byref(dacl), None, ctypes.byref(sd)
        )
        if err:
            sys.exit(f'{path}: cannot inspect NTFS permissions (WinError {err})')
        try:
            usid = _win_current_user_sid()
            fix_hint = (
                f'icacls "{path}" /inheritance:r /grant:r "*{usid}:(F)" "*S-1-5-18:(F)" "*S-1-5-32-544:(F)"'
            )
            if not dacl.value:
                sys.exit(f'{path} has no NTFS DACL (accessible by everyone) - run: {fix_hint}')
            allowed = {usid, 'S-1-5-18', 'S-1-5-32-544'}
            if owner.value:
                owner_sid = _win_sid_to_str(owner)
                if owner_sid not in _WIN_BROAD_SIDS:
                    allowed.add(owner_sid)
            info = _ACL_SIZE_INFORMATION()
            if not _advapi32.GetAclInformation(dacl, ctypes.byref(info), ctypes.sizeof(info), 2):
                raise ctypes.WinError(ctypes.get_last_error())
            for i in range(info.AceCount):
                ace = ctypes.c_void_p()
                if not _advapi32.GetAce(dacl, i, ctypes.byref(ace)):
                    raise ctypes.WinError(ctypes.get_last_error())
                hdr = _ACE_HEADER.from_address(ace.value)
                if hdr.AceType == 0:  # ACCESS_ALLOWED_ACE_TYPE
                    if hdr.AceFlags & 0x08:  # INHERIT_ONLY_ACE does not apply to this file
                        continue
                    mask = ctypes.c_uint32.from_address(ace.value + 4).value
                    sid = _win_sid_to_str(ctypes.c_void_p(ace.value + 8))
                    # read/write/append/delete/write-dac/write-owner/write-attributes/generic bits
                    if sid not in allowed and (mask & 0xD00D011F):
                        sys.exit(
                            f'{path} is readable or writable by other users ({sid}) - '
                            f'restrict ACLs (and treat it as leaked if it was exposed): {fix_hint}'
                        )
                elif hdr.AceType in (5, 9, 11):  # object/callback allow ACEs
                    sys.exit(
                        f'{path} has an unsupported allow ACE (type {hdr.AceType}) - '
                        f'reset ACLs: {fix_hint}'
                    )
        finally:
            _kernel32.LocalFree(sd)


def is_reparse_stat(st):
    """True if an os.lstat result is a symlink or a Windows reparse point."""
    if stat.S_ISLNK(st.st_mode):
        return True
    if os.name == 'nt':
        return bool(getattr(st, 'st_file_attributes', 0) & _REPARSE_FLAG)
    return False


def is_link_or_reparse(path):
    """True for POSIX symlinks and Windows symlinks or NTFS junctions/reparse points."""
    try:
        return is_reparse_stat(os.lstat(path))
    except OSError:
        return False


def _remove_pruned(path):
    """Unlink a pruned file, symlink, or Windows directory junction/symlink."""
    if os.name == 'nt' and is_link_or_reparse(path) and os.path.isdir(path):
        os.rmdir(path)
    else:
        os.unlink(path)

MB = 1024 * 1024
# (first dir or None for the game dir root, subdirs allowed, extension, size limit)
RULES = [
    (None, False, 'wad', 64 * MB),
    ('maps', False, 'bsp', 64 * MB), ('maps', False, 'res', 256 * 1024), ('maps', False, 'txt', 256 * 1024),
    ('models', True, 'mdl', 32 * MB), ('models', True, 'bmp', 4 * MB),
    ('sound', True, 'wav', 16 * MB), ('sound', True, 'mp3', 32 * MB), ('media', True, 'mp3', 32 * MB),
    ('sprites', True, 'spr', 8 * MB), ('sprites', True, 'txt', 256 * 1024),
    ('gfx', True, 'tga', 16 * MB), ('gfx', True, 'bmp', 16 * MB),
    ('overviews', False, 'bmp', 4 * MB), ('overviews', False, 'tga', 4 * MB), ('overviews', False, 'txt', 256 * 1024),
]
COMP = re.compile(r'[A-Za-z0-9_\-.+!()\[\]]+')      # used with fullmatch: no '$' before a final newline
DEVICES = {'con', 'prn', 'aux', 'nul', 'conin$', 'conout$', 'clock$'} | {f'{p}{d}' for p in ('com', 'lpt') for d in range(10)}


def limit_for(path):
    """size limit if the client would classify path as FDL_FETCH, else None"""
    if len(path) > 200 or path.startswith('!') or '..' in path or ':' in path:
        return None
    comps = path.split('/')
    if len(comps) > 8:
        return None
    for c in comps:
        if not c or not COMP.fullmatch(c) or c[0] == '.' or c[-1] == '.' or c.split('.')[0].lower() in DEVICES:
            return None
    if '.' not in comps[-1]:
        return None
    ext = comps[-1].rsplit('.', 1)[1].lower()
    for d, sub, e, lim in RULES:
        if e != ext:
            continue
        if d is None:
            if len(comps) == 1:
                return lim
        elif len(comps) >= 2 and comps[0].lower() == d and (sub or len(comps) == 2):
            return lim
    return None


def load_key(path):
    Ed25519PrivateKey, serialization = _import_crypto()
    if os.name == 'nt':
        _win_check_key_acl(path)
    elif os.stat(path).st_mode & 0o077:
        sys.exit(f'{path} is readable or writable by other users - chmod 600 it (and treat it as leaked if it was exposed)')
    with open(path, 'rb') as f:
        key = serialization.load_pem_private_key(f.read(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        sys.exit(f'{path} is not an Ed25519 private key')
    return key


def pubhex(key):
    _, serialization = _import_crypto()
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def keygen(path):
    Ed25519PrivateKey, serialization = _import_crypto()
    if os.path.lexists(path):
        sys.exit(f'{path} exists - refusing to overwrite a signing key')
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    parent = os.path.dirname(os.path.abspath(path))
    parent_existed = os.path.exists(parent)
    os.makedirs(parent, mode=0o700, exist_ok=True)
    if os.name == 'nt' and not parent_existed:
        _win_protect_key_path(parent, is_dir=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0)
    fd = os.open(path, flags, 0o600)
    written = False
    try:
        if os.name == 'nt':
            _win_protect_key_path(path, is_dir=False)
        with os.fdopen(fd, 'wb') as f:
            fd = -1
            f.write(pem)
        written = True
    finally:
        if fd >= 0:
            os.close(fd)
        if not written:
            try:
                os.unlink(path)
            except OSError:
                pass
    print(pubhex(key))


MAX_ENTRIES, MAX_BYTES = 65536, 8 * 1024 * 1024    # client limits (core.h)
TREE = re.compile(r"(-|[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,31})\Z")     # a URL segment never starts with '.'; \Z: no final newline


def lowfirst(name):
    """walk order: of names that differ only in case, the lowercase one is kept (what servers reference)"""
    return name.lower().encode('utf-8', 'surrogateescape'), name != name.lower(), name


def magic_ok(rel, head, size):
    """the client's fdl_magic_ok: the first bytes must fit the file type (catches a config or a key under an
    allowed name); .txt/.res are checked for NUL bytes while hashing"""
    ext = rel.rsplit('.', 1)[-1].lower()
    le32 = lambda b: int.from_bytes(b[:4], 'little')
    if ext == 'bsp':
        return len(head) >= 4 and le32(head) == 30
    if ext == 'wad':
        return len(head) >= 12 and head[:4] in (b'WAD3', b'WAD2') and le32(head[8:12]) <= size
    if ext == 'mdl':
        return head[:4] in (b'IDST', b'IDSQ')
    if ext == 'spr':
        return head[:4] == b'IDSP'
    if ext == 'wav':
        return len(head) >= 12 and head[:4] == b'RIFF' and head[8:12] == b'WAVE'
    if ext == 'bmp':
        return head[:2] == b'BM'
    if ext == 'tga':
        return len(head) >= 3 and head[1] <= 1 and head[2] in (1, 2, 3, 9, 10, 11)
    if ext == 'mp3':
        return head[:3] == b'ID3' or (len(head) >= 2 and head[0] == 0xFF and (head[1] & 0xE0) == 0xE0)
    return ext in ('txt', 'res')


def build(root, keyfile, tree, prune=False, serial=None):
    if not TREE.match(tree):
        sys.exit(f"bad tree name {tree!r}")
    key = load_key(keyfile)
    entries, skipped, seen, drop = [], [], {}, []
    buf = bytearray(1 << 20)
    mv = memoryview(buf)
    for dirpath, dirs, files in os.walk(root):
        dirs.sort(key=lowfirst)
        keep_dirs = []
        for d in dirs:
            dfull = os.path.join(dirpath, d)
            if is_link_or_reparse(dfull):
                skipped.append((os.path.relpath(dfull, root).replace(os.sep, '/'), 'symlinked directory'))
                drop.append(dfull)
            else:
                keep_dirs.append(d)
        dirs[:] = keep_dirs
        for name in sorted(files, key=lowfirst):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace(os.sep, '/')
            if rel == 'fastdl.manifest':
                continue
            try:
                st = os.lstat(full)
            except OSError as exc:
                skipped.append((rel, f'stat failed ({exc.strerror or exc})'))
                drop.append(full)
                continue
            if is_reparse_stat(st) or not stat.S_ISREG(st.st_mode):
                skipped.append((rel, 'not a regular file'))
                drop.append(full)
                continue
            if any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in rel):
                skipped.append((rel.encode('unicode_escape').decode(), 'control character in the name'))
                drop.append(full)
                continue
            if not st.st_mode & 0o044:
                skipped.append((rel, 'not readable by the web server (needs read permission for group or others)'))
                drop.append(full)
                continue
            lim = limit_for(rel)
            size = st.st_size
            if lim is None or size == 0 or size > lim:
                skipped.append((rel, 'type/path not allowed' if lim is None else f'size {size} (limit {lim})'))
                drop.append(full)
                continue
            low = rel.lower()
            if low in seen:
                skipped.append((rel, f'differs only in case from {seen[low]}'))
                drop.append(full)
                continue
            h = hashlib.blake2b(digest_size=32)
            n, head, nul, bad_magic = 0, bytearray(), False, False
            text = low.endswith(('.txt', '.res'))
            try:
                with open(full, 'rb', buffering=0) as f:
                    while True:
                        got = f.readinto(buf)
                        if not got:
                            break
                        if len(head) < 16:
                            need = 16 - len(head)
                            head.extend(mv[:min(got, need)])
                            if len(head) >= 12 and not magic_ok(rel, head, size):
                                bad_magic = True
                                break
                        if text and not nul and buf.find(b'\0', 0, got) != -1:
                            nul = True
                            break
                        h.update(mv[:got])
                        n += got
            except OSError as exc:
                skipped.append((rel, f'read failed ({exc.strerror or exc})'))
                drop.append(full)
                continue
            if bad_magic or nul or (len(head) < 12 and not magic_ok(rel, head, size)):
                skipped.append((rel, 'content does not match the file type'))
                drop.append(full)
                continue
            if n != size:
                sys.exit(f'{rel} changed while building the manifest - run again')
            seen[low] = rel
            entries.append((low, h.hexdigest(), size, rel))
    entries.sort(key=lambda e: e[0].encode())       # same order as the client's fdl_path_cmp
    if len(entries) > MAX_ENTRIES:
        sys.exit(f'{len(entries)} files - clients accept at most {MAX_ENTRIES}')
    # serial: increases with every build (time, at least previous + 1); clients refuse a lower one (replay)
    if serial is None:
        serial = int(time.time())
        try:
            serial = max(serial, int(os.environ.get('FASTDL_PREV_SERIAL', '0')) + 1)
        except ValueError:
            pass
    body = b'FASTDL-WON1\n' + f'tree {tree} {serial}\n'.encode() + b''.join(f'{h} {s} {p}\n'.encode() for _, h, s, p in entries)
    data = body + b'sig ' + key.sign(body).hex().encode() + b'\n'
    if len(data) >= MAX_BYTES:
        sys.exit(f'manifest is {len(data)} bytes - clients accept less than {MAX_BYTES}')
    fd, tmp = tempfile.mkstemp(dir=root, prefix='.fastdl.manifest.')
    try:
        with os.fdopen(fd, 'wb') as f:
            fd = -1
            f.write(data)
        os.chmod(tmp, 0o644)
        os.replace(tmp, os.path.join(root, 'fastdl.manifest'))
    except BaseException:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    if prune:
        for p in drop:
            _remove_pruned(p)
        for dirpath, dirs, files in os.walk(root, topdown=False):
            if dirpath != root and not os.listdir(dirpath):
                os.rmdir(dirpath)
    for rel, why in skipped:
        print(f'  skipped {rel}: {why}', file=sys.stderr)
    print(f'{os.path.join(root, "fastdl.manifest")}: {len(entries)} files, {len(data)} bytes, {len(skipped)} skipped; key {pubhex(key)}')


def main(argv=None):
    parser = argparse.ArgumentParser(description='Signed file manifest tool for FastDL-WON.')
    sub = parser.add_subparsers(dest='cmd', required=True)
    p_gen = sub.add_parser('keygen', help='create an Ed25519 key (mode 0600) and print its public key')
    p_gen.add_argument('keyfile')
    p_pub = sub.add_parser('pubkey', help='print the public key (value for sv_won_dlkey)')
    p_pub.add_argument('keyfile')
    p_bld = sub.add_parser('build', help='build and sign WEBROOT/fastdl.manifest')
    p_bld.add_argument('--prune', action='store_true', help='delete files and symlinks not listed in the manifest')
    p_bld.add_argument('webroot')
    p_bld.add_argument('keyfile')
    p_bld.add_argument('tree')
    args = parser.parse_args(argv)
    if args.cmd == 'keygen':
        keygen(args.keyfile)
    elif args.cmd == 'pubkey':
        print(pubhex(load_key(args.keyfile)))
    elif args.cmd == 'build':
        build(args.webroot, args.keyfile, args.tree, prune=args.prune)


if __name__ == '__main__':
    main()
