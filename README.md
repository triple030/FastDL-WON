# FastDL-WON

HTTP FastDL for **Half-Life WON** and **Counter-Strike Retail** on WON servers.

Instead of in-game downloads at ~8 KB/s, FastDL-WON downloads maps, models, sounds, sprites, and WADs from a web server in seconds.

Not compatible with Steam, Non-Steam, or Xash3D.

![Counter-Strike 1.5 WON downloading de_nuke.bsp and jos.wad via FastDL-WON](docs/fastdl-cs15-ingame.png)

## Players

Download the latest release zip from the **Releases** page and drop one of the two files into your Half-Life / Counter-Strike main folder (next to `hl.exe` or `cstrike.exe`):

| File | Works on | Notes |
|---|---|---|
| `wsock32.dll` | HL 1.0.0.5 - 1.1.1.0, CS Retail 1.0 - 1.5 | Works on every WON version and loads right at startup. Required for HL < 1.1.0.8 and CS 1.0 - 1.3. |
| `fastdl.asi` | HL 1.1.0.8 - 1.1.1.0, CS Retail 1.4 - 1.5 | Alternative method loaded by the Miles Sound System (`Mss32.dll`). |

Having both files in the folder is harmless (only one activates).

1. Copy `wsock32.dll` or `fastdl.asi` next to `hl.exe` / `cstrike.exe`.
2. Make sure downloads are enabled in the console: `cl_allowdownload 1`
3. Join a server that supports FastDL-WON. The console prints `fastdl: ...` lines while downloading.

To remove it, just delete the file. Nothing in the game is modified.

## Compatibility

- **OS (Client):** Windows XP to Windows 11 (Windows XP has no TLS 1.2, so XP clients fall back to normal downloads on HTTPS servers).
- **Clients:** Half-Life WON 1.0.0.5 - 1.1.1.0 and Counter-Strike Retail 1.0 - 1.5 (`hw.dll` and `sw.dll`).
- **Servers (Linux and Windows WON HLDS):**

| Linux HLDS | Windows HLDS | Clients | Notes |
|---|---|---|---|
| 3.1.1.1e | 4.1.1.1 | HL 1.1.1.0, CS Retail 1.5 | Works out of the box. |
| 3.1.0.9 | 4.1.0.9 | HL 1.1.0.9, CS Retail 1.4 | Start CS servers with `-insecure` (otherwise HLDS loops trying to fetch a dead security module). |
| 3.1.0.4 - 3.1.0.8 | - | HL 1.1.0.4 - 1.1.0.8, CS Retail 1.0 - 1.3 | Linux: replace Metamod with [server/metamod-oldengine/metamod.so](server/metamod-oldengine/README.md), otherwise AMX Mod X crashes on player connect. Windows 4.1.0.4 - 4.1.0.8 is not covered by `metamod-oldengine`. |
| 1.0.x (<= 3.0.1.6) | 1.0.x | HL 1.0.0.5 - 1.0.1.6 | Cannot run AMX Mod X. Planned via **reHLDSWON** (a ReHLDS fork for WON with FastDL built in). |

## Server Setup

### Requirements

- **Linux:** WON HLDS (3.1.0.4 - 3.1.1.1e), Metamod (1.19 - 1.21p38, or `server/metamod-oldengine/metamod.so` on 3.1.0.4 - 3.1.0.8), AMX Mod X 1.8.1 for Linux (tested with 1.8.1.3746) with `fakemeta` enabled, Docker with Compose 2.20+ (`docker compose version`)
- **Windows:** WON HLDS (`hlds.exe` 4.1.0.9 or 4.1.1.1), Metamod for Windows (1.19 - 1.21p38), AMX Mod X 1.8.1 for Windows with `fakemeta` enabled, Python 3.9+ with `cryptography` (`python -m pip install cryptography`), NTFS volume for hardlinks
- One open TCP port (27980 by default)

### 1. Game server (AMX Mod X)

Do this for each mod you want FastDL on (`fastdl_won.amxx` is platform-independent and works on both Linux and Windows AMX Mod X 1.8.1):

1. Install Metamod and AMX Mod X 1.8.1 as usual.
2. Copy `fastdl_won.amxx` from the release zip to `addons/amxmodx/plugins/`.
3. Add `fastdl_won.amxx` to `addons/amxmodx/configs/plugins.ini`.
4. Make sure `fakemeta` is enabled in `addons/amxmodx/configs/modules.ini`.

### 2. Web server

The server builder hardlinks allowed game files into a web tree and writes a signed `fastdl.manifest`. On Linux this runs as a Docker Compose stack with Nginx (`FastDL-WON-*-server.zip`), on Windows it runs natively via Python (`FastDL-WON-*-server-windows.zip`).

#### Option A: Standalone

1. Unpack the release zip and create `.env` in `server/`:
   ```bash
   cd FastDL-WON/server
   cp .env.example .env
   ```
2. Edit `.env` (example for CS 1.5 and CS 1.3 under `/home/hluser/hlds`):
   ```ini
   DATA_DIR=/home/hluser/hlds
   FASTDL_TREES="cstrike=cstrike cstrk13=cstrk13"
   PUBLIC_HOST=your.server.address
   PORT=27980
   ```
   - `DATA_DIR` is the folder containing your mod folders. FastDL-WON writes its web tree and logs into `DATA_DIR/fastdl-won/` using hardlinks (no extra disk space, same filesystem required).
   - `DATA_DIR` must belong to your non-root HLDS user (the build refuses to run as root). If it belongs to root, `chown` it or set `FASTDL_UID` and `FASTDL_GID` in `.env` (`id hluser`).
3. Start it and print the config lines for `server.cfg`:
   ```bash
   docker compose up -d
   cat keys/sv_won_dlkey.cfg
   ```

#### Option B: With Ch0wW's docker-hlds-won2

[docker-hlds-won2](https://github.com/Ch0wW/docker-hlds-won2) already ships Metamod, so step 1 only needs AMX Mod X and `fastdl_won.amxx` inside `config/<mod>`.

1. Copy `server/` into `docker-hlds-won2/fastdl-won/`:
   ```bash
   cp -r FastDL-WON/server ~/docker-hlds-won2/fastdl-won
   cd ~/docker-hlds-won2/fastdl-won
   cp .env.example .env
   ```
2. Set `FASTDL_TREES`, `PUBLIC_HOST`, and `PORT` in `.env`. Leave `DATA_DIR` commented out (it defaults to `../config`).
3. Add this to the top of `~/docker-hlds-won2/docker-compose.override.yml`:
   ```yaml
   include:
     - fastdl-won/docker-compose.yml
   ```
4. From `~/docker-hlds-won2`, start it and read the generated `server.cfg` lines:
   ```bash
   docker compose up -d
   cat fastdl-won/keys/sv_won_dlkey.cfg
   ```

#### Option C: Windows WON HLDS (native, no Docker)

1. Unpack `FastDL-WON-*-server-windows.zip` from the **Releases** page and install `cryptography` for Python 3:
   ```powershell
   python -m pip install cryptography
   ```
2. Copy `server\.env.example` to `server\.env` and edit it (example for CS 1.5 under `C:\hlds`):
   ```ini
   DATA_DIR=C:\hlds
   FASTDL_TREES="cstrike=cstrike"
   PUBLIC_HOST=your.server.address
   PORT=27980
   ```
   `DATA_DIR` must be on an NTFS volume so game files are hardlinked into `DATA_DIR\fastdl-won\dl\` without extra disk space.
3. Build the tree, generate `keys\fastdl.key` (with NTFS ACLs restricted to the current user, `SYSTEM`, and `Administrators`), and start the HTTP server:
   ```powershell
   cd FastDL-WON\server
   python tools\mkfastdl.py build
   python tools\fastdl_httpd.py
   ```
   Or use the PowerShell wrapper (`powershell -ExecutionPolicy Bypass -File .\tools\mkfastdl.ps1 build`, `check`, `serve`). See [server/windows/README.md](server/windows/README.md) for Windows Firewall rules, running `fastdl_httpd.py` as a Scheduled Task, and the optional Nginx for Windows config (`server/windows/fastdl-nginx.conf`).

Back up the `keys/` folder. If you lose `fastdl.key`, a new key is generated and you have to update `sv_won_dlkey` in every `server.cfg`.

### 3. Configure server.cfg and check

1. Put the two generated lines into each mod's `server.cfg`:
   ```cfg
   sv_won_downloadurl "http://your.server.address:27980/cstrike"
   sv_won_dlkey "<64 lowercase hex digits>"
   ```
   Use the public IP or domain players connect to, never localhost, 127.0.0.1, or 172.17.x.x. The last path segment must match the tree name in `FASTDL_TREES` (case-sensitive).
2. Change the map or restart HLDS, then check the server console with `fastdl_status`.
3. Validate the config:
   ```bash
   docker compose run --rm build check     # Linux (Docker)
   python tools\mkfastdl.py check          # Windows
   ```
4. Test from another machine that the port is reachable:
   ```bash
   curl -i -A "FastDL-WON/1.2" http://your.server.address:27980/cstrike/fastdl.manifest
   ```
   You should get 200 OK starting with `FASTDL-WON1`.

![FastDL-WON manifest response and client fastdl.log output](docs/fastdl-terminal.png)

### Updating maps

After adding or changing maps, models, sounds, or sprites:

```bash
docker compose run --rm build build           # Linux: all trees
docker compose run --rm build build cstrike   # Linux: one tree
python tools\mkfastdl.py build                # Windows: all trees
python tools\mkfastdl.py build cstrike        # Windows: one tree
```

New trees swap in atomically while keeping the previous generation around, so players mid-download are not cut off.

### Multiple servers

List all mods in `FASTDL_TREES`. One Nginx instance serves all of them:

```ini
FASTDL_TREES="cstrike=cstrike dm=cstrike_dm gungame=cstrike_gungame"
```

All mod folders must live under `DATA_DIR`. `keys/sv_won_dlkey.cfg` outputs a URL/key pair for each tree.

### HTTPS (optional)

Plain HTTP is already protected against tampering via the signed manifest. If you still want HTTPS:

1. Copy `fullchain.pem` and `privkey.pem` as regular files (readable by UID 101) into a folder of their own. Do **not** point `TLS_DIR` at `/etc/letsencrypt/live` (its symlinks point outside the mount). With Let's Encrypt, copy them in a renewal hook and run `docker exec fastdl-won nginx -s reload`.
2. Add to `.env`:
   ```ini
   TLS_DIR=/path/to/fastdl-tls
   TLS_PORT=443
   COMPOSE_FILE=docker-compose.yml:docker-compose.tls.yml
   ```
   With docker-hlds-won2, skip `COMPOSE_FILE` and change your `include:` to:
   ```yaml
   include:
     - path: [fastdl-won/docker-compose.yml, fastdl-won/docker-compose.tls.yml]
   ```
3. Open `TLS_PORT`, run `docker compose up -d`, and use https:// in `sv_won_downloadurl`. Note that Windows XP clients cannot use HTTPS and will fall back to normal downloads.

## How it works

The AMXX plugin puts `sv_won_downloadurl` and `sv_won_dlkey` (the server's Ed25519 public key) into serverinfo. When a client connects and needs a missing file, the plugin fetches `<url>/fastdl.manifest`, checks the Ed25519 signature against `sv_won_dlkey`, and downloads the file over HTTP only if it is listed and its size, BLAKE2b-256 hash, and file header match.

The client also blocks unsafe downloads (like .cfg, .dll, .exe, .asi, `..` paths, or server-pushed files via `Netchan_CopyFileFragments`) even when FastDL is not used, and caps HTTP transfers with strict timeouts so a slow web server cannot hang the game.

### Allowed file types

Files outside these directories or size limits are skipped during build (see `DATA_DIR/fastdl-won/dl/.<tree>.skipped`):

| Path | Subdirs | Extensions | Max size |
|---|---|---|---|
| `<mod>/` | No | .wad | 64 MB |
| `maps/` | No | .bsp / .res, .txt | 64 MB / 256 KB |
| `models/` | Yes | .mdl / .bmp | 32 MB / 4 MB |
| `sound/` | Yes | .wav / .mp3 | 16 MB / 32 MB |
| `media/` | Yes | .mp3 | 32 MB |
| `sprites/` | Yes | .spr / .txt | 8 MB / 256 KB |
| `gfx/` | Yes | .tga, .bmp | 16 MB |
| `overviews/` | No | .bmp, .tga / .txt | 4 MB / 256 KB |

## Troubleshooting

- **Opening the URL in a browser gives 404:** Intended. The HTTP server (Nginx or `fastdl_httpd.py`) only serves requests with a FastDL-WON User-Agent and has directory listing off. Use the `curl` command from step 3 to test.
- **Players still download slowly:**
  - Check that port 27980 (TCP) is open in your firewall using the `curl` command from another machine.
  - Run `docker compose run --rm build check` (Linux) or `python tools\mkfastdl.py check` (Windows) to catch bad URLs, wrong case, or mismatched keys in `server.cfg`.
  - Check `fastdl_status` in the HLDS console (`mode: plugin`, both keys shown under serverinfo).
  - On the client, check the console (`fastdl:` lines) and `fastdl.log` next to `hl.exe`. Create an empty `fastdl.debug` file next to `hl.exe` for verbose logging.
  - Make sure `cl_allowdownload 1` is set on the client.
- **A specific file is missing from FastDL:** Check `DATA_DIR/fastdl-won/dl/.<tree>.skipped` for why it was skipped.
- **Disable FastDL without unloading the plugin:** Set `fastdl_won_enable 0`.

## Building from source & tests

```bash
client/build.sh                                                       # fastdl.asi + wsock32.dll
AMXX_SCRIPTING=/path/to/amxmodx/scripting server/amxx/build.sh        # fastdl_won.amxx
server/metamod-oldengine/build.sh                                     # metamod.so (HLDS 3.1.0.4-3.1.0.8)

client/test/run.sh                                                    # client core unit tests (ASan/UBSan)
client/test/fuzz.sh 300                                               # libFuzzer (fuzz_core / fuzz_review / fuzz_cbuf)
python3 -I server/tools/test_fastdl_manifest.py                       # manifest & mkfastdl tests
python3 -I server/tools/test_review2.py                               # negative builder tests
python3 -I server/tools/test_windows_server.py                        # Windows builder & HTTP server tests
server/web/test_nginx.sh                                              # nginx security tests
```

## License

GPLv3 ([LICENSE](LICENSE)). Includes Monocypher (BSD-2-Clause / CC0).
