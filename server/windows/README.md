# FastDL-WON on Windows WON HLDS

Native Windows tooling for building signed FastDL trees and serving them over HTTP without Docker or WSL.

## Requirements

- Windows WON HLDS (`hlds.exe` 4.1.0.9 or 4.1.1.1, matching HL 1.1.0.9 - 1.1.1.0 and CS Retail 1.4 - 1.5)
- Metamod for Windows (`metamod.dll`, 1.19 - 1.21p38)
- AMX Mod X 1.8.1 for Windows (`amxmodx_mm.dll`, `fakemeta_amxx.dll`)
- Python 3.9+ with `cryptography`:
  ```powershell
  python -m pip install cryptography
  ```
- One open TCP port (27980 by default)

## Setup

### 1. Game server (AMX Mod X)

The compiled `fastdl_won.amxx` bytecode is platform-independent and works unchanged on Windows AMX Mod X 1.8.1.

1. Install Metamod (`addons\metamod\dlls\metamod.dll`) and AMX Mod X 1.8.1 for Windows.
2. Copy `fastdl_won.amxx` to `addons\amxmodx\plugins\`.
3. Add `fastdl_won.amxx` to `addons\amxmodx\configs\plugins.ini`.
4. Ensure `fakemeta` is enabled in `addons\amxmodx\configs\modules.ini`.

To compile `fastdl_won.sma` on Windows from source:

```powershell
C:\hlds\cstrike\addons\amxmodx\scripting\amxxpc.exe -iC:\hlds\cstrike\addons\amxmodx\scripting\include server\amxx\fastdl_won.sma -ofastdl_won.amxx
```

### 2. Configure `.env` and build trees

1. Copy `server\.env.example` to `server\.env` and edit it:
   ```ini
   DATA_DIR=C:\hlds
   FASTDL_TREES="cstrike=cstrike"
   PUBLIC_HOST=your.server.address
   PORT=27980
   ```
   `DATA_DIR` must be on an NTFS volume so game files are hardlinked into `DATA_DIR\fastdl-won\dl\` with no extra disk space. Set `FASTDL_ALLOW_COPY=1` only if the web root must live on a different drive.
2. Build the trees and generate `keys\fastdl.key` + `keys\sv_won_dlkey.cfg`:
   ```powershell
   cd FastDL-WON\server
   python tools\mkfastdl.py build
   ```
   The signing key (`keys\fastdl.key`) is locked down with an NTFS DACL restricted to the current user, `SYSTEM`, and `Administrators`. Back up the `keys\` folder.
3. Add the printed `sv_won_downloadurl` and `sv_won_dlkey` lines to each mod's `server.cfg`, then validate:
   ```powershell
   python tools\mkfastdl.py check
   ```

### 3. Open firewall port and start the HTTP server

Allow inbound TCP on port 27980 (run in an elevated PowerShell):

```powershell
New-NetFirewallRule -DisplayName "FastDL-WON HTTP" -Direction Inbound -Protocol TCP -LocalPort 27980 -Action Allow
```

Start the built-in HTTP server:

```powershell
python tools\fastdl_httpd.py
```

A PowerShell wrapper is also provided (`powershell -ExecutionPolicy Bypass -File .\tools\mkfastdl.ps1 build|check|validate|serve|tree`).

Test from another machine (or locally):

```powershell
curl.exe -i -A "FastDL-WON/1.1" http://your.server.address:27980/cstrike/fastdl.manifest
```

The response should be `200 OK` starting with `FASTDL-WON1`. Opening the URL in a browser without the `FastDL-WON/` User-Agent returns `404` by design.

## Updating maps

After adding or changing maps, models, sounds, or sprites:

```powershell
python tools\mkfastdl.py build           # all trees
python tools\mkfastdl.py build cstrike   # one tree
```

Each tree updates its NTFS directory junction (`dl\<tree>`) in place while keeping the previous generation folder intact, so active downloads finish without interruption. You do not need to restart the HTTP server.

## Running as a background task

To start the HTTP server automatically on Windows boot without keeping a console open, register a Scheduled Task (adjust paths to match your install):

```powershell
$action = New-ScheduledTaskAction -Execute "python.exe" -Argument "C:\FastDL-WON\server\tools\fastdl_httpd.py --env C:\FastDL-WON\server\.env"
$trigger = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName "FastDL-WON-HTTP" -Action $action -Trigger $trigger -RunLevel Limited
```

## Optional: Nginx for Windows

If you prefer Nginx instead of `fastdl_httpd.py`, copy `server\windows\fastdl-nginx.conf`, replace `C:/hlds/fastdl-won` with your path, and run:

```powershell
nginx.exe -c C:\path\to\fastdl-nginx.conf
```

Note that `fastdl_httpd.py` enforces exact case-sensitive matching and blocks NTFS junctions/symlinks inside each tree, whereas Nginx for Windows does not support `disable_symlinks` and matches NTFS paths case-insensitively.
