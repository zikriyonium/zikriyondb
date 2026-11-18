# ZikriyonDB for Windows — one .exe, branded, Store-ready

## 1. Extract over the repo

```bash
cd /opt/zikriyondb-src
unzip -o /path/to/zikriyondb-windows-app.zip
python3 scripts/apply-windows.py      # adds [[bin]] zikriyondb + winres build-dep
```

What lands where:

| File | Purpose |
|---|---|
| `crates/zdb-server/src/bin/zikriyondb.rs` | the app: starts the server, opens Studio, first run creates the database |
| `crates/zdb-server/build.rs` | embeds `logo.ico` + product/company/version into the exe |
| `crates/zdb-server/assets/logo.ico` | icon in 7 sizes (16 → 256) |
| `packaging/windows/Package.appxmanifest` | MSIX identity `in.zeaipc.zikriyonium.zikriyondb.w` |
| `packaging/windows/Assets/*.png` | Store tiles (44, 50, 71, 150, 310, wide) |
| `scripts/build-windows.sh` | builds the exe (and optionally the MSIX layout) |

## 2. Build

```bash
sudo apt-get install -y gcc-mingw-w64-x86-64 binutils-mingw-w64-x86-64
bash scripts/build-windows.sh
```

Result: `dist/windows/ZikriyonDB.exe` — a single statically linked file, your icon in
Explorer/taskbar, and version info (Product name, Company, Copyright) in Properties → Details.

## 3. Run it on Windows

Double-click `ZikriyonDB.exe`:

* first run creates `%LOCALAPPDATA%\ZikriyonDB\` (database, config, backups) and prints the
  ADMIN key — copy it somewhere safe, it is shown once
* the browser opens `http://127.0.0.1:7860/studio`
* Ctrl+C (or closing the window) stops the server

## 4. MSIX (for the Microsoft Store)

```bash
MSIX=1 bash scripts/build-windows.sh      # lays out dist/msix/
```

Then, on a machine with the Windows SDK:

```
makeappx pack /d dist\msix /p dist\ZikriyonDB_0.1.0-beta.1_x64.msix
signtool sign /fd SHA256 /a /f your.pfx dist\ZikriyonDB_0.1.0-beta.1_x64.msix
```

Store checklist:

1. Partner Center → create app → copy the **exact** `Publisher` (CN=...) into
   `packaging/windows/Package.appxmanifest`, replacing `CN=REPLACE_WITH_PARTNER_CENTER_PUBLISHER`.
2. Identity `Name` must stay `in.zeaipc.zikriyonium.zikriyondb.w`.
3. `runFullTrust` capability needs a short justification in the submission form.
4. Upload the signed `.msix`; the Store signs it again with your publisher identity.

## 5. Known limits of this build

* The console window stays visible (that is where the ADMIN key appears). A tray-icon build
  without a console is the next step.
* Only `zikriyon-relay.exe` is missing from the zip — the relay is a server component, not
  part of the desktop app.
* This is a beta: the manifest, icon and packaging are ready, but crash/large-data testing and
  an independent security review are still outstanding before a stable tag.
