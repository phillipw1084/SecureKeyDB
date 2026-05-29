# SecureKeyDB.spec  --  PyInstaller build specification
# Run with:  pyinstaller SecureKeyDB.spec

import sys

block_cipher = None

a = Analysis(
    ["crypto_key_storage_qt.py"],
    pathex=[],
    binaries=[],
    # Bundle the icon so the app can load it at runtime (find_icon_path).
    datas=[("DatabaseProject.ico", ".")],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="SecureKeyDB",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,          # no console window
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    # Embed DatabaseProject.ico as the Windows EXE icon (resource ID 1).
    icon="DatabaseProject.ico",
)
