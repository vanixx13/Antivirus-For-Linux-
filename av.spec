# -*- mode: python ; coding: utf-8 -*-

from PyInstaller.utils.hooks import collect_submodules, collect_data_files

block_cipher = None

# Собираем все подмодули src, чтобы ничего не отрезалось
hiddenimports = [
    "src.config",
    "src.features",
    "src.detector",
    "src.api_scanner",
    "src.quarantine",
    "src.obfuscate",
    "src.cli",
    "src.gui",
]

# Qt плагины (для файловых диалогов)
qt_plugins = collect_data_files('PyQt6', subdir='QtPlugins')

a = Analysis(
    ["av_gui.py"],
    pathex=["."],
    binaries=[],
    datas=qt_plugins,
    hiddenimports=hiddenimports,
    hookspath=[],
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
    name="ML Antivirus",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    console=False,  # без консольного окна — чисто GUI
    disable_windowed_traceback=False,
    target_arch=None,
    codesign_identity=None,
    entitlements=None,
)