# PyInstaller build spec:  pyinstaller Yuzu.spec
# Produces a single windowed executable (dist/yuzu.exe on Windows).
from PyInstaller.utils.hooks import collect_data_files

datas = [
    ("images/kali-lite/Dockerfile", "images/kali-lite"),
    ("assets/yuzu.ico", "assets"),
    ("assets/yuzu.png", "assets"),
    ("assets/fonts/JetBrainsMonoNL-Regular.ttf", "assets/fonts"),
    ("assets/fonts/JetBrainsMonoNL-SemiBold.ttf", "assets/fonts"),
    ("assets/fonts/JetBrainsMonoNL-Bold.ttf", "assets/fonts"),
    ("assets/fonts/OFL.txt", "assets/fonts"),
]
datas += collect_data_files("customtkinter")

a = Analysis(
    ["main.py"],
    pathex=["."],
    datas=datas,
    hiddenimports=[],
    excludes=["pytest", "numpy", "PIL.ImageQt"],
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    name="yuzu",
    console=False,
    icon="assets/yuzu.ico",
    upx=False,
)
