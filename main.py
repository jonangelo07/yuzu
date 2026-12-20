"""Entry point for yuzu (also the PyInstaller entry).

    yuzu.exe              start the app
    yuzu.exe --selftest   check the build: bundled files, key encryption,
                                     and that the window opens; exit code 0 = OK
"""
import sys


def selftest() -> int:
    import os
    import tempfile
    import traceback
    from pathlib import Path

    log = Path(tempfile.gettempdir()) / "yuzu-selftest.log"
    try:
        os.environ["APPDATA"] = os.environ["XDG_CONFIG_HOME"] = tempfile.mkdtemp()
        from yuzu.app import App, resource
        from yuzu.settings import Settings

        for rel in ("images/kali-lite/Dockerfile", "assets/yuzu.ico", "assets/fonts/JetBrainsMonoNL-Regular.ttf"):
            assert resource(rel).is_file(), f"missing bundled file {rel}"
        s = Settings(api_key="sk-ant-selftest")
        s.save()
        assert "sk-ant-selftest" not in Settings.path().read_text() or sys.platform != "win32", \
            "API key stored in plain text"
        assert Settings.load().api_key == "sk-ant-selftest", "API key didn't round-trip"

        app = App()
        app.update()
        app.after(500, app.destroy)
        app.mainloop()
        log.write_text("OK\n")
        return 0
    except Exception:
        log.write_text(traceback.format_exc())
        return 1


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(selftest())
    from yuzu.app import main
    main()
