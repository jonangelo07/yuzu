<p align="center">
  <img src="assets/yuzu.png" width="96" alt="yuzu icon">
</p>

<h1 align="center">yuzu</h1>

<p align="center">
  <b>An AI-guided sandbox for security work.</b><br>
  Claude suggests one command at a time, you press <kbd>Enter</kbd>, it runs in a locked-down Linux box. No copy-pasting.
</p>

<p align="center">
  <a href="https://github.com/jonangelo07/yuzu/releases/latest/download/yuzu.exe"><b>⬇ Download yuzu.exe for Windows</b></a>
  &nbsp;·&nbsp;
  <a href="https://github.com/jonangelo07/yuzu/releases/latest">All releases</a>
</p>

![yuzu running recon against OWASP Juice Shop](docs/screenshot.png)

## What it does

You give yuzu a goal. Claude proposes the next shell command with a plain explanation and a risk rating; you approve it with <kbd>Enter</kbd> (or edit it, or skip it with <kbd>Esc</kbd>), and it runs inside a disposable sandbox. The output goes back to Claude, which picks the next step.

| Mode | For |
|---|---|
| **pentest** | Recon and testing against hosts in your scope, with built-in practice targets (OWASP Juice Shop, DVWA) |
| **debug** | Drop in your own files or project; it runs them, reads the errors and fixes them |
| **build** | Write and run code from scratch inside the sandbox |
| **analyse** | Static analysis of a suspicious file. It inspects the file but never runs it |
| **general** | Anything else |

Also included:
- **Templates:** one-click starter prompts per mode (pentest ones fill in your scope target automatically)
- **Setup checklist & guide:** a first-run checklist that verifies Docker, your AI backend, sign-in and the toolbox image, plus a built-in [guide](docs/GUIDE.md)
- **Your own commands** in the terminal box (the AI sees those too)
- **Drag-and-drop:** drop files anywhere onto the window to copy them into the sandbox
- **Files in and out:** add files or folders from your PC; export results back
- **Snapshots:** save the sandbox state and rewind if something goes wrong
- **Session reports:** save a Markdown write-up of the whole session (goals, commands, findings)
- **Audit log:** every proposal, decision and output saved per session (JSONL)
- **A Kali-based toolbox:** nmap, ffuf, gobuster, sqlmap, nikto, whatweb, gdb, radare2, binwalk, Python and build tools

## Requirements

- **Windows 10 or 11**, 64-bit
- **[Docker Desktop](https://www.docker.com/products/docker-desktop/)** (free for personal use; larger companies need a paid plan)
- For the AI, **one** of:
  - a **Claude Pro or Max** plan with [Claude Code](https://code.claude.com/docs/en/setup) installed and signed in (no extra bill), or
  - an **Anthropic API key** from [platform.claude.com](https://platform.claude.com) (pay per use)

The sandbox, file transfer, snapshots and lab targets all work without any AI.

## Quick start

1. **Download** [`yuzu.exe`](https://github.com/jonangelo07/yuzu/releases/latest/download/yuzu.exe). No installer: put it in any folder and double-click it.
   Windows SmartScreen will warn you the first time because the exe isn't code-signed: click **More info → Run anyway**.
2. **Install Docker Desktop**, open it, skip the sign-in, and wait for **Engine running**.
   *Tip:* to keep it off your C: drive, open Docker Desktop → Settings → Resources → Advanced → **Disk image location** and pick a folder on another drive before you build anything.
3. **Connect the AI.** For a Pro/Max plan, open PowerShell and run:
   ```powershell
   irm https://claude.ai/install.ps1 | iex
   ```
   Open a new PowerShell window, run `claude`, sign in with your Claude account, then type `/exit`.
   For an API key instead, choose **api key** in yuzu's settings and paste it there.
4. **Start yuzu** → **▶ start sandbox**. The first time, it offers to build the toolbox image (about 2–3 GB download, 5–20 minutes). After that it starts in seconds.

### Try it: practice pentest
1. Set **net** to `lab`, start the sandbox, and click **launch lab target** (Juice Shop).
2. Goal: `Do recon on juiceshop: find open ports, identify the web app and its technologies, and list interesting endpoints.`
3. Click **start ai** and approve each step.

## Safety model

**Enforced by the sandbox, outside the AI's control**
- Runs as an unprivileged user with every Linux capability dropped (except raw sockets for nmap, which you can turn off), no sudo, `no-new-privileges`, and memory, CPU and process limits.
- Network is fixed when the sandbox starts: `none` (no network), `lab` (an isolated network holding only your lab targets, with no route to the internet) or `open` (full internet).
- Files you export are extracted with path-traversal protection, and links and device files are never copied in.
- Sandboxes, their snapshots and lab targets are deleted when you stop them or close yuzu; leftovers from a crash are removed on the next start.

**Enforced by yuzu**
- Every command gets a risk rating. Both pattern rules and the AI rate it, and **the higher rating wins**. Deletes, overwrites, exploitation tools and reverse shells are high risk and **always ask**, even in auto-run mode.
- With a Claude login, yuzu starts Claude Code with **all of its own tools disabled**, no MCP servers and an empty working folder, so Claude can only *suggest* commands; they only ever run inside the sandbox after you approve them.
- An API key is stored encrypted with your Windows account (DPAPI).

**Limits to know**
- Containers share a kernel (Docker Desktop's WSL 2 VM, not Windows itself). That's fine for labs, building and debugging, but **don't run live malware** with this version. *analyse* mode only inspects files.
- The `open` network profile has full internet access. Use `lab` for anything aimed at targets.
- Command output is sent to Claude, so don't use yuzu on data you're not allowed to share.
- **Only test systems you own or have written permission to test.**

## Troubleshooting

| Problem | Fix |
|---|---|
| **✕ docker** in the top bar | Start Docker Desktop, wait for *Engine running*, then click the docker label to recheck |
| `claude` not recognized in PowerShell | Open a **new** PowerShell window. If it still fails, add `%USERPROFILE%\.local\bin` to your PATH (yuzu finds it there anyway) |
| Settings says *claude code not found* | Install Claude Code (Quick start step 3) and restart yuzu |
| AI says *isn't signed in* | Run `claude` in PowerShell and sign in again |
| Docker is using disk space | `docker system df` shows usage; `docker builder prune -f` clears build cache; Docker Desktop → Troubleshoot → *Clean / Purge data* resets everything |

Settings live in `%APPDATA%\yuzu`; audit logs default to `%APPDATA%\yuzu\audit` (changeable in settings).

## Verify your download

Each release includes `yuzu.exe.sha256`. In PowerShell:
```powershell
(Get-FileHash .\yuzu.exe -Algorithm SHA256).Hash
```
The value should match the one in `yuzu.exe.sha256`.

## Build from source

```bash
pip install -r requirements.txt pytest pyinstaller
python main.py                  # run from source
pytest -q                       # tests (the Docker ones need Linux + Docker)
pyinstaller yuzu.spec           # builds dist/yuzu.exe on Windows
dist\yuzu.exe --selftest        # checks the build
```

Every push runs the tests, builds and checks the real Kali toolbox image, and builds the Windows exe in GitHub Actions. When the `VERSION` in `yuzu/app.py` changes, the build publishes a new release automatically.

| Path | What |
|---|---|
| `yuzu/app.py` | The desktop window (customtkinter) |
| `yuzu/theme.py` | Palette, dark theme, bundled font |
| `yuzu/ai.py` | Claude proposers: API (forced tool use) and Claude Code (`claude -p`, tools disabled) |
| `yuzu/settings.py` | Settings and DPAPI key encryption |
| `sandbox/` | Sandbox interface, hardened Docker backend, guided runner, risk rules |
| `images/kali-lite/Dockerfile` | The toolbox image, bundled into the exe |
| `.github/workflows/build.yml` | Test → image check → exe → release |

## Roadmap

- VM backend (QEMU / Hyper-V) for safe malware detonation
- Integration with the Mantis multi-engine file scanner
- Report export from the audit log
- More lab targets

## License

[MIT](LICENSE). Bundles [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono) under the SIL Open Font License ([`assets/fonts/OFL.txt`](assets/fonts/OFL.txt)).
