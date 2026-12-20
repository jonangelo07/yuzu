# yuzu

![yuzu](assets/yuzu.png)

An AI-guided sandbox for security work. A Windows desktop app where Claude drives a locked-down Linux sandbox for you.
You give it a goal, it suggests one command at a time with an explanation, and
you press **Enter** to run it. No copy-pasting. Every step goes into an audit log.

**Modes:** General · Pentest (scope-limited, with built-in lab targets) · Debug (drop in your files) · Build (write and run code) · Analyse file (static analysis, never runs the file)

## Get the .exe (GitHub Actions)

1. Create a new GitHub repo and push this folder to it:
   ```
   git init && git add . && git commit -m "yuzu"
   git branch -M main
   git remote add origin https://github.com/<you>/yuzu.git
   git push -u origin main
   ```
2. Open the repo's **Actions** tab. The *build yuzu* workflow runs the tests on Linux (with real Docker), builds `yuzu.exe` on Windows, and checks the .exe opens.
3. Download it from the run's **Artifacts** (`yuzu-windows`).
4. For a proper release, push a tag: `git tag v0.1.0 && git push --tags`. The .exe and its SHA-256 checksum get attached to a GitHub Release.

Windows SmartScreen will warn the first time because the .exe isn't code-signed. That's expected for a personal build.

## AI: your Claude login or an API key

yuzu can get its AI from either place (switch in **settings → ai via**):

- **claude code login** (default): uses your Claude Pro/Max plan through the official Claude Code app. No API key and no separate bill. Install it once in PowerShell, then sign in:
  ```
  irm https://claude.ai/install.ps1 | iex
  claude
  ```
  yuzu runs Claude Code with **every tool disabled**, no MCP servers, and an empty working folder. It can only reply with a suggested command, which then runs in the sandbox after you approve it.
- **api key**: pay-per-use key from platform.claude.com.

Sandbox features (file drop, snapshots, lab targets, your own commands) work without any AI at all.

## First run

1. Install and start **Docker Desktop** (WSL 2 backend).
2. Install Claude Code and sign in (above), or put an API key in **settings**.
3. Click **Start sandbox**. The first time, it offers to build the Kali toolbox image (about 2–3 GB, 10–20 minutes).
4. Pick a mode, type a goal, click **Start AI**.

### Using it

| You want to… | Do this |
|---|---|
| Approve the suggested command | **Enter** (or Run). Edit the command first if you like. |
| Reject it | **Esc** (or Skip). The AI adapts. |
| Let safe commands run by themselves | Turn on **Auto-run low risk**. MEDIUM and HIGH still ask. |
| Steer the AI mid-task or ask a follow-up | Type in **Message the AI**. |
| Run your own command | Type in the `$` box under the terminal. The AI sees it too. |
| Work on your own files | **Add files / Add folder** copies them into `/work`. |
| Get results out | **Export…**, then pick a sandbox path and a folder on your PC. |
| Try something risky safely | **Snapshot** first, then **Rewind** if it goes wrong. |
| Practise pentesting | Set Network to **lab**, start the sandbox, **Launch lab target** (Juice Shop or DVWA). It's added to the scope automatically. |

## Safety model

**Enforced outside the AI (it can't change these):**
- Sandbox runs as a normal user with every Linux capability dropped (except NET_RAW for nmap, if you allow it), no sudo, `no-new-privileges`, and memory, CPU and process limits.
- Network is fixed at start. `none` = no network. `lab` = an isolated Docker network with no route to the internet, holding only your lab targets. `open` = full internet.
- Files you export are extracted with path-traversal protection. Files you add skip links and device files.
- HIGH-risk commands (deletes, pipe-to-shell, exploitation tools, reverse shells) always need your key press, even in auto mode.
- The API key is encrypted with Windows DPAPI, so it only decrypts for your Windows account.
- Audit log of everything per session: `%APPDATA%\yuzu\audit\`.

**Know these limits:**
1. **Containers share a kernel** (with Docker Desktop's WSL 2 VM, not Windows itself, which helps). It's still not a wall for real malware. Don't run live samples until a VM backend exists. *Analyse file* mode only inspects files without running them.
2. **`open` network means full internet.** Use `lab` for anything aimed at targets.
3. **Scope is your responsibility.** Only test systems you own or have written permission to test. The lab network enforces this for lab targets. With `open`, the AI is told the scope but the network doesn't enforce it.
4. **Prompt injection:** targets can return text meant to steer the AI. The model is told to treat output as untrusted, and HIGH-risk steps always need you, but read what you approve.
5. Command output is sent to the Anthropic API, so don't run it against data you're not allowed to share.

## Develop

```
pip install -r requirements.txt pytest pyinstaller
python main.py                  # run from source
pytest -q tests                 # 34 tests; Docker ones need Linux + Docker
pyinstaller yuzu.spec
dist\yuzu.exe --selftest
```

| Path | What |
|---|---|
| `yuzu/app.py` | The desktop window (customtkinter) |
| `yuzu/theme.py` | Palette, dark theme and bundled font |
| `yuzu/ai.py` | Claude proposer: Messages API with forced tool use |
| `yuzu/settings.py` | Settings and DPAPI key encryption |
| `sandbox/` | Sandbox interface, hardened Docker backend, guided runner, risk rules |
| `images/kali-lite/Dockerfile` | Toolbox image, bundled into the .exe |
| `.github/workflows/build.yml` | Test → build .exe → release |

**Look:** monospace everywhere (JetBrains Mono, bundled under the SIL Open Font License in `assets/fonts/OFL.txt`), near-black panels, one yuzu-yellow accent. Colours live in `yuzu/theme.py`.

**Next:** VM backend (QEMU/Hyper-V) for malware detonation, report export from the audit log, more lab targets, Mantis multiscanner integration.
