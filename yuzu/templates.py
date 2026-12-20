"""Ready-made goal prompts per mode.

The app shows these under the goal box. Picking one fills the goal, unless you
have already typed something. {target} is replaced with the first host in the
scope box (or "the target" if the scope is empty).
"""
from __future__ import annotations

TARGET_PLACEHOLDER = "the target"

# mode -> list of (short label, full prompt)
TEMPLATES: dict[str, list[tuple[str, str]]] = {
    "General": [
        ("Explore the box",
         "Show me what tools and languages are available in this sandbox, and the OS version."),
        ("Summarize a file",
         "Read every file in /work and give me a short summary of what each one is."),
    ],
    "Pentest": [
        ("Recon",
         "Do recon on {target}: find open ports, identify the web app and its "
         "technologies, and list interesting endpoints. Do not exploit anything yet."),
        ("Enum web",
         "Enumerate the web application on {target}: map its directories and pages, "
         "find hidden or backup files, and note any endpoints that don't require login."),
        ("Find vulns",
         "Look for common web vulnerabilities on {target} (injection, broken access "
         "control, exposed data). Confirm each finding with evidence before reporting it, "
         "and don't do anything destructive."),
        ("Report",
         "Summarize everything we've found on {target} so far as a findings report: "
         "what each issue is, how serious it is, and how to reproduce it."),
    ],
    "Debug": [
        ("Find the bug",
         "Look at the files I added to /work, run them, read any errors, find the root "
         "cause and apply the smallest fix. Show me the lines you change."),
        ("Explain this code",
         "Read the files in /work and explain what the code does, step by step."),
        ("Make it run",
         "Get the project in /work to build and run. Install what it needs, fix errors as "
         "they come up, and show me the final working command."),
    ],
    "Build": [
        ("Build a script",
         "Build a small Python script in /work that <describe what it should do>, then run "
         "it to prove it works."),
        ("Prototype a tool",
         "Create a command-line tool in /work that <describe it>. Write the code, run it on "
         "an example, and show me the output."),
    ],
    "Analyse file": [
        ("Identify a file",
         "Statically analyse the file I dropped in /work: identify what it is, what it's "
         "made of, and anything suspicious. Do not run it."),
        ("Inspect a binary",
         "Inspect the binary in /work with file, strings and readelf/objdump. Tell me what "
         "it appears to do, based only on static analysis. Do not execute it."),
    ],
}


def first_target(scope: str) -> str:
    for line in scope.splitlines():
        host = line.strip()
        if host:
            return host
    return TARGET_PLACEHOLDER


def fill(prompt: str, scope: str) -> str:
    return prompt.replace("{target}", first_target(scope))
