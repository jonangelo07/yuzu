"""Interactive demo of the guided runner.

    python demo.py --image yuzu-toolbox:latest
    python demo.py --image yuzu-toolbox:latest --mode auto --network lab

Copies this file into the sandbox, walks through a few scripted steps and asks
you before each one. Replace ScriptedProposer with an LLM-backed proposer to
get the real "AI drives, you tap the key" experience.
"""
import argparse
from pathlib import Path

from sandbox import (
    DockerSandbox,
    GuidedRunner,
    NetworkProfile,
    SandboxConfig,
    ScriptedProposer,
    Step,
    terminal_confirm,
)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--image", required=True)
    p.add_argument("--network", choices=[n.value for n in NetworkProfile], default="none")
    p.add_argument("--mode", choices=["step", "auto"], default="step")
    args = p.parse_args()

    config = SandboxConfig(image=args.image, network=NetworkProfile(args.network))
    with DockerSandbox(config) as sbx:
        inside = sbx.copy_in(Path(__file__))
        sbx.snapshot("clean")
        steps = ScriptedProposer([
            Step("id && uname -a", "Check who we are inside the sandbox and what kernel it reports."),
            Step(f"wc -l {inside}", "Count lines in the file you dropped in, to prove it arrived."),
            Step("cat /proc/self/status | grep -i cap", "Show the process capabilities: they should all be zero."),
            Step("rm -rf /work/*", "Deliberately destructive, to show a HIGH risk prompt."),
        ])

        def show(step, result):
            print(result.stdout or result.stderr, end="")
            print(f"\033[2m(exit {result.exit_code}, {result.duration_s}s)\033[0m")

        GuidedRunner(sbx, steps, Path("audit/session.jsonl"), terminal_confirm,
                     mode=args.mode, on_result=show).run()

        if input("\nRewind to the clean snapshot? [y/N] ").lower() == "y":
            sbx.reset("clean")
            print(sbx.exec("ls -la /work").stdout)


if __name__ == "__main__":
    main()
