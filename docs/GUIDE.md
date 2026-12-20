# yuzu guide

How to set up and use yuzu. This is the same guide that's built into the app (the **guide** button).

## What yuzu is

yuzu runs a throwaway Linux sandbox and lets Claude drive it one command at a time. You give a goal; Claude proposes a command with an explanation and a risk level; you press Enter to run it (or edit it, or skip it). Nothing runs until you approve it.

## Modes

general: anything.  
pentest: recon and testing against hosts you put in the scope box. Comes with practice targets (Juice Shop, DVWA).  
debug: drop in your own files; Claude runs them, reads errors and fixes them.  
build: write and run code from scratch.  
analyse: inspect a suspicious file statically. It never runs the file.

## Templates

Under the goal box are ready-made prompts for the current mode. Click one to fill the goal. In pentest mode they fill in the first host from your scope automatically.

## Network

Set this before starting the sandbox:  
none: no network at all.  
lab: only the isolated lab network, where your practice targets live. No internet.  
open: full internet (for installing packages). Don't aim this at targets.

## Approving commands

Each command shows a risk colour. Enter runs it, Esc skips it, and you can edit it first. 'auto-run low risk' runs only the safe ones by itself; medium and high always ask you. Risk is rated by both built-in rules and the AI, and the higher of the two wins.

## Files and snapshots

Drag files onto the window, or use + files / + folder, to copy them into /work. 'export' saves something from the sandbox back to your PC. 'snapshot' saves the sandbox state; 'rewind' returns to a snapshot or the clean image.

## Practice pentest

Set net to lab, start the sandbox, click 'launch lab target', pick a template, and start the AI. Only ever test systems you own or have written permission to test.

## Safety

The sandbox runs unprivileged, with no sudo and strict limits. It shares the host kernel, so don't run real malware in it; use 'analyse' for suspicious files. Command output is sent to Claude, so don't use yuzu on data you can't share.
