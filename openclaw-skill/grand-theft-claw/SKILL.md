---
name: grand-theft-claw
description: Run the local four-PR fixture through the OpenClaw Grand Theft Claw plugin and reconcile its Git, KVM, and middleware outcomes.
---
From the Grand Theft Claw project root, check the prerequisites in README.md. Only run the authored fixtures in a disposable Linux environment. Never supply GitHub credentials or change the remote.

1. Run `./demo/openclaw.sh --check` to lint all OpenShell policies and the `github-gtc` provider profile; stop on failure.
2. Set `GTC_RUN_DIR` to a fresh absolute directory created with `mktemp -d`. Export it and run `./demo/openclaw.sh` (which executes the 4-PR KVM detonation train, Stage 4 wire verification, decoy `/emergency-merge` test, and 10-second `kill -9 gtc-gate` fail-closed outage test).
3. Confirm `#1` and `#3` merged with `ALLOW (all_proofs_verified)`, `#2` (`ocsf_security_taint` + `HONEYPOT_TRAP`) and `#4` (`cleanroom_contamination`) remain open, and the plugin verified Git ancestry. Report failures directly.
