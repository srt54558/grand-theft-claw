---
name: grand-theft-claw
description: Run the local four-PR fixture through the OpenClaw Grand Theft Claw plugin and reconcile its Git and middleware outcomes.
---
From the Grand Theft Claw project root, check the prerequisites in README.md. Only run the authored fixtures in a disposable Linux environment. Never supply GitHub credentials or change the remote.

1. Run ./demo/openclaw.sh --check and stop on failure.
2. Set GTC_RUN_DIR to a fresh absolute directory created with mktemp -d. Export it, keep that path for the session, and run ./demo/openclaw.sh.
3. Confirm #1 and #3 merged, #2 and #4 remain open and the plugin verified ancestry. Report failures directly.
4. If KVM is configured and the wire test was requested, reuse GTC_RUN_DIR with ./demo/openclaw.sh --wire. Report the GET, both denials, the decoy readback, both offline responses and unchanged main. Do not infer VM isolation from the train alone.
