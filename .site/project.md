---
schemaVersion: 1
slug: cc-presence-gate
title: cc-presence-gate
tagline: "Require a security key touch or Touch ID before Claude Code runs a risky tool call."
why: A coding agent can ask for a force push or an rm -rf as often as it likes, but it has no finger. cc-presence-gate ties those actions to a physical touch, generalizing the signed-affirmation gate I first tried in Switchyard into a self-contained tool with no server.
kind: dev
tags: ["claude-code", "security", "ai-agents", "macos", "swift"]
launched: 2026-07-16
links:
  repo: https://github.com/seanperkins/cc-presence-gate
  other:
    - label: Releases
      url: https://github.com/seanperkins/cc-presence-gate/releases
facts:
  platform: ["macOS 13+"]
  tech: ["Swift", "SwiftPM", "Claude Code"]
  builtWith: Swift, with Claude Code plugins and a PreToolUse hook
---

- Ships two Claude Code plugins on a shared privileged broker: `cc-fido` for FIDO2 security keys and `cc-touch-id` for a Secure Enclave key unlocked by Touch ID.
- Shows the exact command from a `PreToolUse` hook and requires a hardware signature before a gated call can proceed.
- Publishes a notarized `cc-touch-id` app, with an install script that checks its pinned SHA-256 and Developer ID signature, or you can build and sign it yourself.
- Documents its limits: the Bash danger list is advisory, detached jobs run outside the hook, and only one of the two gates can be installed per machine.
