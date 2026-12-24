---
trigger: glob
globs:
  - 'scripts/**'
  - 'tests/**'
description: 'Zero mock-only script and harness tests: <5s real-process loopback standard.'
---

# Real-Process Script & Harness Tests

1. **Real-process E2E for every `scripts/**` CLI/harness:** every new or modified CLI, runner, watchdog, or orchestrator under `scripts/**` requires `>= 1` test spawning the real script end to end — never `--dry-run`/stub-only tests that skip `main()`.
2. **Fast `< 5s` loopback boundary:** stub only external wire boundaries (`127.0.0.1` HTTP/SSE servers, an `ssh` shim on `PATH`); never require Docker, real SSH/LLMs, or multi-second sleeps.
3. **Real timeouts, `SIGTERM`, and lock contention:** scripts wrapping timeouts, subprocesses, or `kovo.sqlite` must test a real `1–2s` timeout/`SIGTERM` (verifying clean artifact flush) and concurrent `process-lock.sqlite` contention.
4. **Real producer/consumer contracts on ALL engines:** watchers (`run-babysitter.mjs`, `recall-canary.mjs`, `velocity-watchdog.mjs`) must import the real producer formatter or test real sibling output on every arena engine arm (`scripts/lib/arena-engine-arms.ts`: `default`, `default-runcell`, `coordinator`, `solo`) — never regexes or paraphrases written from memory (`opus-diff-review.mjs` reports violations as R6/P0; open post-merge P0s block release cuts only).
