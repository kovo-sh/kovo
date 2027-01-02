---
trigger: glob
globs:
  - 'scripts/**'
  - 'tests/**'
  - 'worker/**'
  - 'src/server/engine/**'
  - 'src/server/runtime/**'
  - 'src/server/orchestration/judged-*.ts'
  - 'src/server/lab-*.ts'
description: 'Zero mock-only script, harness and container-shell tests: <5s real-process loopback standard, real containers for container commands.'
---

# Real-Process Script & Harness Tests

1. **Real-process E2E for every `scripts/**` CLI/harness:** every new or modified CLI, runner, watchdog, or orchestrator under `scripts/**` requires `>= 1` test spawning the real script end to end — never `--dry-run`/stub-only tests that skip `main()` (`opus-diff-review.mjs` reports violations as R6/P0; open post-merge P0s block release cuts only).
2. **Fast `< 5s` loopback boundary:** stub only external wire boundaries (`127.0.0.1` HTTP/SSE servers, an `ssh` shim on `PATH`); never require Docker (except item 5), real SSH/LLMs, or multi-second sleeps.
3. **Real timeouts, `SIGTERM`, and lock contention:** scripts wrapping timeouts, subprocesses, or `kovo.sqlite` must test a real `1–2s` timeout/`SIGTERM` (verifying clean artifact flush) and concurrent `process-lock.sqlite` contention.
4. **Real producer/consumer contracts on ALL engines:** watchers (`run-babysitter.mjs`, `recall-canary.mjs`, `velocity-watchdog.mjs`) must import the real producer formatter or test real sibling output on every arena engine arm (`scripts/lib/arena-engine-arms.ts`: `default`, `default-runcell`, `coordinator`, `solo`) — never regexes or paraphrases written from memory.
5. **Commands run inside a container need a real container:** a PR that adds or changes a shell command executed in a container (wipe scripts, mount resets, IPC relays) includes at least one test that runs that exact exported command on the real image. Mocked `shellExec` or session tests never count alone; the post-merge review reports a missing real-container test as an R6 P0.
   - **Where:** for the worker image (`kovo-worker:v4`), add a case to `tests/docker-boundary-fidelity.test.ts`; a new top-level Docker test file runs in the merge train only if its header carries `* @landing-docker-images <images>`.
   - **Run it yourself before finishing**, on a pool node, never the Pino host: `env -u NODE_TEST_CONTEXT KOVO_REQUIRE_DOCKER_TESTS=1 node --test tests/docker-boundary-fidelity.test.ts`, and quote the pass count in your commit message. Without that variable the cases may skip. The merge train picks the suites itself (`scripts/lib/docker-suite-pick.mts`), with no list to edit: a suite runs before landing when the diff touches the suite, a file it imports itself, or what its worker image is built from. So import the file that holds your container command directly in the suite. Suites that GitHub does not run (KVM, Podman, or no step there) also run on changed lab fork, VM and container reuse files, and on kernel files that their imports lead to.
