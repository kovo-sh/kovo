---
name: kovo
description: Drive Kovo's first run from a coding agent — check the host, run the app in an isolated local lab, seed personas, scan, retest, and read the machine-readable kovo.agent/v1 JSON envelope and 0..9 exit codes.
---

# Kovo for coding agents

Kovo verifies multi-tenant and access-control contracts of an app you own, against an isolated local lab. This
guide is the canonical agent setup path. `docs/llms.txt` is a byte-identical copy of this file.

Only point Kovo at apps you are authorized to test. Target apps always run inside Kovo's sandboxed lab (an
unprivileged container on an isolated network), never directly on the host.

## Ground rules

- Pass `--json` to the agent-facing commands (`kovo doctor`, `kovo seed`, `kovo auth capture`, `kovo retest`,
  `kovo agent-help`). Each prints exactly one `kovo.agent/v1` JSON envelope on stdout. Human progress goes to
  stderr; never parse stderr.
- Branch on the process exit code (or the envelope's `status`); the two always agree. `message` text is advisory.
- `kovo scan` is the exception: it prints human progress and no envelope. Branch on its exit code (`0` clean,
  `1` error or invalid arguments, `2` reportable findings) and read findings from `--sarif <path>`.
- Never put secrets on argv. Kovo reads credentials from its owner-only data directory, captures persona sessions
  itself (`kovo auth capture`), and redacts every envelope before printing it.
- When `remediation[].command` is non-null, it is the exact `kovo ...` command that fixes the problem. Run it, then
  re-run the step that failed.

## First-run workflow

1. **Check the host.**

   ```sh
   kovo doctor --json
   ```

   Reports Docker / sandbox readiness, the data directory, and which model source the env bootstrap would resolve.
   Exit `4` (`env_missing`) means a prerequisite is missing; follow `remediation`.

2. **Run the app in the sandboxed local lab.** Local-lab targets need `KOVO_ALLOW_LOCAL_LAB=1` in the environment
   (the explicit consent to start containers and to target loopback origins). Either target an already-running
   loopback origin you control with `--origin`, or let `kovo scan --local-lab --repo . --compose <file>` (or
   `kovo seed apply --replay ...`) boot a fresh sandboxed stack from the repo's compose file.

3. **Seed personas and data.**

   ```sh
   kovo seed apply --origin <lab-origin> --repo . --compose-file <path> --recipe <seed-recipe.json> \
     --out-dir <generation-dir> --apply-key-file <0600 file> --json
   ```

   Replays the secret-free `seed-recipe.json` at `$0` model cost, verifies each persona, and publishes the
   generation. Use `kovo seed synthesize ... --json` (model-backed, needs `--budget-usd` and `--timeout-sec`) when
   the repo has no recipe yet, and `kovo seed verify ... --json` to re-check a seeded lab.

4. **Capture auth when seeding cannot mint a persona.**

   ```sh
   kovo auth capture <lab-origin> --json
   ```

   Captures a persona browser session into Kovo's credential custody. It needs a person and a display: without one
   (CI, SSH, no `DISPLAY` / `WAYLAND_DISPLAY`) it exits `3` (`needs_human`): stop and ask the user to finish the
   step, then retry.

5. **Scan the lab.**

   ```sh
   KOVO_ALLOW_LOCAL_LAB=1 kovo scan --local-lab --repo . --origin <lab-origin> \
     --seed-manifest <generation-dir> --sarif <report.sarif>
   ```

   Exit `0` is clean, `2` means reportable findings at or above `--fail-on` (default `high`), `1` is an error. The
   SARIF report carries the findings; the run state (and its run ids) lives in `--output-dir` (default
   `.kovo/cli-run`). Add `--no-llm` for a `$0` deterministic scan.

6. **Retest one finding after a fix.**

   ```sh
   kovo retest --run <run-id> --finding <finding-id> --wait --json
   ```

   Replays the finding's recorded proof at `$0` model cost and waits for the verdict. Add
   `--lab-origin <http://127.0.0.1:port>` when the lab restarted on a new loopback port. Exit `0` means the fix
   holds (with a passing control leg); `2` means the finding still reproduces; `7` means no definite answer.

### Availability in this build

- The headed browser for `kovo auth capture` and the replay behind `kovo retest` are not wired into the CLI yet:
  with a display, `kovo auth capture` exits `1` (`error`, `capture_failed`), and `kovo retest` exits `1` (`error`,
  `retest_failed`) unless it settles earlier (`usage`, or `inconclusive` when `--lab-origin` finds no recorded
  proof). The warning names the dashboard flow to use instead (auth capture / Verify Fix).

## Model source

- Model-backed steps (`kovo scan` without `--no-llm`, `kovo seed synthesize`) use the model profiles configured in
  Kovo's data directory (`KOVO_DATA_DIR`, keys in its owner-only `credentials/` directory). With none, `kovo scan`
  fails fast with `V9_MODEL_REQUIRED` (exit `1`) and `kovo seed synthesize` with `SEED_SYNTH_MODEL_REQUIRED`.
- `kovo doctor --json` reports which source the env bootstrap would resolve (provider environment variables first
  when no profile is saved or `KOVO_MODEL` is set, otherwise the saved profiles), without printing the key.
- `$0` steps (`seed apply`, `seed verify`, `retest`, `scan --no-llm`) never need a model.

## The `kovo.agent/v1` envelope

```json
{
  "schemaVersion": "kovo.agent/v1",
  "command": "scan",
  "status": "findings_or_reproduced",
  "exitCode": 2,
  "data": {},
  "warnings": [{ "code": "snake_case_code", "message": "advisory text" }],
  "remediation": [
    { "code": "snake_case_code", "message": "advisory text", "command": "kovo ... --json" }
  ],
  "telemetry": { "durationMs": 1234, "runId": "run-id-or-null" }
}
```

- The envelope is closed: unknown keys are rejected, and `exitCode` is derived from `status`.
- `data` is command-specific JSON.
- Secrets never appear: API keys, bearer and session tokens, vault secrets, and host canary markers are replaced
  with `[redacted…]` placeholders before printing.

## Exit codes

| Exit | `status`                 | Meaning                                                      | Agent action                              |
| ---- | ------------------------ | ------------------------------------------------------------ | ----------------------------------------- |
| `0`  | `ok`                     | Success; clean scan or fix verified.                         | Continue.                                 |
| `1`  | `error`                  | Unexpected error or abnormal stop.                           | Report `warnings` / stderr; stop.         |
| `2`  | `findings_or_reproduced` | Reportable findings, or a retested finding still reproduces. | Read `data`; fix; `kovo retest`.          |
| `3`  | `needs_human`            | A person must act (MFA, CAPTCHA, consent).                   | Ask the user; retry afterwards.           |
| `4`  | `env_missing`            | A prerequisite (Docker, model source, config) is missing.    | Run `remediation[].command`; retry.       |
| `5`  | `lab_boot_failed`        | The lab failed to build, boot, or become ready.              | Check the compose file and logs; retry.   |
| `6`  | `budget_or_timeout`      | An operator budget or wall-clock limit was reached.          | Raise the budget only if the user OKs it. |
| `7`  | `inconclusive`           | The run finished without a definite answer.                  | Report it; do not claim a pass.           |
| `8`  | `usage`                  | Invalid arguments.                                           | Fix the invocation.                       |
| `9`  | `interrupted`            | Cancelled by a signal.                                       | Re-run if the cancel was unintended.      |
