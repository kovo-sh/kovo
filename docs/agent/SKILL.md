---
name: kovo
description: Drive Kovo's first run from a coding agent — check the host, run the app in an isolated local lab, seed personas, scan, and read the machine-readable kovo.agent/v1 JSON envelope and its exit codes.
---

# Kovo for coding agents

Kovo verifies multi-tenant and access-control contracts of an app you own, against an isolated local lab. This
guide covers the first run after install. To install Kovo itself, follow `docs/llms-install.md`;
`docs/llms.txt` is the site index that links both.

Only point Kovo at apps you are authorized to test. Target apps always run inside Kovo's sandboxed lab (an
unprivileged container on an isolated network), never directly on the host.

## Ground rules

- Pass `--json` to the agent-facing commands (`kovo doctor`, `kovo seed`, `kovo agent-help`). Each prints exactly one `kovo.agent/v1` JSON envelope on stdout. Human progress goes to
  stderr; never parse stderr.
- Branch on the envelope's `status`. An exit code other than `0` means that something failed; `needs_human` and
  `lab_file_needed` are the normal next step and end with `0`. `message` text is advisory.
- `kovo scan --json` prints one envelope too. CI can branch on its exit code (`0` clean, `1` error or incomplete run, `2`
  reportable findings, `3` the user must confirm a live app or lift a hold, `8` invalid arguments) and read findings from
  `--sarif <path>`.
- Never put secrets on argv. Kovo reads credentials from its owner-only data directory and redacts every envelope
  before printing it.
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
   generation. The apply key never goes on argv: the first `apply` generates it into `--apply-key-file` (mode 0600)
   and later applies and `verify` reuse it; never print or copy that file. A recipe committed in the repo it seeds
   pins `{"scope": "lab_inputs", "composeSha256": …, "registryBaseImageDigests": {…}}` instead of a work-tree hash. Use `kovo seed synthesize ... --json` (model-backed, needs `--budget-usd` and `--timeout-sec`) when
   the repo has no recipe yet, and `kovo seed verify ... --json` to re-check a seeded lab.

4. **Scan the lab.**

   ```sh
   KOVO_ALLOW_LOCAL_LAB=1 kovo scan --local-lab --repo . --origin <lab-origin> \
     --seed-manifest <generation-dir> --sarif <report.sarif>
   ```

   Exit `0` is clean, `2` means reportable findings at or above `--fail-on` (default `high`), `1` is an error. The
   SARIF report carries the findings; the run state (and its run ids) lives in `--output-dir` (default
   `.kovo/cli-run`).

5. **Retest one finding after a fix.** Persona browser-session capture and the single-finding `$0` retest are
   not CLI commands in this build: capture a persona from the dashboard auth-capture flow, and re-verify a fix with
   **Verify Fix** on the finding in the dashboard (or re-run `kovo scan`).

## Model source

- Model-backed steps (`kovo scan`, `kovo seed synthesize`) use the model profiles configured in
  Kovo's data directory (`KOVO_DATA_DIR`, keys in its owner-only `credentials/` directory). With none, `kovo scan`
  fails fast with `V9_MODEL_REQUIRED` (exit `1`) and `kovo seed synthesize` with `SEED_SYNTH_MODEL_REQUIRED`.
- `kovo doctor --json` reports which source the env bootstrap would resolve (provider environment variables first
  when no profile is saved or `KOVO_MODEL` is set, otherwise the saved profiles), without printing the key.
- `$0` steps (`seed apply`, `seed verify`) never need a model.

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

- The envelope is closed: unknown keys are rejected, and `exitCode` is what the process ends with, derived
  from `status` (and for `needs_human` from the command).
- `data` is command-specific JSON.
- Secrets never appear: API keys, bearer and session tokens, vault secrets, and host canary markers are replaced
  with `[redacted…]` placeholders before printing.

## Exit codes

The status says what happened; the exit code only says whether it failed.

| Exit | `status`                 | Meaning                                                      | Agent action                              |
| ---- | ------------------------ | ------------------------------------------------------------ | ----------------------------------------- |
| `0`  | `ok`                     | Success; clean scan or fix verified.                         | Continue.                                 |
| `0`  | `needs_human`            | The normal next step: a person must act (sign-in, consent).  | Ask the user; retry afterwards.           |
| `0`  | `lab_file_needed`        | The normal next step: the app has no lab file yet.           | Write the lab file; boot the lab.         |
| `1`  | `error`                  | Unexpected error or abnormal stop.                           | Report `warnings` / stderr; stop.         |
| `2`  | `findings_or_reproduced` | Reportable findings, or a retested finding still reproduces. | Read `data`; fix; Verify Fix.             |
| `3`  | `needs_human`            | Only `kovo scan`: it waits for a person, so a build stops.   | Ask the user; retry afterwards.           |
| `4`  | `env_missing`            | A prerequisite (Docker, model source, config) is missing.    | Run `remediation[].command`; retry.       |
| `5`  | `lab_boot_failed`        | The lab failed to build, boot, or become ready.              | Check the compose file and logs; retry.   |
| `6`  | `budget_or_timeout`      | An operator budget or wall-clock limit was reached.          | Raise the budget only if the user OKs it. |
| `7`  | `inconclusive`           | The run finished without a definite answer.                  | Report it; do not claim a pass.           |
| `8`  | `usage`                  | Invalid arguments.                                           | Fix the invocation.                       |
| `9`  | `interrupted`            | Cancelled by a signal.                                       | Re-run if the cancel was unintended.      |
| `11` | `rate_limited`           | The app is throttling sign-ins: not tested yet.              | Wait, then run `remediation[].command`.   |
