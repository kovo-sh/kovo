---
name: kovo
description: Drive Kovo's first run from a coding agent — check the host, boot an isolated local lab, seed personas, scan, retest, and read the machine-readable kovo.agent/v1 JSON envelope and 0..9 exit codes.
---

# Kovo for coding agents

Kovo verifies multi-tenant and access-control contracts of an app you own, against an isolated local lab. This
guide is the canonical agent setup path. `docs/llms.txt` is a byte-identical copy of this file.

Only point Kovo at apps you are authorized to test. Target apps always run inside Kovo's sandboxed lab (an
unprivileged container on an isolated network), never directly on the host.

## Ground rules

- Always pass `--json`. Every agent-facing command then prints exactly one `kovo.agent/v1` JSON envelope on stdout.
  Human progress goes to stderr; never parse stderr.
- Branch on the process exit code (or the envelope's `status`); the two always agree. `message` text is advisory.
- Never put secrets on argv. Kovo reads credentials from its owner-only data directory, captures persona sessions
  itself (`kovo auth capture`), and redacts every envelope before printing it.
- When `remediation[].command` is non-null, it is the exact `kovo ...` command that fixes the problem. Run it, then
  re-run the step that failed.

## First-run workflow

1. **Check the host.**

   ```sh
   kovo doctor --json
   ```

   Reports Docker / sandbox readiness, the data directory, and which model source the bootstrap resolved. Exit `4`
   (`env_missing`) means a prerequisite is missing; follow `remediation`.

2. **Boot the local lab.**

   ```sh
   kovo lab up --allow-local-lab --json
   ```

   Builds and boots the repo's app from `.kovo/lab-boot.json` (`kovo.lab-boot/v1`). `managed` mode builds the
   repo's own image and runs it as a non-root user on the isolated lab network with build egress `none` by
   default; `attached` mode targets an already-running origin you control. `--allow-local-lab` is the explicit
   consent to start containers. `data` carries the lab id used by the next steps. Exit `5` (`lab_boot_failed`)
   means the boot or readiness probe failed.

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
   kovo auth capture --json
   ```

   Captures a persona session into Kovo's credential custody. If it needs a person (MFA, CAPTCHA, SSO consent),
   it exits `3` (`needs_human`): stop and ask the user to finish the step, then retry.

5. **Scan the lab.**

   ```sh
   kovo scan --lab <id> --json
   ```

   Exit `0` is clean, `2` means reportable findings (the `--fail-on` CI contract). Findings and run ids are in
   `data`; `telemetry.runId` identifies the run.

6. **Retest after a fix.**

   ```sh
   kovo retest --wait --json
   ```

   Replays the recorded proofs against the fixed lab at `$0` model cost and waits for the verdict. Exit `0` means
   the fix holds; `2` means a finding still reproduces.

## Model bootstrap precedence

Model-backed steps (`kovo seed synthesize`, model-driven scan stages) resolve one model source, first match wins:

1. An explicit command-line choice for this invocation.
2. Provider environment variables in the invoking process environment.
3. A model profile already configured in Kovo's data directory (`KOVO_DATA_DIR`, keys in its owner-only
   `credentials/` directory).

`kovo doctor --json` reports which source won without printing the key. With no source, model-backed steps exit `4`
(`env_missing`); `$0` steps (`seed apply`, `seed verify`, `retest`) never need a model.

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
| `5`  | `lab_boot_failed`        | The lab failed to build, boot, or become ready.              | Check `.kovo/lab-boot.json`; retry.       |
| `6`  | `budget_or_timeout`      | An operator budget or wall-clock limit was reached.          | Raise the budget only if the user OKs it. |
| `7`  | `inconclusive`           | The run finished without a definite answer.                  | Report it; do not claim a pass.           |
| `8`  | `usage`                  | Invalid arguments.                                           | Fix the invocation.                       |
| `9`  | `interrupted`            | Cancelled by a signal.                                       | Re-run if the cancel was unintended.      |
