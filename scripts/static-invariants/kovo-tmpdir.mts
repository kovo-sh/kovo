/**
 * Kovo scratch dirs stay off the inode-capped `/tmp` tmpfs, static half of `tests/kovo-tmpdir.test.ts` (the
 * resolver behaviour stays a runtime test there): no lease script creates temp dirs via `os.tmpdir()`, and
 * `worker-gate.sh` defaults `KOVO_TMPDIR` to `~/.cache/kovo/tmp` (never `${TMPDIR:-/tmp}`) and exports it as `TMPDIR`.
 * `run-fast-tests.sh` creates every per-file sandbox through `prepareHermeticTestDir` (one short AF_UNIX-safe root for
 * the gate and the base re-run): its only own `mkdtempSync` is the `--pool` shard-list dir.
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const LEASE_SCRIPTS = [
  'scripts/kovo-dispatch.mjs',
  'scripts/merge-batch.mjs',
  'scripts/lib/kovo-dispatch-auto-repair.mts',
  'scripts/lib/kovo-dispatch-dag.mjs',
  'scripts/lib/kovo-dispatch-dag-cmd.mts',
  'scripts/lib/kovo-dispatch-dag-landing.mts',
  'scripts/lib/kovo-dispatch-dag-repair.mts',
  'scripts/lib/kovo-dispatch-execute.mts',
  'scripts/lib/kovo-dispatch-job-done.mts',
  'scripts/lib/kovo-dispatch-kernel-review-brief.mts',
  'scripts/lib/kovo-dispatch-kernel-review-gates.mts',
  'scripts/lib/kovo-dispatch-kernel-review-guards.mts',
  'scripts/lib/kovo-dispatch-kernel-review-lane.mts',
  'scripts/lib/kovo-dispatch-kernel-review-pass.mts',
  'scripts/lib/kovo-dispatch-kernel-review-session.mts',
  'scripts/lib/kovo-dispatch-kernel-review.mjs',
  'scripts/lib/kovo-dispatch-results.mjs',
  'scripts/lib/kovo-dispatch-retry.mts',
  'scripts/lib/kovo-dispatch-target-landing.mts',
  'scripts/lib/kovo-dispatch-worker-exec.mts',
  'scripts/lib/merge-batch-preflight.mts',
  'scripts/lib/pool-remote-gate.mts',
  'scripts/lib/pool-remote-job.mts',
  'scripts/pool-scheduler.mjs',
] as const
const GATE = 'scripts/worker-gate.sh'
const RUNNER = 'scripts/run-fast-tests.sh'
const SHARD_LIST_DIR = "mkdtempSync(join(poolTmpRoot, 'kovo-pool-shards-'))"
const GATE_DEFAULT = /KOVO_TMPDIR="\$\{KOVO_TMPDIR:-\$HOME\/\.cache\/kovo\/tmp\}"/
const GATE_EXPORT = /export KOVO_TMPDIR TMPDIR/

const SCRIPT_OK = 'const dir = mkdtempSync(join(resolveKovoTmpDir(), "x-"))\n'
const GATE_OK =
  'KOVO_TMPDIR="${KOVO_TMPDIR:-$HOME/.cache/kovo/tmp}"\nTMPDIR="$KOVO_TMPDIR"\nexport KOVO_TMPDIR TMPDIR\n'
const RUNNER_OK = `const shardDir = ${SHARD_LIST_DIR}\nconst sandboxDir = prepareHermeticTestDir(root, 'kf-')\n`

export const invariant: RepoInvariant = {
  id: 'kovo-tmpdir',
  description:
    'lease scripts never use os.tmpdir(); worker-gate.sh scratch defaults under ~/.cache/kovo/tmp; ' +
    'run-fast-tests.sh sandboxes come from prepareHermeticTestDir',
  check(ctx) {
    const out: string[] = []
    for (const f of LEASE_SCRIPTS)
      if (/\btmpdir\(\)/.test(ctx.read(f)))
        out.push(`${f} must use resolveKovoTmpDir(), not os.tmpdir()`)
    const gate = ctx.read(GATE)
    if (gate.includes('${TMPDIR:-/tmp}')) out.push(`${GATE} must not default scratch to /tmp`)
    if (!GATE_DEFAULT.test(gate))
      out.push(`${GATE} must default KOVO_TMPDIR to $HOME/.cache/kovo/tmp`)
    if (!GATE_EXPORT.test(gate)) out.push(`${GATE} must export KOVO_TMPDIR TMPDIR`)
    const runner = ctx.read(RUNNER)
    if (!runner.includes('= prepareHermeticTestDir('))
      out.push(`${RUNNER} must create per-file sandboxes with prepareHermeticTestDir`)
    if (runner.replace(SHARD_LIST_DIR, '').includes('mkdtempSync('))
      out.push(`${RUNNER} must not create a per-file dir without prepareHermeticTestDir`)
    return out
  },
  fixtures: {
    clean: {
      ...Object.fromEntries(LEASE_SCRIPTS.map(f => [f, SCRIPT_OK])),
      [GATE]: GATE_OK,
      [RUNNER]: RUNNER_OK,
    },
    violating: {
      ...Object.fromEntries(LEASE_SCRIPTS.map(f => [f, SCRIPT_OK])),
      [LEASE_SCRIPTS[1]]: 'const dir = mkdtempSync(join(tmpdir(), "x-"))\n',
      [GATE]: 'SCRATCH="${TMPDIR:-/tmp}/kovo"\n',
      [RUNNER]: "const dir = mkdtempSync(join(resolvedRoot, 'kf-'))\n",
    },
  },
}
