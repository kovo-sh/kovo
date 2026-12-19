/**
 * Kovo scratch dirs stay off the inode-capped `/tmp` tmpfs, static half of `tests/kovo-tmpdir.test.ts` (the
 * resolver behaviour stays a runtime test there): no lease script creates temp dirs via `os.tmpdir()`, and
 * `worker-gate.sh` defaults `KOVO_TMPDIR` to `~/.cache/kovo/tmp` (never `${TMPDIR:-/tmp}`) and exports it as `TMPDIR`.
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const LEASE_SCRIPTS = [
  'scripts/kovo-dispatch.mjs',
  'scripts/merge-batch.mjs',
  'scripts/lib/kovo-dispatch-dag.mjs',
  'scripts/lib/kovo-dispatch-kernel-review.mjs',
  'scripts/lib/kovo-dispatch-results.mjs',
  'scripts/pool-scheduler.mjs',
] as const
const GATE = 'scripts/worker-gate.sh'
const GATE_DEFAULT = /KOVO_TMPDIR="\$\{KOVO_TMPDIR:-\$HOME\/\.cache\/kovo\/tmp\}"/
const GATE_EXPORT = /export KOVO_TMPDIR TMPDIR/

const SCRIPT_OK = 'const dir = mkdtempSync(join(resolveKovoTmpDir(), "x-"))\n'
const GATE_OK =
  'KOVO_TMPDIR="${KOVO_TMPDIR:-$HOME/.cache/kovo/tmp}"\nTMPDIR="$KOVO_TMPDIR"\nexport KOVO_TMPDIR TMPDIR\n'

export const invariant: RepoInvariant = {
  id: 'kovo-tmpdir',
  description:
    'lease scripts never use os.tmpdir(); worker-gate.sh scratch defaults under ~/.cache/kovo/tmp',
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
    return out
  },
  fixtures: {
    clean: { ...Object.fromEntries(LEASE_SCRIPTS.map(f => [f, SCRIPT_OK])), [GATE]: GATE_OK },
    violating: {
      ...Object.fromEntries(LEASE_SCRIPTS.map(f => [f, SCRIPT_OK])),
      [LEASE_SCRIPTS[1]]: 'const dir = mkdtempSync(join(tmpdir(), "x-"))\n',
      [GATE]: 'SCRATCH="${TMPDIR:-/tmp}/kovo"\n',
    },
  },
}
