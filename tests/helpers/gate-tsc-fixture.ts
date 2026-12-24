/**
 * Mini-repo fixtures that copy scripts/worker-gate.sh must ship its one typecheck path
 * (scripts/lib/incremental-tsc.mts): the gate fails the typecheck phase closed without it. Fixtures that plan a
 * non-docs diff ship its selection runtime too (`shipGateSelector`), or the plan fails closed to FULL.
 */
import { existsSync, lstatSync, mkdirSync, symlinkSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = fileURLToPath(new URL('../../', import.meta.url))
export const GATE_TSC_HELPER = join(ROOT, 'scripts/lib/incremental-tsc.mts')

/** Link the real typecheck helper next to a copied `<repo>/scripts/worker-gate.sh` (its `./tsc-seed.mts` import resolves via realpath). */
export function shipGateTscHelper(repo: string): void {
  const dest = join(repo, 'scripts/lib/incremental-tsc.mts')
  if (existsSync(dest)) return
  mkdirSync(dirname(dest), { recursive: true })
  symlinkSync(GATE_TSC_HELPER, dest)
}

/**
 * Stub compiler at `<nodeModules>/typescript/bin/tsc` (incremental-tsc.mts runs it with `node`). `body` is CommonJS run
 * with `args` = the compiler argv; the default exits 0. The package.json version feeds the cache key and seed installs.
 * Like a real compiler, `--diagnostics` prints the stats block the gate judges against CI's tsc budget
 * (scripts/check-tsc-budget.ts): `memoryUsedKb` is its `Memory used` row,
 * judged for a 1,000-line program.
 */
export function writeStubTypescript(
  nodeModules: string,
  body = '',
  version = '5.9.3',
  memoryUsedKb = 1_024,
): string {
  const pkg = join(nodeModules, 'typescript')
  mkdirSync(join(pkg, 'bin'), { recursive: true })
  writeFileSync(join(pkg, 'package.json'), JSON.stringify({ name: 'typescript', version }))
  const bin = join(pkg, 'bin/tsc')
  const stats = `Lines: 1000\nMemory used: ${memoryUsedKb}K\nTotal time: 0.01s\n`
  const diagnostics = `if (args.includes('--diagnostics')) process.stdout.write(${JSON.stringify(stats)})`
  writeFileSync(bin, `const args = process.argv.slice(2)\n${diagnostics}\n${body}\n`)
  return bin
}

/**
 * The gate's fast-suite selection runtime: every module `scripts/worker-gate.sh`'s plan stats or imports. A symlinked
 * module's own imports resolve via realpath in this checkout, so linking the entry points ships their closure.
 */
const GATE_SELECTOR_MODULES: readonly string[] = [
  'scripts/lib/gate-lane-plan.mts',
  'scripts/lib/gate-graph-select.mts',
  'scripts/lib/test-impact.ts',
  'scripts/lib/preflight-test-select.ts',
  'scripts/gen-kernel-manifest.ts',
  'scripts/test-tiers.ts',
]

/**
 * Link the real selection runtime into a fixture repo that copies `scripts/worker-gate.sh`, so its plan exercises the
 * graph lane instead of failing closed to FULL ("graph selector not shipped"). An existing fixture file wins (e.g. a
 * stub selector); a case asserting the missing-selector outcome deletes the link from its base tree.
 */
export function shipGateSelector(repo: string): void {
  for (const path of GATE_SELECTOR_MODULES) {
    const dest = join(repo, path)
    if (lstatSync(dest, { throwIfNoEntry: false })) continue
    mkdirSync(dirname(dest), { recursive: true })
    symlinkSync(join(ROOT, path), dest)
  }
}
