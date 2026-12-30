/**
 * The ONE oxfmt drift-fix primitive (pmr-28b285592574: no second drift-fix implementation beside PRE_GATE_OXFMT).
 * It owns drift detection (the trusted `check-oxfmt-changed.mjs --json` of THIS checkout, run in the target tree, so
 * a branch cannot edit its own checker), the write step
 * (`--files <drifted> --write`, never a non-drifted file) with its re-check, and the kernel-file policy:
 * confirmation-kernel files are oxfmt-canonical (KERNEL-OXFMT PR-3) and format like any file. A format-only kernel
 * edit is format-equivalent, so check-kernel-review exempts it; the kernel manifest is
 * never consulted here. Callers own only their commit / ref step: `runPreGateOxfmtAll`
 * (kovo-dispatch-results.mjs: job-done, worker-exec, scratch) and the enqueue autofix (enqueue-autofix.mts).
 *
 * Every check-oxfmt-changed child maps through the merge-infra verdict primitive: a crash, spawn failure or timeout
 * is an error detail, never a "clean" or "fixed" result.
 */
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { syncGateVerdict } from './merge-infra-spawn-sync.mts'
import { foldInfraVerdict, verdictExits } from './merge-infra-verdict.mts'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from './merge-train-kernel-review.mts'

type Env = Record<string, string | undefined>

const OXFMT_CHECK_SCRIPT = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  'check-oxfmt-changed.mjs',
)

/** `child_process.spawnSync` (string encoding); tests inject a fake check-oxfmt-changed. */
export type OxfmtSpawn = (
  cmd: string,
  args: string[],
  opts: { cwd: string; env: Env; encoding: 'utf8'; maxBuffer: number; timeout: number },
) => {
  status: number | null
  stdout?: string | null
  stderr?: string | null
  signal?: string | null
  error?: Error
}

export interface OxfmtDeps {
  readonly spawnSync: OxfmtSpawn
  readonly env: Env
}

/** A check-oxfmt-changed `--json` run over the tree's changed files. */
export type OxfmtDrift =
  | {
      readonly kind: 'drift'
      readonly clean: boolean
      readonly drifted: string[]
      readonly legacy: number
    }
  | { readonly kind: 'error'; readonly detail: string }

/**
 * Drifted (oxfmt-fixable) paths in a check-oxfmt-changed `--json` report: failures without a `line`
 * (canonical-tier format misses), deduped and sorted. Kernel files are among them like any file. Legacy
 * line-length failures are counted in `legacy` (oxfmt never reformats legacy files; they need a manual wrap).
 */
export function planOxfmtFix(report: unknown): { drifted: string[]; legacy: number } {
  const failures = (report as { failures?: unknown } | null)?.failures
  const drifted = new Set<string>()
  let legacy = 0
  for (const f of Array.isArray(failures) ? (failures as unknown[]) : []) {
    const { path, line } = (f ?? {}) as { path?: unknown; line?: unknown }
    if (typeof path !== 'string') continue
    if (line) legacy++
    else drifted.add(path)
  }
  return { drifted: [...drifted].sort(), legacy }
}

/** One check-oxfmt-changed child in `wt`: exit 0 is clean, exit 1 is a finding (+ stdout), else an error detail. */
function runCheck(
  wt: string,
  base: string,
  extra: readonly string[],
  deps: OxfmtDeps,
): { clean: boolean; stdout: string } | { error: string } {
  const r = deps.spawnSync(process.execPath, [OXFMT_CHECK_SCRIPT, '--base', base, ...extra], {
    cwd: wt,
    env: ensureKovoTmpEnv(deps.env),
    encoding: 'utf8',
    maxBuffer: 64 << 20,
    timeout: KERNEL_REVIEW_CHILD_TIMEOUT_MS,
  })
  const tail = `${r.stderr ?? ''}${r.stdout ?? ''}`.trim().split('\n').slice(-2).join(' | ')
  // check-oxfmt-changed.mjs: 0 clean, 1 findings; 2 (a caught exception) names no verdict.
  const exit = verdictExits({ 0: { clean: true }, 1: { clean: false } })
  return foldInfraVerdict<
    { clean: boolean },
    { clean: boolean; stdout: string } | { error: string }
  >(syncGateVerdict(r, 'check-oxfmt-changed', exit), {
    conclusive: ({ clean }) => ({ clean, stdout: r.stdout ?? '' }),
    inconclusive: (_fault, detail) => ({ error: `${detail}${tail ? `: ${tail}` : ''}` }),
  })
}

/** Detect drift in `wt` against `base`: exit 0 is clean; exit 1 must carry a `failures[]` JSON report. */
export function detectOxfmtDrift(wt: string, base: string, deps: OxfmtDeps): OxfmtDrift {
  const r = runCheck(wt, base, ['--json'], deps)
  if ('error' in r) return { kind: 'error', detail: r.error }
  if (r.clean) return { kind: 'drift', clean: true, drifted: [], legacy: 0 }
  let report: unknown = null
  try {
    report = JSON.parse(r.stdout)
  } catch {
    report = null // a torn report falls through to the off-contract error below
  }
  if (!Array.isArray((report as { failures?: unknown } | null)?.failures))
    return { kind: 'error', detail: 'off-contract --json report' }
  return { kind: 'drift', clean: false, ...planOxfmtFix(report) }
}

/**
 * `--write` ONLY the drifted `files`, then re-check them. null when they now pass (or there was nothing to write),
 * else why not. The caller verifies the tree diff and owns the commit / rollback.
 */
export function writeOxfmtDrift(
  wt: string,
  base: string,
  files: readonly string[],
  deps: OxfmtDeps,
): string | null {
  if (files.length === 0) return null
  const only = ['--files', files.join(',')]
  const w = runCheck(wt, base, [...only, '--write'], deps)
  if ('error' in w) return `oxfmt-write: ${w.error}`
  const re = runCheck(wt, base, only, deps)
  if ('error' in re) return `oxfmt-recheck: ${re.error}`
  return re.clean ? null : 'still-failing'
}
