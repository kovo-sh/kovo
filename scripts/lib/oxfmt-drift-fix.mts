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
 * `fixOxfmt` is the whole pass (detect, write, re-check; Markdown too when asked) on a clean checkout. It needs the pinned
 * formatter and a parser: a host without packages has it done on a pool node (oxfmt-fix-op.mts) and copies the written
 * files back, in one round trip.
 *
 * Every check-oxfmt-changed child maps through the merge-infra verdict primitive: a crash, spawn failure or timeout
 * is an error detail, never a "clean" or "fixed" result.
 */
import { writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { hostParked } from './host-parked.mts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { syncGateVerdict } from './merge-infra-spawn-sync.mts'
import { foldInfraVerdict, verdictExits } from './merge-infra-verdict.mts'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from './merge-train-kernel-review.mts'
import { type PoolOpPorts, poolOpPorts, runPoolOp } from './pool-op.mts'
import { planMarkdownFix, type SpawnLike, writeMarkdownFix } from './pre-gate-markdown-fmt.mts'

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
function detectOxfmtDrift(wt: string, base: string, deps: OxfmtDeps): OxfmtDrift {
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
function writeOxfmtDrift(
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

/** One finished pass: what drifted, and why a written file still fails (null: canonical, or nothing was written). */
export interface OxfmtFix {
  readonly kind: 'fixed'
  readonly drift: Extract<OxfmtDrift, { kind: 'drift' }>
  readonly markdown: readonly string[]
  readonly stillFailing: string | null
}
/** Nothing was written: a check failed to answer (`check`, `markdown`), or no pool node did (`infrastructure`). */
export type OxfmtFixResult =
  | OxfmtFix
  | {
      readonly kind: 'error'
      readonly at: 'check' | 'markdown' | 'infrastructure'
      readonly detail: string
      /** Unfixable legacy lines the code check had already counted. */
      readonly legacy: number
    }
/** Whether the Markdown files changed since `base` are formatted too (pre-gate-markdown-fmt.mts). */
export type OxfmtScope = 'code' | 'code-and-markdown'

type FixGit = (cwd: string, args: string[]) => { code: number; stdout: string }

/** The pass on `wt` in this process: the drifted files are written in place. */
export function fixOxfmtHere(
  wt: string,
  base: string,
  scope: OxfmtScope,
  deps: OxfmtDeps & { readonly git: FixGit },
): OxfmtFixResult {
  const drift = detectOxfmtDrift(wt, base, deps)
  if (drift.kind === 'error') return { kind: 'error', at: 'check', detail: drift.detail, legacy: 0 }
  const spawnSync: SpawnLike = (cmd, args, opts) =>
    deps.spawnSync(cmd, args, { ...opts, timeout: KERNEL_REVIEW_CHILD_TIMEOUT_MS })
  const mdDeps = { ...deps, spawnSync }
  const md =
    scope === 'code' ? { ok: true as const, drifted: [] } : planMarkdownFix(wt, base, mdDeps)
  if (!md.ok) return { kind: 'error', at: 'markdown', detail: md.error, legacy: drift.legacy }
  const failure = writeOxfmtDrift(wt, base, drift.drifted, deps)
  const mdOk = md.drifted.length === 0 || writeMarkdownFix(wt, md.drifted, mdDeps)
  const stillFailing = failure ?? (mdOk ? null : 'still-failing')
  return { kind: 'fixed', drift, markdown: md.drifted, stillFailing }
}

/** `<head> <base>` pairs a pool node found canonical in this process. */
const canonical = new Set<string>()
const FORMATTED_RE = /\.(?:[cm]?[jt]s|[jt]sx|md)$/i

/** `fixOxfmtHere`, on a pool node when this host has no packages. `wt` is a clean checkout. */
export function fixOxfmt(
  wt: string,
  base: string,
  scope: OxfmtScope,
  deps: OxfmtDeps & { readonly git: FixGit },
  ports: PoolOpPorts = poolOpPorts(deps.env),
): OxfmtFixResult {
  const at = deps.git(wt, ['rev-parse', '--verify', `${base}^{commit}`])
  const changed = deps.git(wt, ['diff', '--name-only', '-z', `${base}...HEAD`])
  const parked = hostParked(ports.env).kind !== 'open'
  const head = deps.git(wt, ['rev-parse', '--verify', 'HEAD'])
  const key = `${head.stdout.trim()} ${at.stdout.trim()}`
  // No round trip when nothing either formatter reads changed, or when job-done's own pre-gate pass (Markdown too) just
  // found this head canonical and the enqueue autofix asks again.
  const unread = changed.code === 0 && !changed.stdout.split('\0').some(f => FORMATTED_RE.test(f))
  if (parked && (unread || (scope === 'code' && head.code === 0 && canonical.has(key))))
    return { kind: 'fixed', drift: CLEAN, markdown: [], stillFailing: null }
  const r = runPoolOp<OxfmtFixAnswer | { readonly here: OxfmtFixResult }>(
    {
      label: 'oxfmt-fix',
      script: 'scripts/lib/oxfmt-fix-op.mts',
      input: { base: at.stdout.trim(), scope } satisfies OxfmtFixQuestion,
      repo: wt,
      tree: { commit: 'HEAD' },
      refs: at.code === 0 ? [at.stdout.trim()] : [],
      waitForCapacity: true,
      here: () => ({ here: fixOxfmtHere(wt, base, scope, deps) }),
      decode: decodeFixAnswer,
    },
    ports,
  )
  if (r.kind === 'no_verdict')
    return { kind: 'error', at: 'infrastructure', detail: r.reason, legacy: 0 }
  if ('here' in r.value) return r.value.here
  const { result } = r.value
  if (result.kind === 'fixed' && result.drift.clean) canonical.add(key)
  for (const [path, text] of Object.entries(r.value.files)) writeFileSync(join(wt, path), text)
  return result
}

const CLEAN: OxfmtFix['drift'] = { kind: 'drift', clean: true, drifted: [], legacy: 0 }

/** What a pool node is asked, and answers: the pass's result and the text of every file it wrote. */
export interface OxfmtFixQuestion {
  readonly base: string
  readonly scope: OxfmtScope
}
export interface OxfmtFixAnswer {
  readonly result: OxfmtFixResult
  readonly files: Readonly<Record<string, string>>
}

function decodeFixAnswer(v: unknown): OxfmtFixAnswer | null {
  const { result, files } = (v ?? {}) as Partial<OxfmtFixAnswer>
  if (!result || typeof files !== 'object' || files === null) return null
  if (result.kind === 'error') return typeof result.detail === 'string' ? { result, files } : null
  if (result.kind !== 'fixed' || !Array.isArray(result.drift?.drifted)) return null
  if (!Array.isArray(result.markdown)) return null
  // Only a file the pass names as drifted may be written here.
  const named = new Set([...result.drift.drifted, ...result.markdown])
  return Object.entries(files).every(([f, text]) => named.has(f) && typeof text === 'string')
    ? { result, files }
    : null
}
