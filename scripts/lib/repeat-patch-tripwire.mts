/**
 * REPEAT_PATCH_TRIPWIRE (AGENTS.md "Systemic fixes" rule 6, enforced before a worker spawns): an `implement` job that
 * leases a `src/server/**` file with >= 2 bugfix commits in the last 72 hours fails closed with
 * `REPEAT_PATCH_TRIPWIRE_TRIGGERED` (exit 2 at `--validate`, launch, `--dag` and `--append`, appender and runner pickup
 * alike: the one caller is `validateDispatchJobs`), unless the job names one of:
 *   - `--systemic-redesign <report>` / DAG `"systemicRedesign"`: an existing, non-empty audit / council report;
 *   - red main: `main-red.lock` on disk (state location `gate`), or `--emergency red-main` / DAG `"emergency"`;
 *   - `--emergency fp-p0` with a non-empty `--emergency-ref <ref>` / DAG `"emergencyRef"`;
 *   - `--emergency post-merge-p0` with a ref: the fix-forward of an open post-merge review P0. The automated P0
 *     dispatcher names it on every manifest (`writeP0DagManifest`, ref = its `fix-p0-<id>` stream): refusing that
 *     worker would leave the P0 without an owner while its file stays hot.
 * A malformed exemption (missing report, a ref-bearing emergency without a ref) is rejected even when no leased file is hot.
 *
 * "Bugfix" is the shared `isFixCommit` (repeat-hit-adt-gate.mts), minus `style:` / `chore:` / `test:` / `docs:` subjects
 * and systemic redesigns (`Systemic-redesign: <report>` / `--systemic-redesign <report>` in the commit, or in the merge
 * that landed it). A merged branch counts through its own fix commits, so one landing is never counted twice.
 *
 * Lease = the DAG node's `lease`, else (single job, lease-less node) the brief's own lease section.
 */
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { briefLeasePaths } from './dispatch-lease-prompt-inject.mts'
import { resolveKovoStatePath } from './kovo-state-dir.mts'
import { readRedLock } from './main-red-lock-ownership.mts'
import { type Commit, git, isFixCommit, readHistorySince } from './repeat-hit-adt-gate.mts'

const { fileInLease, leaseGlobsOverlap } = (await import(
  new URL('./kovo-dispatch-greening.mjs', import.meta.url).href
)) as {
  fileInLease(file: string, lease: readonly string[]): boolean
  leaseGlobsOverlap(a: string, b: string): boolean
}

export const REPEAT_PATCH_TRIPWIRE_TRIGGERED = 'REPEAT_PATCH_TRIPWIRE_TRIGGERED'
export const SYSTEMIC_REDESIGN_FLAG = '--systemic-redesign'
export const EMERGENCY_FLAG = '--emergency'
export const EMERGENCY_REF_FLAG = '--emergency-ref'
/** CLI flag -> job key (launch and `--append` parsers; the DAG spells the job key itself). */
export const REPEAT_PATCH_FLAG_KEYS = {
  [SYSTEMIC_REDESIGN_FLAG]: 'systemicRedesign',
  [EMERGENCY_FLAG]: 'emergency',
  [EMERGENCY_REF_FLAG]: 'emergencyRef',
} as const

export const REPEAT_PATCH_FIX_HINT =
  'Stop point-patching the named file(s): write an audit / council report and redesign the subsystem with ' +
  `${SYSTEMIC_REDESIGN_FLAG} <report-path> (DAG "systemicRedesign"), or narrow the lease. Emergencies only: ` +
  `${EMERGENCY_FLAG} red-main, or ${EMERGENCY_FLAG} fp-p0|post-merge-p0 with ${EMERGENCY_REF_FLAG} <audit-or-incident-ref>.`

const SERVER_DIR = 'src/server'
const WINDOW = '72 hours ago'
const REPEAT_THRESHOLD = 2
/** Emergencies that only count with an `emergencyRef` naming the audit, incident or P0 stream. */
const REF_EMERGENCIES = ['fp-p0', 'post-merge-p0'] as const
type RefEmergency = (typeof REF_EMERGENCIES)[number]
const EMERGENCIES = ['red-main', ...REF_EMERGENCIES] as const
type Emergency = (typeof EMERGENCIES)[number]
/** Conventional-commit types that are never a bugfix, even with a `Fixes:` trailer or "regression" in the subject. */
const NON_BUGFIX_SUBJECT_RE = /^(?:style|chore|test|docs)(?:\([^)]*\))?!?:/i
const SYSTEMIC_MARKER_RE = /^\s*Systemic-redesign:\s*\S|--systemic-redesign[ =]\S/im

type Env = Readonly<Record<string, string | undefined>>
type UsageErrorCtor = new (message: string) => Error

export interface RepeatPatchExemptionFields {
  readonly systemicRedesign?: string
  readonly emergency?: Emergency
  readonly emergencyRef?: string
}
interface TripwireJob extends RepeatPatchExemptionFields {
  readonly stream: string
  readonly promptFile: string
  readonly mode: string
}
type Exemption =
  | { readonly kind: 'none' }
  | { readonly kind: 'systemic-redesign'; readonly report: string }
  | { readonly kind: 'red-main'; readonly source: 'flag' | 'main-red.lock' }
  | { readonly kind: RefEmergency; readonly ref: string }

export interface RepeatPatchHit {
  readonly file: string
  /** Recent bugfix commits on `file`, newest first. */
  readonly shas: readonly string[]
}

/** Validate + normalize the exemption keys of one raw job (`systemicRedesign` resolves against `baseDir`). */
export function repeatPatchExemptionFields(
  raw: Readonly<Record<string, unknown>>,
  o: { mode: string; baseDir: string; where: string; UsageError: UsageErrorCtor },
): RepeatPatchExemptionFields {
  const { systemicRedesign: report, emergency, emergencyRef: ref } = raw
  const bad = (why: string): never => {
    throw new o.UsageError(`${o.where}: ${why}`)
  }
  if (report === undefined && emergency === undefined && ref === undefined) return {}
  if (o.mode !== 'implement')
    return bad('systemicRedesign / emergency / emergencyRef only apply to implement jobs')
  const text = (key: string, v: unknown): string =>
    typeof v === 'string' && v.trim() ? v.trim() : bad(`${key} must be a non-empty string`)
  const named = EMERGENCIES.find(e => e === emergency)
  if (emergency !== undefined && !named)
    return bad(
      `emergency must be one of ${EMERGENCIES.join('|')} (got ${JSON.stringify(emergency)})`,
    )
  if (ref !== undefined && !named) return bad('emergencyRef needs an emergency')
  return {
    ...(report === undefined
      ? {}
      : { systemicRedesign: resolve(o.baseDir, text('systemicRedesign', report)) }),
    ...(named ? { emergency: named } : {}),
    ...(ref === undefined ? {} : { emergencyRef: text('emergencyRef', ref) }),
  }
}

const isSystemic = (body: string): boolean => SYSTEMIC_MARKER_RE.test(body)

/** Commits brought in by a merge that itself carries the systemic-redesign marker. */
function systemicLandingShas(repoDir: string): Set<string> {
  const grep = ['-i', '--grep=systemic-redesign', '--format=%H%x1f%B%x1e']
  const out = git(repoDir, ['log', '--merges', `--since=${WINDOW}`, ...grep, 'HEAD'])
  const shas = new Set<string>()
  for (const record of out.split('\x1e')) {
    const [sha = '', body = ''] = record.trim().split('\x1f')
    if (!sha || !isSystemic(body)) continue
    for (const s of git(repoDir, ['rev-list', `${sha}^1..${sha}`]).split('\n')) shas.add(s)
  }
  return shas
}

/** Every tracked `src/server/**` file of `repoDir`'s HEAD with >= 2 bugfix commits in the window. */
export function readRepeatPatchedFiles(repoDir: string): RepeatPatchHit[] {
  const top = `:(top)${SERVER_DIR}`
  const landed = systemicLandingShas(repoDir)
  const isBugfix = (c: Commit) =>
    isFixCommit(c) &&
    !NON_BUGFIX_SUBJECT_RE.test(c.subject) &&
    !isSystemic(c.body) &&
    !landed.has(c.sha)
  const byFile = new Map<string, string[]>()
  for (const c of readHistorySince(repoDir, WINDOW, top).filter(isBugfix))
    for (const f of new Set(c.files)) byFile.set(f, [...(byFile.get(f) ?? []), c.sha.slice(0, 12)])
  const tracked = new Set(git(repoDir, ['ls-files', '--full-name', '--', top]).split('\n'))
  return [...byFile]
    .filter(([file, shas]) => shas.length >= REPEAT_THRESHOLD && tracked.has(file))
    .map(([file, shas]) => ({ file, shas }))
    .sort((a, b) => a.file.localeCompare(b.file))
}

export const leasesServerFiles = (lease: readonly string[]): boolean =>
  lease.some(g => leaseGlobsOverlap(g, `${SERVER_DIR}/**`))

export const leasedHits = (
  hits: readonly RepeatPatchHit[],
  lease: readonly string[],
): RepeatPatchHit[] => hits.filter(h => fileInLease(h.file, lease))

export const formatRepeatPatchHits = (hits: readonly RepeatPatchHit[]): string =>
  hits
    .map(h => `${h.file} has ${h.shas.length} bugfixes in the last 72 hours (${h.shas.join(', ')})`)
    .join('; ')

/** The job's own named exemption; a malformed one fails closed through `fail`. */
function namedExemption(job: TripwireJob, fail: (why: string) => never): Exemption {
  const refKind = REF_EMERGENCIES.find(e => e === job.emergency)
  if (refKind && job.emergencyRef === undefined)
    fail(
      `job ${job.stream}: ${EMERGENCY_FLAG} ${refKind} needs ${EMERGENCY_REF_FLAG} <audit-or-incident-ref>`,
    )
  if (job.systemicRedesign !== undefined) {
    const report = job.systemicRedesign
    let text = ''
    try {
      text = readFileSync(report, 'utf8')
    } catch (err) {
      const why = err instanceof Error ? err.message : String(err)
      fail(`job ${job.stream}: ${SYSTEMIC_REDESIGN_FLAG} report is unreadable: ${why}`)
    }
    if (!text.trim()) fail(`job ${job.stream}: ${SYSTEMIC_REDESIGN_FLAG} report ${report} is empty`)
    return { kind: 'systemic-redesign', report }
  }
  if (job.emergency === 'red-main') return { kind: 'red-main', source: 'flag' }
  if (refKind && job.emergencyRef !== undefined) return { kind: refKind, ref: job.emergencyRef }
  return { kind: 'none' }
}

function describeExemption(e: Exclude<Exemption, { kind: 'none' }>): string {
  switch (e.kind) {
    case 'systemic-redesign':
      return `systemic-redesign report=${JSON.stringify(e.report)}`
    case 'red-main':
      return `red-main source=${e.source}`
    case 'fp-p0':
    case 'post-merge-p0':
      return `${e.kind} ref=${JSON.stringify(e.ref)}`
    default: {
      const never: never = e
      throw new Error(`unknown tripwire exemption ${JSON.stringify(never)}`)
    }
  }
}

function briefLease(promptFile: string, readFile: (path: string) => string): string[] {
  let text: string
  try {
    text = readFile(promptFile)
  } catch {
    return [] // PROMPT_FILE_UNREADABLE owns this bounce (kovo-dispatch-preflight.mts)
  }
  return briefLeasePaths(text)
}

/** Throw REPEAT_PATCH_TRIPWIRE_TRIGGERED for the first malformed exemption, else for every unexempted hot lease. */
export function assertRepeatPatchTripwire(
  nodes: readonly { readonly job: TripwireJob; readonly lease?: readonly string[] }[],
  o: {
    readonly repoDir: string
    readonly env: Env
    readonly readFile: (path: string) => string
    readonly UsageError: UsageErrorCtor
    readonly notice: (line: string) => void
  },
): void {
  const fail = (why: string): never => {
    const message = `${REPEAT_PATCH_TRIPWIRE_TRIGGERED}: ${why}`
    throw Object.assign(new o.UsageError(message), { code: REPEAT_PATCH_TRIPWIRE_TRIGGERED })
  }
  const jobs = nodes
    .filter(n => n.job.mode === 'implement')
    .map(n => ({
      stream: n.job.stream,
      named: namedExemption(n.job, fail),
      lease: n.lease ?? briefLease(n.job.promptFile, o.readFile),
    }))
  let tripped: { stream: string; named: Exemption; hits: RepeatPatchHit[] }[] = []
  try {
    const leased = jobs.filter(j => leasesServerFiles(j.lease))
    if (!leased.length) return
    const hot = readRepeatPatchedFiles(o.repoDir)
    tripped = leased
      .map(({ stream, named, lease }) => ({ stream, named, hits: leasedHits(hot, lease) }))
      .filter(j => j.hits.length > 0)
  } catch (err) {
    fail(
      `cannot read the bugfix history of ${o.repoDir}: ${err instanceof Error ? err.message : err}`,
    )
  }
  if (!tripped.length) return
  const redMain = readRedLock(join(resolveKovoStatePath('gate', { ...o.env }), 'main-red.lock'))
  const blocked: string[] = []
  for (const { stream, named, hits } of tripped) {
    const exemption: Exemption =
      named.kind === 'none' && redMain ? { kind: 'red-main', source: 'main-red.lock' } : named
    if (exemption.kind === 'none') blocked.push(`job ${stream}: ${formatRepeatPatchHits(hits)}`)
    else
      o.notice(
        `[kovo-dispatch] REPEAT_PATCH_TRIPWIRE_EXEMPT stream=${stream} via=${describeExemption(exemption)} ` +
          `files=${hits.map(h => h.file).join(',')}`,
      )
  }
  if (blocked.length) fail(`${blocked.join(' | ')}. ${REPEAT_PATCH_FIX_HINT}`)
}
