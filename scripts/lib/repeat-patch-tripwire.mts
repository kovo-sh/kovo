/**
 * REPEAT_PATCH_TRIPWIRE (AGENTS.md "Systemic fixes" rule 6, enforced before a worker spawns): a bugfix-shaped
 * (`isBugfixShapedJob`: feature, council, migration and net-deletion jobs pass) `implement` job that
 * leases a `src/server/**` file with >= 2 bugfix commits in the last 72 hours fails closed with
 * `REPEAT_PATCH_TRIPWIRE_TRIGGERED` (exit 2 at `--validate`, launch, `--dag` and `--append`, appender and runner pickup
 * alike: the one caller is `validateDispatchJobs`), unless the job names one of:
 *   - `--systemic-redesign <report>` / DAG `"systemicRedesign"`: an existing, structured audit / council report
 *     (`reportProblem`);
 *   - red main: `main-red.lock` on disk (state location `gate`), or `--emergency red-main` / DAG `"emergency"`;
 *   - `--emergency fp-p0` with a non-empty `--emergency-ref <ref>` / DAG `"emergencyRef"`;
 *   - `--emergency post-merge-p0` with a ref: the fix-forward of an open post-merge review P0. The automated P0
 *     dispatcher names it on every manifest (`writeP0DagManifest`, ref = its `fix-p0-<id>` stream): refusing that
 *     worker would leave the P0 without an owner while its file stays hot. It never covers a kernel file
 *     (post-merge-p0-kernel.mts `isKernelFile`, KERNEL-REVIEW-FIRST a): patching the same rule again and again is what
 *     that block is for, so such a P0 needs a redesign report, not another automatic patch (its supervisor stops
 *     retrying and tells the owner room, post-merge-p0-repeat-patch.mts). While `main-red.lock` is
 *     on disk the red-main exemption applies to it instead, kernel files included.
 * A `"branchJoin": "<sha>"` job (host-written only: the orphan repair of a CONFLICT_DEFERRED ticket) joins the finished
 * branch `agents/<stream>` at that head with main. The join is no new bugfix of the files the branch already changed, so
 * those are not counted (kernel files included: the kernel lane still reviews the result). Git decides which files they
 * are (`joinedFiles`), never the job, and every other leased hot file still trips.
 * A malformed exemption (missing report, a ref-bearing emergency without a ref) is rejected even when no leased file is hot.
 *
 * "Bugfix" is the shared `isFixCommit` (repeat-hit-adt-gate.mts), minus every other conventional-commit type (`feat:`,
 * `refactor:`, `chore:`, ...), commits that only remove `src/server` lines, commits landed by a council / migration /
 * deletion stream's merge, and systemic redesigns (`Systemic-redesign: <report>` / `--systemic-redesign <report>` in the
 * commit, or in the merge that landed it). A merged branch counts through its own fix commits, never twice.
 *
 * Lease = the DAG node's `lease`, else (single job, lease-less node) the brief's own lease section.
 */
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { briefLeasePaths } from './dispatch-lease-prompt-inject.mts'
import { resolveKovoStatePath } from './kovo-state-dir.mts'
import { isKernelFile } from './post-merge-p0-kernel.mts'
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

/** DAG job key of a branch join (no CLI flag). */
export const BRANCH_JOIN_KEY = 'branchJoin'

/** The deliberate refusal of an automatic P0 fix (post-merge-p0-repeat-patch.mts reads it back from the dispatch log). */
export const POST_MERGE_P0_KERNEL_REFUSAL = `${EMERGENCY_FLAG} post-merge-p0 never covers a kernel file`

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
const NON_BUGFIX_SUBJECT_RE =
  /^(?:style|chore|test|docs|feat|refactor|perf|build|ci)(?:\([^)]*\))?!?:/i
const SYSTEMIC_MARKER_RE = /^\s*Systemic-redesign:\s*\S|--systemic-redesign[ =]\S/im

/** `Merge agents/<stream> ...`: the stream a merge lands (never the target of a `Merge main into agents/<stream>`). */
const LANDED_STREAM_RE = /^Merge (?:branch ')?agents\/([\w.-]+)/

/** Streams that are a council refactor, feature or migration whatever else their name says. */
const PLANNED_STREAM_RE = /^(?:council|tsaf|tsfn|feat|feature)-|-wave-h(?:-|$)/
/** `fix-*`, `bugfix-*`, `hotfix-*`, `sl-fix-*`, `p<n>*-fix*`, and a trailing `-fix`. */
const FIX_STREAM_RE = /^(?:fix|bugfix|hotfix|sl-fix)-|^p\d.*-fix|-fix$/
const DELETION_STREAM_RE = /(?:^|-)(?:delete|retire)-|-(?:cutover|cleanup)/
/** Tracks whose rows are point patches unless the name says otherwise. */
const PATCH_TRACK_RE = /^(?:recall|c60)-/
/** An approved architecture decision, anywhere in the brief. */
const COUNCIL_BRIEF_RE =
  /\bcouncil\b[^\n]*\b(?:blueprint|architecture|refactor)|\bDECISION:[^\n]*\brefactor/i
/** Non-bugfix scope stated by the title or goal; a prohibition ("do not refactor") states none. */
const PLANNED_SCOPE_RE =
  /(?<!\b(?:no|not|never|without|avoid)\s(?:an?\s|any\s)?)\b(?:refactor|migrat(?:e|ion)|feature|net[- ](?:code[- ])?deletion|dead[- ]code|cutover)/i
const BUGFIX_SCOPE_RE = /\b(?:bug[- ]?fix|hotfix|point[- ]fix)|^(?:#\s+)?(?:[-*]\s+)?fix\b/im

type Env = Readonly<Record<string, string | undefined>>
type UsageErrorCtor = new (message: string) => Error

export interface RepeatPatchExemptionFields {
  readonly systemicRedesign?: string
  readonly emergency?: Emergency
  readonly emergencyRef?: string
  /** Full sha of the finished `agents/<stream>` head this job joins with main. */
  readonly branchJoin?: string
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
  const { systemicRedesign: report, emergency, emergencyRef: ref, branchJoin: join } = raw
  const bad = (why: string): never => {
    throw new o.UsageError(`${o.where}: ${why}`)
  }
  if ([report, emergency, ref, join].every(v => v === undefined)) return {}
  if (o.mode !== 'implement')
    return bad(
      'systemicRedesign / emergency / emergencyRef / branchJoin only apply to implement jobs',
    )
  const text = (key: string, v: unknown): string =>
    typeof v === 'string' && v.trim() ? v.trim() : bad(`${key} must be a non-empty string`)
  const named = EMERGENCIES.find(e => e === emergency)
  if (emergency !== undefined && !named)
    return bad(
      `emergency must be one of ${EMERGENCIES.join('|')} (got ${JSON.stringify(emergency)})`,
    )
  if (ref !== undefined && !named) return bad('emergencyRef needs an emergency')
  if (join !== undefined && !(typeof join === 'string' && /^[0-9a-f]{40}$/.test(join)))
    return bad(`${BRANCH_JOIN_KEY} must be a full commit sha (got ${JSON.stringify(join)})`)
  return {
    ...(report === undefined
      ? {}
      : { systemicRedesign: resolve(o.baseDir, text('systemicRedesign', report)) }),
    ...(named ? { emergency: named } : {}),
    ...(ref === undefined ? {} : { emergencyRef: text('emergencyRef', ref) }),
    ...(typeof join === 'string' ? { branchJoin: join } : {}),
  }
}

/** What a stream's name alone says about its job. */
function streamShape(stream: string): 'bugfix' | 'exempt' | 'unnamed' {
  if (PLANNED_STREAM_RE.test(stream)) return 'exempt'
  if (FIX_STREAM_RE.test(stream)) return 'bugfix'
  if (DELETION_STREAM_RE.test(stream)) return 'exempt'
  return PATCH_TRACK_RE.test(stream) ? 'bugfix' : 'unnamed'
}

/** Markdown lines outside fenced code. */
function proseLines(text: string): string[] {
  let fenced = false
  return text.split('\n').filter(line => {
    const fence = /^\s*(?:```|~~~)/.test(line)
    if (fence) fenced = !fenced
    return !fence && !fenced
  })
}

/** The brief's title, preamble and goal: where it states its own scope (never its rules or verification boilerplate). */
function briefScope(text: string): string {
  let inScope = true
  return proseLines(text)
    .filter(line => {
      if (/^##\s/.test(line)) inScope = /^##\s+(?:goal|objective|task|summary)\b/i.test(line)
      return inScope
    })
    .join('\n')
}

/**
 * The one job classifier of the dispatcher tripwire, the drainer and fleet-snapshot: only a point bugfix is gated. The
 * stream name (a backlog row's id) decides; an uninformative name defers to the scope its brief states.
 */
export function isBugfixShapedJob(job: {
  readonly stream: string
  /** null: unreadable, so only the name can say (the unreadable brief is its own bounce). */
  readonly briefText: string | null
}): boolean {
  const shape = streamShape(job.stream)
  if (shape !== 'unnamed') return shape === 'bugfix'
  if (job.briefText === null || COUNCIL_BRIEF_RE.test(job.briefText)) return false
  const scope = briefScope(job.briefText)
  return BUGFIX_SCOPE_RE.test(scope) && !PLANNED_SCOPE_RE.test(scope)
}

const isSystemic = (body: string): boolean => SYSTEMIC_MARKER_RE.test(body)

/**
 * Commits landed by a merge that carries the systemic-redesign marker or lands an exempt stream. A bugfix stream merged
 * into an exempt integration branch keeps its own commits countable.
 */
function exemptLandingShas(repoDir: string): Set<string> {
  const log = ['log', `--since=${WINDOW}`, '--format=%H%x1f%P%x1f%B%x1e', 'HEAD']
  const commits = new Map<string, { parents: string[]; body: string }>()
  for (const record of git(repoDir, log).split('\x1e')) {
    const [sha = '', parents = '', body = ''] = record.trim().split('\x1f')
    if (sha) commits.set(sha, { parents: parents.split(' ').filter(Boolean), body })
  }
  /** `from` and its ancestors in the window, minus `stop`. */
  const reach = (from: string, stop: ReadonlySet<string>): Set<string> => {
    const seen = new Set<string>()
    const todo = [from]
    for (let sha = todo.pop(); sha !== undefined; sha = todo.pop()) {
      const commit = commits.get(sha)
      if (!commit || seen.has(sha) || stop.has(sha)) continue
      seen.add(sha)
      todo.push(...commit.parents)
    }
    return seen
  }
  const exempt = new Set<string>()
  const systemic = new Set<string>()
  const bugfix = new Set<string>()
  for (const [sha, { parents, body }] of commits) {
    const stream = LANDED_STREAM_RE.exec(body)?.[1]
    const shape = stream === undefined ? 'unnamed' : streamShape(stream)
    const marked = parents.length > 1 && isSystemic(body)
    if (!marked && shape === 'unnamed') continue
    const into = marked ? systemic : shape === 'exempt' ? exempt : bugfix
    const base = parents[0] === undefined ? new Set<string>() : reach(parents[0], new Set())
    for (const landed of reach(sha, base)) into.add(landed)
  }
  for (const sha of bugfix) exempt.delete(sha)
  for (const sha of systemic) exempt.add(sha)
  return exempt
}

/** Commits that add no `src/server` line and remove at least one. */
function pureDeletionShas(repoDir: string, top: string): Set<string> {
  const log = ['log', '--no-merges', `--since=${WINDOW}`, '--numstat', '--format=%x1e%H', 'HEAD']
  const shas = new Set<string>()
  for (const record of git(repoDir, [...log, '--', top]).split('\x1e')) {
    const [sha = '', ...rows] = record.split('\n').filter(Boolean)
    const stats = rows.map(row => row.split('\t'))
    // A binary file's `-` count is never '0', so a commit touching one is not a pure deletion.
    if (stats.every(([added]) => added === '0') && stats.some(([, gone]) => Number(gone) > 0))
      shas.add(sha)
  }
  return shas
}

/** Every tracked `src/server/**` file of `repoDir`'s HEAD with >= 2 bugfix commits in the window. */
export function readRepeatPatchedFiles(repoDir: string): RepeatPatchHit[] {
  const top = `:(top)${SERVER_DIR}`
  const landed = exemptLandingShas(repoDir)
  const deletions = pureDeletionShas(repoDir, top)
  const isBugfix = (c: Commit) =>
    isFixCommit(c) &&
    !NON_BUGFIX_SUBJECT_RE.test(c.subject) &&
    !isSystemic(c.body) &&
    !landed.has(c.sha) &&
    !deletions.has(c.sha)
  const byFile = new Map<string, string[]>()
  for (const c of readHistorySince(repoDir, WINDOW, top).filter(isBugfix))
    for (const f of new Set(c.files)) byFile.set(f, [...(byFile.get(f) ?? []), c.sha.slice(0, 12)])
  const tracked = new Set(git(repoDir, ['ls-files', '--full-name', '--', top]).split('\n'))
  return [...byFile]
    .filter(([file, shas]) => shas.length >= REPEAT_THRESHOLD && tracked.has(file))
    .map(([file, shas]) => ({ file, shas }))
    .sort((a, b) => a.file.localeCompare(b.file))
}

/**
 * The files the unlanded branch `agents/<stream>` already changed since it left main: all its join with main may touch.
 * Null when `head` is not that branch's head (the claim names no such join). Throws when git cannot say.
 */
function joinedFiles(repoDir: string, stream: string, head: string): ReadonlySet<string> | null {
  const branch = `refs/heads/agents/${stream}^{commit}`
  if (git(repoDir, ['rev-parse', '--verify', branch]).trim() !== head) return null
  const diff = ['diff', '--name-only', '-z', '--no-renames', `refs/heads/main...${head}`]
  return new Set(git(repoDir, diff).split('\0').filter(Boolean))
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

/** Why `text` is not a real audit / council report (null: it is one). Structure only, outside fenced code. */
function reportProblem(text: string): string | null {
  if (!text.trim()) return 'is empty'
  const lines = proseLines(text)
  if (!lines.some(line => /^#\s+\S.{3,}/.test(line))) return 'has no top-level `# <title>` heading'
  const first = lines.findIndex(line => /^##\s+\S/.test(line))
  if (first === -1) return 'has no `## <section>` heading'
  const sections = lines.slice(first)
  const prose = sections.filter(line => !/^\s*#/.test(line))
  if (!prose.some(line => /[\p{L}\p{N}]\S*\s+\S*[\p{L}\p{N}]/u.test(line)))
    return 'has headings but no body text'
  const covers = /\b(?:verdict|summary|root cause|architecture|changes|redesign|rationale)\b/i
  if (
    sections.filter(line => /^##\s+\S/.test(line)).length < 2 &&
    !covers.test(sections.join('\n'))
  )
    return 'needs a second `##` section, or one covering the verdict, root cause or redesign'
  return null
}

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
    const problem = reportProblem(text)
    if (problem !== null)
      fail(`job ${job.stream}: ${SYSTEMIC_REDESIGN_FLAG} report ${report} ${problem}`)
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

function readBrief(promptFile: string, readFile: (path: string) => string): string | null {
  try {
    return readFile(promptFile)
  } catch {
    return null // PROMPT_FILE_UNREADABLE owns this bounce (kovo-dispatch-preflight.mts)
  }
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
  /** `hits` the join does not explain: new edits, still counted. */
  const beyondJoin = (stream: string, head: string, hits: RepeatPatchHit[]): RepeatPatchHit[] => {
    let files: ReadonlySet<string> | null
    try {
      files = joinedFiles(o.repoDir, stream, head)
    } catch (err) {
      return fail(
        `cannot read the branch agents/${stream}: ${err instanceof Error ? err.message : err}`,
      )
    }
    if (files === null)
      return fail(`job ${stream}: ${BRANCH_JOIN_KEY} ${head} is not the head of agents/${stream}`)
    const joined = hits.filter(h => files.has(h.file))
    if (joined.length)
      o.notice(
        `[kovo-dispatch] REPEAT_PATCH_TRIPWIRE_EXEMPT stream=${stream} via=branch-join head=${head} ` +
          `files=${joined.map(h => h.file).join(',')}`,
      )
    return hits.filter(h => !files.has(h.file))
  }
  const jobs = nodes
    .filter(n => n.job.mode === 'implement')
    .map(n => {
      const { stream, promptFile } = n.job
      const briefText = readBrief(promptFile, o.readFile)
      return {
        stream,
        named: namedExemption(n.job, fail),
        join: n.job.branchJoin,
        lease: n.lease ?? (briefText === null ? [] : briefLeasePaths(briefText)),
        gated: isBugfixShapedJob({ stream, briefText }),
      }
    })
  let tripped: { stream: string; named: Exemption; join?: string; hits: RepeatPatchHit[] }[] = []
  try {
    const leased = jobs.filter(j => j.gated && leasesServerFiles(j.lease))
    if (!leased.length) return
    const hot = readRepeatPatchedFiles(o.repoDir)
    tripped = leased
      .map(({ lease, ...j }) => ({ ...j, hits: leasedHits(hot, lease) }))
      .filter(j => j.hits.length > 0)
  } catch (err) {
    fail(
      `cannot read the bugfix history of ${o.repoDir}: ${err instanceof Error ? err.message : err}`,
    )
  }
  tripped = tripped
    .map(j => (j.join === undefined ? j : { ...j, hits: beyondJoin(j.stream, j.join, j.hits) }))
    .filter(j => j.hits.length > 0)
  if (!tripped.length) return
  const redMain = readRedLock(join(resolveKovoStatePath('gate', { ...o.env }), 'main-red.lock'))
  const blocked: string[] = []
  const kernelHits = (hits: readonly RepeatPatchHit[]): RepeatPatchHit[] => {
    try {
      return hits.filter(h => isKernelFile(o.repoDir, h.file))
    } catch (err) {
      return fail(`cannot read the kernel manifest: ${err instanceof Error ? err.message : err}`)
    }
  }
  for (const { stream, named, hits } of tripped) {
    // The lock admits any job, so naming post-merge-p0 (refused on kernel files) must not lose that.
    const lockApplies = redMain && (named.kind === 'none' || named.kind === 'post-merge-p0')
    const exemption: Exemption = lockApplies ? { kind: 'red-main', source: 'main-red.lock' } : named
    if (exemption.kind === 'none') blocked.push(`job ${stream}: ${formatRepeatPatchHits(hits)}`)
    else if (exemption.kind === 'post-merge-p0' && kernelHits(hits).length > 0)
      blocked.push(
        `job ${stream}: ${POST_MERGE_P0_KERNEL_REFUSAL}: ${formatRepeatPatchHits(kernelHits(hits))}`,
      )
    else
      o.notice(
        `[kovo-dispatch] REPEAT_PATCH_TRIPWIRE_EXEMPT stream=${stream} via=${describeExemption(exemption)} ` +
          `files=${hits.map(h => h.file).join(',')}`,
      )
  }
  if (blocked.length) fail(`${blocked.join(' | ')}. ${REPEAT_PATCH_FIX_HINT}`)
}
