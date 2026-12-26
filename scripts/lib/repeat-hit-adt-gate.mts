#!/usr/bin/env node
/**
 * Generalized Guard B — mechanical 2nd-hit escalation (AGENTS.md "Systemic fixes" rule 6).
 *
 * A `src/server/kernel/**` file touched by >= `threshold` (default 2) fix commits in the recent history
 * window is a REPEAT-HIT file. A candidate branch that lands another point patch (a fix commit) on such a
 * file must ALSO carry a structural guard, else it is flagged `REPEAT_HIT_REQUIRES_ADT_OR_AST_GATE`:
 *   (a) `ast_gate`    — adds/edits a `scripts/static-invariants/<rule>.mts` plugin or legacy `scripts/check-*.{ts,mts}` gate;
 *   (b) `kernel_adt`  — adds a branded / discriminated ADT (`unique symbol`, `Brand<`, `__brand`, `kind: '…'`)
 *                       in `src/server/kernel/support/**`;
 *   (c) `waiver`      — an explicit `Repeat-hit-waiver: <ticket>` commit trailer.
 *
 * Fix commit = `isFixCommit`: a `Fixes: <id>` trailer or a `fix(...)!:` / hotfix / regression subject. This module
 * is the ONE authority for "fix commit" and shallow-clone boundary exclusion: the R3-10 repeat-patch tripwire in
 * `scripts/parallel-pulse.sh` requires `isFixCommit` / `extractFixesIds` / `readShallowBoundary` from here.
 *
 * CLI:
 *   node scripts/lib/repeat-hit-adt-gate.mts --base <ref> --head <ref> [--window N] [--threshold N] [--json]
 *       exit 0 PASS, 1 REPEAT_HIT_REQUIRES_ADT_OR_AST_GATE, 2 usage/git error (merge-train / pre-enqueue).
 *   node scripts/lib/repeat-hit-adt-gate.mts pulse --base <ref> --rows <pulse rows>   -> JSON (never fails)
 *   node scripts/lib/repeat-hit-adt-gate.mts render-pulse < <pulse JSON>              -> text
 *   node scripts/lib/repeat-hit-adt-gate.mts render-r310 < <R3-10 JSON>               -> text (parallel-pulse.sh)
 */

import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

export const REPEAT_HIT_CODE = 'REPEAT_HIT_REQUIRES_ADT_OR_AST_GATE'
const KERNEL_PREFIX = 'src/server/kernel/'
const KERNEL_SUPPORT_PREFIX = 'src/server/kernel/support/'
const AST_GATE_RE = /^scripts\/(?:check-[^/]+\.m?ts|static-invariants\/[^/]+\.mts)$/
const FIX_SUBJECT_RE = /^fix(?:\([^)]*\))?[!:]|\b(?:hotfix|regression)\b/i
const FIXES_LINE_RE = /^\s*Fixes:\s*(.+)$/gim
const FIX_ID_TOKEN_RE =
  /^(?:R[1-4]-[CHML]-\d+[a-z]?|R[2-3]-\d+[a-z]?|CQ-\d+[a-z]?|[CHML]-\d+[a-z]?|DD-\d+|#[0-9]+)$/i
const WAIVER_RE = /^\s*Repeat-hit-waiver:\s*(\S.*?)\s*$/im
const ADT_MARKER_RES = [/\bunique\s+symbol\b/, /\bBrand</, /__brand\b/, /\bkind\s*:\s*['"`]/]

export interface Commit {
  readonly sha: string
  readonly subject: string
  readonly body: string
  readonly files: readonly string[]
}
export interface AddedLine {
  readonly file: string
  readonly text: string
}
export interface Candidate {
  readonly commits: readonly Commit[]
  readonly files: readonly string[]
  readonly addedLines: readonly AddedLine[]
}
export type StructuralGuard =
  | { readonly kind: 'ast_gate'; readonly files: readonly string[] }
  | { readonly kind: 'kernel_adt'; readonly files: readonly string[] }
  | { readonly kind: 'waiver'; readonly ticket: string }
export interface CommitBrief {
  readonly sha: string
  readonly subject: string
}
export interface RepeatHit {
  readonly file: string
  readonly subsystem: string
  readonly priorFixCommits: readonly CommitBrief[]
  readonly candidateFixCommits: readonly CommitBrief[]
  readonly requiredAction: string
}
export type RepeatHitReport =
  | {
      readonly verdict: 'pass'
      readonly reason: 'no_repeat_hit_patch'
      readonly repeatHits: readonly []
    }
  | {
      readonly verdict: 'pass'
      readonly reason: 'guarded'
      readonly guards: readonly StructuralGuard[]
      readonly repeatHits: readonly RepeatHit[]
    }
  | {
      readonly verdict: 'fail'
      readonly code: typeof REPEAT_HIT_CODE
      readonly repeatHits: readonly RepeatHit[]
    }

type PulseBranch =
  | { readonly branch: string; readonly report: RepeatHitReport }
  | { readonly branch: string; readonly error: string }
interface PulseResult {
  readonly error?: string
  readonly branches: readonly PulseBranch[]
}

const assertNever = (x: never): never => {
  throw new Error(`unreachable repeat-hit variant: ${JSON.stringify(x)}`)
}

/** `Fixes:` trailer IDs (first token of each clause, plus later tokens shaped like audit IDs), deduped. */
export function extractFixesIds(body: string): string[] {
  const out: string[] = []
  const seen = new Set<string>()
  for (const m of body.matchAll(FIXES_LINE_RE)) {
    const val = (m[1] ?? '').trim()
    if (!val) continue
    for (const clause of val.split(',')) {
      const tokens = clause.trim().split(/\s+/).filter(Boolean)
      for (let i = 0; i < tokens.length; i += 1) {
        const cleaned = (tokens[i] ?? '').replace(/^[`([{"']+|[`)\]}"'.,;:]+$/g, '')
        if (
          !cleaned ||
          !/[A-Za-z0-9]/.test(cleaned) ||
          /^(?:none|n\/a|null|todo|tbd)$/i.test(cleaned)
        )
          continue
        if (i !== 0 && !FIX_ID_TOKEN_RE.test(cleaned)) continue
        const key = cleaned.toUpperCase()
        if (seen.has(key)) continue
        seen.add(key)
        out.push(cleaned)
      }
    }
  }
  return out
}

/** The single "fix commit" predicate shared with the R3-10 tripwire in scripts/parallel-pulse.sh. */
export function isFixCommit(c: Pick<Commit, 'subject' | 'body'>): boolean {
  return extractFixesIds(c.body).length > 0 || FIX_SUBJECT_RE.test(c.subject)
}

const isKernelFile = (f: string): boolean => f.startsWith(KERNEL_PREFIX)
const brief = (c: Commit): CommitBrief => ({ sha: c.sha.slice(0, 12), subject: c.subject })
const subsystemOf = (file: string): string => {
  const rel = file.slice(KERNEL_PREFIX.length)
  const slash = rel.lastIndexOf('/')
  return slash < 0 ? 'kernel' : `kernel/${rel.slice(0, slash)}`
}

/** Kernel files hit by >= threshold fix commits in `history`. */
export function findRepeatHitFiles(
  history: readonly Commit[],
  threshold: number,
): Map<string, Commit[]> {
  const byFile = new Map<string, Commit[]>()
  for (const c of history) {
    if (!isFixCommit(c)) continue
    for (const f of new Set(c.files.filter(isKernelFile))) {
      const list = byFile.get(f) ?? []
      list.push(c)
      byFile.set(f, list)
    }
  }
  return new Map([...byFile].filter(([, list]) => list.length >= threshold))
}

export function detectStructuralGuards(candidate: Candidate): StructuralGuard[] {
  const guards: StructuralGuard[] = []
  const gates = [...new Set(candidate.files.filter(f => AST_GATE_RE.test(f)))].sort()
  if (gates.length > 0) guards.push({ kind: 'ast_gate', files: gates })
  const adtFiles = new Set<string>()
  for (const { file, text } of candidate.addedLines) {
    if (file.startsWith(KERNEL_SUPPORT_PREFIX) && ADT_MARKER_RES.some(re => re.test(text)))
      adtFiles.add(file)
  }
  if (adtFiles.size > 0) guards.push({ kind: 'kernel_adt', files: [...adtFiles].sort() })
  for (const c of candidate.commits) {
    const ticket = WAIVER_RE.exec(c.body)?.[1]
    if (ticket) {
      guards.push({ kind: 'waiver', ticket })
      break
    }
  }
  return guards
}

const requiredActionFor = (file: string, priorCount: number): string =>
  `${file} already has ${priorCount} fix commits in the window; pair this point patch with (a) a new/edited ` +
  `scripts/static-invariants/<rule>.mts plugin (or legacy scripts/check-*.ts|mts) AST gate, (b) a branded/discriminated ADT in ${KERNEL_SUPPORT_PREFIX}** ` +
  `(unique symbol / Brand< / kind: discriminant), or (c) a 'Repeat-hit-waiver: <ticket>' trailer`

export function evaluateRepeatHit(input: {
  readonly history: readonly Commit[]
  readonly candidate: Candidate
  readonly threshold?: number
}): RepeatHitReport {
  const { history, candidate, threshold = 2 } = input
  const repeat = findRepeatHitFiles(history, threshold)
  const candidateShas = new Set(candidate.commits.map(c => c.sha))
  const repeatHits: RepeatHit[] = []
  for (const [file, prior] of [...repeat].sort(([a], [b]) => a.localeCompare(b))) {
    const patches = candidate.commits.filter(c => isFixCommit(c) && c.files.includes(file))
    if (patches.length === 0) continue
    const priorOnly = prior.filter(c => !candidateShas.has(c.sha))
    if (priorOnly.length < threshold) continue
    repeatHits.push({
      file,
      subsystem: subsystemOf(file),
      priorFixCommits: priorOnly.map(brief),
      candidateFixCommits: patches.map(brief),
      requiredAction: requiredActionFor(file, priorOnly.length),
    })
  }
  if (repeatHits.length === 0)
    return { verdict: 'pass', reason: 'no_repeat_hit_patch', repeatHits: [] }
  const guards = detectStructuralGuards(candidate)
  if (guards.length > 0) return { verdict: 'pass', reason: 'guarded', guards, repeatHits }
  return { verdict: 'fail', code: REPEAT_HIT_CODE, repeatHits }
}

const describeGuard = (g: StructuralGuard): string => {
  switch (g.kind) {
    case 'waiver':
      return `waiver ${g.ticket}`
    case 'ast_gate':
    case 'kernel_adt':
      return `${g.kind} ${g.files.join(',')}`
    default:
      return assertNever(g)
  }
}

export function formatDiagnostic(report: RepeatHitReport, label = ''): string[] {
  const at = label ? ` [${label}]` : ''
  switch (report.verdict) {
    case 'pass':
      if (report.reason === 'no_repeat_hit_patch')
        return [`repeat-hit ADT gate${at}: PASS (no repeat-hit kernel patch)`]
      return [
        `repeat-hit ADT gate${at}: PASS (repeat-hit ${report.repeatHits.map(h => h.file).join(', ')} ` +
          `guarded by ${report.guards.map(describeGuard).join('; ')})`,
      ]
    case 'fail':
      return report.repeatHits.map(
        h =>
          `${REPEAT_HIT_CODE}${at}: ${h.file} (subsystem ${h.subsystem}; prior fix commits: ` +
          `${h.priorFixCommits.map(c => `${c.sha.slice(0, 9)} ${c.subject}`).join(' | ')}; ` +
          `candidate: ${h.candidateFixCommits.map(c => c.sha.slice(0, 9)).join(', ')}) — ${h.requiredAction}`,
      )
    default:
      return assertNever(report)
  }
}

// --- git readers -----------------------------------------------------------------------------------

export function git(root: string, args: readonly string[]): string {
  return execFileSync('git', ['-C', root, ...args], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: 64 * 1024 * 1024,
  })
}

const nonEmptyLines = (s: string): string[] =>
  s
    .split('\n')
    .map(l => l.trim())
    .filter(Boolean)

/**
 * Grafted boundary commits of a shallow clone. `git log --name-only` lists the WHOLE TREE as the diff of
 * such a parentless graft, so every reader of fix history must skip them (else one fix commit marks every
 * file). Shared with the R3-10 tripwire in scripts/parallel-pulse.sh.
 */
export function readShallowBoundary(root: string): Set<string> {
  const abs = resolve(root, git(root, ['rev-parse', '--git-path', 'shallow']).trim())
  if (!existsSync(abs)) return new Set()
  return new Set(nonEmptyLines(readFileSync(abs, 'utf8')))
}

function readCommits(root: string, logArgs: readonly string[]): Commit[] {
  const boundary = readShallowBoundary(root)
  const out = git(root, [
    'log',
    '--no-merges',
    '--format=%x1e%H%x1f%B%x1d',
    '--name-only',
    ...logArgs,
  ])
  const commits: Commit[] = []
  for (const chunk of out.split('\x1e')) {
    if (!chunk.trim()) continue
    const [sha = '', rest = ''] = chunk.split('\x1f')
    const [body = '', files = ''] = rest.split('\x1d')
    if (boundary.has(sha.trim())) continue
    commits.push({
      sha: sha.trim(),
      subject: body.split('\n')[0] ?? '',
      body,
      files: nonEmptyLines(files),
    })
  }
  return commits
}

export function readHistory(root: string, base: string, window: number): Commit[] {
  return readCommits(root, ['-n', String(window), base])
}

/** Non-merge commits reachable from HEAD since `since` (a git date) that touch `pathspec`; `files` lists only those. */
export function readHistorySince(root: string, since: string, pathspec: string): Commit[] {
  return readCommits(root, [`--since=${since}`, 'HEAD', '--', pathspec])
}

export function readCandidate(root: string, base: string, head: string): Candidate {
  const range = `${base}...${head}`
  const files = nonEmptyLines(git(root, ['diff', '--name-only', range]))
  const diff = git(root, ['diff', '--no-color', '--unified=0', range, '--', KERNEL_SUPPORT_PREFIX])
  const addedLines: AddedLine[] = []
  let current = ''
  for (const line of diff.split('\n')) {
    if (line.startsWith('+++ ')) current = line.startsWith('+++ b/') ? line.slice(6) : ''
    else if (line.startsWith('+') && current)
      addedLines.push({ file: current, text: line.slice(1) })
  }
  return { commits: readCommits(root, [`${base}..${head}`]), files, addedLines }
}

// --- R3-10 pulse render (moved verbatim from parallel-pulse.sh) -------------------------------------

interface R310Escalation {
  file: string
  reasons: string[]
  fixesIds?: string[]
  commits?: string[]
}
interface R310DebtEntry {
  id: string
  legacyPath: string
  replacement: string
  owner: string
  target: string
  status: string
  overdue?: boolean
  retired?: boolean
}
interface R310Stream {
  sha: string
  subject: string
  added: number
  deleted: number
  net: number
}
export interface R310Data {
  repeatPatchEscalations?: R310Escalation[]
  repeatPatchWindow?: number
  deletionDebt?: {
    path: string
    open: number
    overdue: number
    retired: number
    entries?: R310DebtEntry[]
  }
  netServerLoc?: {
    baseRef: string | null
    totalAdded: number
    totalDeleted: number
    totalNet: number
    streams?: R310Stream[]
  }
  shallowHistory?: { shallow: boolean; skippedBoundaryCommits?: string[] }
}

export function renderR310(data: R310Data): string[] {
  const lines: string[] = []
  const esc = Array.isArray(data.repeatPatchEscalations) ? data.repeatPatchEscalations : []
  if (esc.length > 0) {
    for (const item of esc) {
      const fixesStr =
        item.fixesIds && item.fixesIds.length > 0 ? `; Fixes: ${item.fixesIds.join(', ')}` : ''
      const commitsStr =
        item.commits && item.commits.length > 0 ? `; commits: ${item.commits.join(', ')}` : ''
      lines.push(
        `ESCALATE ARCHITECTURE MOVE: ${item.file} (${item.reasons.join('; ')}${commitsStr}${fixesStr}) — per AGENTS.md ` +
          'Systemic Fixes rule 6, pause and open a systemic refactor ticket + reviewer sign-off ' +
          '(advisory; never blocks urgent critical fixes)',
      )
    }
  } else {
    lines.push(
      `repeat-patch tripwire (last ${data.repeatPatchWindow ?? 30} commits): ok (0 escalations)`,
    )
  }
  const dd = data.deletionDebt ?? {
    path: 'STREAM-BACKLOG.md',
    open: 0,
    overdue: 0,
    retired: 0,
    entries: [],
  }
  const entries = dd.entries ?? []
  lines.push(
    `deletion debt (${dd.path}): ${dd.open} open, ${dd.overdue} overdue, ${dd.retired} retired`,
  )
  for (const e of entries.filter(x => x.overdue)) {
    lines.push(
      `ACTION DELETION DEBT OVERDUE: ${e.id} (${e.legacyPath}) owner=${e.owner} target=${e.target}`,
    )
  }
  for (const e of entries.filter(x => !x.retired && !x.overdue).slice(0, 6)) {
    lines.push(
      `  ${e.id} [${e.status}] ${e.legacyPath} -> ${e.replacement} (owner: ${e.owner}, target: ${e.target})`,
    )
  }
  const loc = data.netServerLoc ?? {
    baseRef: null,
    totalAdded: 0,
    totalDeleted: 0,
    totalNet: 0,
    streams: [],
  }
  const streams = loc.streams ?? []
  const fmtSigned = (n: number): string => (n >= 0 ? `+${n}` : `${n}`)
  lines.push(
    `net src/server LOC (last ${streams.length} landed commits${loc.baseRef ? ` on ${loc.baseRef}` : ''}): ` +
      `${fmtSigned(loc.totalNet)} (+${loc.totalAdded}/-${loc.totalDeleted})`,
  )
  for (const s of streams.filter(x => x.added > 0 || x.deleted > 0).slice(0, 8)) {
    lines.push(`  ${s.sha}  net ${fmtSigned(s.net)} (+${s.added}/-${s.deleted})  ${s.subject}`)
  }
  if (data.shallowHistory?.shallow) {
    const skipped = data.shallowHistory.skippedBoundaryCommits ?? []
    lines.push(
      `WARN shallow clone: ${skipped.length} grafted boundary commit(s) excluded from repeat-patch/LOC history` +
        (skipped.length > 0 ? ` (${skipped.join(', ')})` : '') +
        ' — fetch full history for a complete audit',
    )
  }
  return lines
}

// --- CLI -------------------------------------------------------------------------------------------

type Command = 'check' | 'pulse' | 'render-pulse' | 'render-r310'
interface CliOptions {
  cmd: Command
  base: string
  head: string
  rows: string
  window: string
  threshold: string
  json: boolean
}
const COMMANDS: readonly Command[] = ['check', 'pulse', 'render-pulse', 'render-r310']
const VALUE_FLAGS = ['base', 'head', 'rows', 'window', 'threshold'] as const
type ValueFlag = (typeof VALUE_FLAGS)[number]

function parseArgs(argv: readonly string[]): CliOptions {
  const opts: CliOptions = {
    cmd: 'check',
    base: '',
    head: '',
    rows: '',
    window: '',
    threshold: '',
    json: false,
  }
  const rest = [...argv]
  const first = rest[0]
  if (first !== undefined && !first.startsWith('--')) {
    const cmd = COMMANDS.find(c => c === first)
    if (!cmd) throw new Error(`unknown command: ${first}`)
    opts.cmd = cmd
    rest.shift()
  }
  for (let i = 0; i < rest.length; i += 1) {
    const a = rest[i] ?? ''
    const flag = VALUE_FLAGS.find((f: ValueFlag) => `--${f}` === a)
    if (a === '--json') opts.json = true
    else if (flag) opts[flag] = rest[++i] ?? ''
    else throw new Error(`unknown argument: ${a}`)
  }
  return opts
}

const positiveInt = (raw: string | undefined, name: string, fallback: number): number => {
  const n = raw === '' || raw === undefined ? fallback : Number(raw)
  if (!Number.isInteger(n) || n < 1)
    throw new Error(`${name} must be a positive integer (got ${raw})`)
  return n
}

const readStdinJson = <T,>(): T => {
  const raw = readFileSync(0, 'utf8')
  return (raw.trim() ? JSON.parse(raw) : {}) as T
}

const errorText = (err: unknown): string => {
  if (err instanceof Error) {
    const stderr = (err as Error & { stderr?: unknown }).stderr
    return (typeof stderr === 'string' && stderr.trim() ? stderr : err.message).trim()
  }
  return String(err)
}

/** Evaluates every pulse row (`branch|ahead|state|age|worktree`) ahead of base; per-branch errors stay visible. */
function pulse(root: string, opts: CliOptions, window: number, threshold: number) {
  const history = readHistory(root, opts.base, window)
  const branches: PulseBranch[] = []
  for (const row of opts.rows.split('\n')) {
    const [branch, ahead] = row.split('|')
    if (!branch || !(Number(ahead) > 0)) continue
    try {
      branches.push({
        branch,
        report: evaluateRepeatHit({
          history,
          candidate: readCandidate(root, opts.base, branch),
          threshold,
        }),
      })
    } catch (err) {
      branches.push({ branch, error: errorText(err).split('\n')[0] ?? '' })
    }
  }
  return { base: opts.base, window, threshold, branches }
}

function renderPulse(data: PulseResult): string[] {
  if (data.error) return [`repeat-hit ADT gate: unavailable (${data.error})`]
  const branches = Array.isArray(data.branches) ? data.branches : []
  const lines: string[] = []
  for (const b of branches) {
    if ('error' in b) lines.push(`repeat-hit ADT gate [${b.branch}]: unavailable (${b.error})`)
    else if (b.report.verdict === 'fail') lines.push(...formatDiagnostic(b.report, b.branch))
  }
  if (lines.length === 0) {
    lines.push(
      `repeat-hit ADT gate (${branches.length} active branches): ok (0 ${REPEAT_HIT_CODE})`,
    )
  }
  return lines
}

export function main(argv: readonly string[] = process.argv.slice(2)): number {
  let opts: CliOptions
  try {
    opts = parseArgs(argv)
  } catch (err) {
    process.stderr.write(`repeat-hit-adt-gate: ${errorText(err)}\n`)
    return 2
  }
  if (opts.cmd === 'render-r310') {
    console.log(renderR310(readStdinJson<R310Data>()).join('\n'))
    return 0
  }
  if (opts.cmd === 'render-pulse') {
    console.log(renderPulse(readStdinJson<PulseResult>()).join('\n'))
    return 0
  }
  const root = process.cwd()
  try {
    const window = positiveInt(opts.window || process.env.KOVO_PULSE_REPEAT_WINDOW, '--window', 30)
    const threshold = positiveInt(opts.threshold, '--threshold', 2)
    if (!opts.base) throw new Error('--base <ref> is required')
    if (opts.cmd === 'pulse') {
      console.log(JSON.stringify(pulse(root, opts, window, threshold)))
      return 0
    }
    if (!opts.head) throw new Error('--head <ref> is required')
    const report = evaluateRepeatHit({
      history: readHistory(root, opts.base, window),
      candidate: readCandidate(root, opts.base, opts.head),
      threshold,
    })
    if (opts.json)
      console.log(
        JSON.stringify({ base: opts.base, head: opts.head, window, threshold, ...report }),
      )
    else console.log(formatDiagnostic(report).join('\n'))
    return report.verdict === 'fail' ? 1 : 0
  } catch (err) {
    const message = errorText(err)
    if (opts.cmd === 'pulse') {
      console.log(JSON.stringify({ error: message.split('\n')[0], branches: [] }))
      return 0
    }
    process.stderr.write(`repeat-hit-adt-gate: ${message}\n`)
    return 2
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main()
}
