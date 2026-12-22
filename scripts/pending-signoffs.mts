#!/usr/bin/env node
// @coord-callable: durable design-jam sign-off ledger (register / mark-due / accept / list / overdue / digest)
/**
 * pending-signoffs: the compaction-proof sign-off ledger. A design-jam room that hands a milestone to dispatch
 * (`kovo-dispatch.mjs --origin-room/--milestone-id`, DAG `originRoom`/`milestoneId`, or a backlog item's
 * `originRoom`) gets one record here; when the milestone's work lands the record turns `SIGNOFF_DUE`, and
 * `overdue` lists every due record the coordinator has not pinged + accepted yet. State lives on disk, so a
 * coordinator context compaction or a multi-hour wave never loses a pending ping.
 *
 * Store: `<kovo state dir>/pending-signoffs.jsonl` (state root default `$HOME/.config/kovo`; override:
 * `KOVO_PENDING_SIGNOFFS_PATH`), one strict record per line, keyed by `originRoom` + `milestoneId`. Every mutation runs under `<file>.lock` and publishes with a
 * same-directory temp + rename. A malformed line fails the read loudly (never an empty ledger).
 *
 *   register --room <slug> --milestone <id> [--branches <a,b>] [--dag <runId>] [--base <sha>] [--note <text>]
 *   mark-due --room <slug> [--milestone <id>] [--sha <sha>]... [--dag <runId>]... [--repo <dir>]
 *   accept   --room <slug> [--milestone <id>] [--sha <sha>]
 *   list     [--status open|SIGNOFF_DUE|ACCEPTED] [--json]
 *   overdue  [--minutes 15] [--json] [--check-git [--repo <dir>]]
 *   digest   --base <sha> [--head <sha>] [--repo <dir>] [--json]   (sign-off hygiene facts, lib/signoff-audit-digest.mts)
 *
 * Exit 0 ok, 1 store/IO failure, 2 usage/validation.
 */
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { writeFileAtomic } from './lib/atomic-write.mts'
import { withFileLockSync } from './lib/file-lock.mts'
import { branchLandedOnMainline } from './lib/kovo-dispatch-dag-landed.mts'
import { resolveKovoStateDir } from './lib/kovo-state-dir.mts'
import { collectSignoffAuditDigest, signoffAuditMarkdown } from './lib/signoff-audit-digest.mts'

export const PENDING_SIGNOFFS_PATH_ENV = 'KOVO_PENDING_SIGNOFFS_PATH'
const PENDING_SIGNOFFS_FILENAME = 'pending-signoffs.jsonl'
export const SIGNOFF_STATUSES = ['open', 'SIGNOFF_DUE', 'ACCEPTED'] as const
export type SignoffStatus = (typeof SIGNOFF_STATUSES)[number]
/** The sign-off ping SLA: a due record unacknowledged this long is overdue (`overdue --minutes` overrides). */
export const OVERDUE_AFTER_MINUTES = 15

interface SignoffCore {
  readonly originRoom: string
  readonly milestoneId: string
  /** `agents/<stream>` implement branches whose landing completes the milestone. */
  readonly expectedBranches: readonly string[]
  readonly dagRunIds: readonly string[]
  readonly landedShas: readonly string[]
  /** Mainline sha the expected branches were cut from; `overdue --check-git` needs it (null: unprovable). */
  readonly baseSha: string | null
  readonly registeredAt: string
  readonly note: string | null
}
export type PendingSignoff =
  | (SignoffCore & { readonly status: 'open'; readonly dueAt: null; readonly acceptedAt: null })
  | (SignoffCore & {
      readonly status: 'SIGNOFF_DUE'
      readonly dueAt: string
      readonly acceptedAt: null
    })
  | (SignoffCore & {
      readonly status: 'ACCEPTED'
      readonly dueAt: string | null
      readonly acceptedAt: string
    })

export type OverdueReason = 'due_elapsed' | 'branches_landed'
export interface OverdueSignoff {
  readonly record: PendingSignoff
  readonly reason: OverdueReason
}

/** Validation / state-transition failure: the CLI reports it as a usage error (exit 2) and writes nothing. */
export class SignoffLedgerError extends Error {}

const KEYS: readonly string[] = [
  'status',
  'originRoom',
  'milestoneId',
  'expectedBranches',
  'dagRunIds',
  'landedShas',
  'baseSha',
  'registeredAt',
  'dueAt',
  'acceptedAt',
  'note',
]
const SHA_RE = /^[0-9a-f]{7,40}$/
const LOCK_OPTS = {
  staleMs: 10_000,
  timeoutMs: 5_000,
  retryMs: 5,
  label: 'pending-signoffs',
  busyCode: 'PENDING_SIGNOFFS_BUSY',
}

const fail = (msg: string): never => {
  throw new SignoffLedgerError(msg)
}
const isObj = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** A non-empty, non-whitespace string (trimmed); `what` names the field in the error. */
export function signoffSlug(v: unknown, what: string): string {
  return typeof v === 'string' && v.trim() ? v.trim() : fail(`${what} must be a non-empty string`)
}
const iso = (v: unknown, what: string): string =>
  typeof v === 'string' && Number.isFinite(Date.parse(v)) ? v : fail(`${what} must be an ISO time`)
const nullable = <T,>(v: unknown, parse: (x: unknown) => T): T | null =>
  v === null ? null : parse(v)
const sha = (v: unknown, what: string): string =>
  typeof v === 'string' && SHA_RE.test(v) ? v : fail(`${what} must be a hex commit sha`)
const list = (v: unknown, what: string, item: (x: unknown, w: string) => string): string[] =>
  Array.isArray(v) ? v.map((x, i) => item(x, `${what}[${i}]`)) : fail(`${what} must be an array`)
const union = (a: readonly string[], b: readonly string[]): string[] => [...new Set([...a, ...b])]

function parseRecord(raw: unknown): PendingSignoff {
  if (!isObj(raw)) return fail('record must be a JSON object')
  const unknown = Object.keys(raw).filter(k => !KEYS.includes(k))
  if (unknown.length) fail(`unknown key(s) ${unknown.join(', ')}`)
  const core: SignoffCore = {
    originRoom: signoffSlug(raw.originRoom, 'originRoom'),
    milestoneId: signoffSlug(raw.milestoneId, 'milestoneId'),
    expectedBranches: list(raw.expectedBranches, 'expectedBranches', signoffSlug),
    dagRunIds: list(raw.dagRunIds, 'dagRunIds', signoffSlug),
    landedShas: list(raw.landedShas, 'landedShas', sha),
    baseSha: nullable(raw.baseSha, v => sha(v, 'baseSha')),
    registeredAt: iso(raw.registeredAt, 'registeredAt'),
    note: nullable(raw.note, v => signoffSlug(v, 'note')),
  }
  switch (raw.status) {
    case 'open':
      if (raw.dueAt !== null || raw.acceptedAt !== null)
        fail('open records carry null dueAt/acceptedAt')
      return { ...core, status: 'open', dueAt: null, acceptedAt: null }
    case 'SIGNOFF_DUE':
      if (raw.acceptedAt !== null) fail('SIGNOFF_DUE records carry a null acceptedAt')
      return { ...core, status: 'SIGNOFF_DUE', dueAt: iso(raw.dueAt, 'dueAt'), acceptedAt: null }
    case 'ACCEPTED':
      return {
        ...core,
        status: 'ACCEPTED',
        dueAt: nullable(raw.dueAt, v => iso(v, 'dueAt')),
        acceptedAt: iso(raw.acceptedAt, 'acceptedAt'),
      }
    default:
      return fail(`status must be one of ${SIGNOFF_STATUSES.join('|')}`)
  }
}

/**
 * The ledger path: `KOVO_PENDING_SIGNOFFS_PATH`, else `pending-signoffs.jsonl` under the kovo state root
 * (kovo-state-dir.mts: `KOVO_STATE_DIR`, default `$HOME/.config/kovo`).
 */
export function pendingSignoffsPath(env: Readonly<Record<string, string | undefined>>): string {
  const override = env[PENDING_SIGNOFFS_PATH_ENV]
  return override?.trim()
    ? resolve(override)
    : join(resolveKovoStateDir(env), PENDING_SIGNOFFS_FILENAME)
}

/** Parse the JSONL ledger (missing file = empty); any bad line throws `<file>:<line>: <reason>`. */
export function loadPendingSignoffs(file: string): PendingSignoff[] {
  let text: string
  try {
    text = readFileSync(file, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return []
    throw err
  }
  const seen = new Set<string>()
  return text.split('\n').flatMap((line, i) => {
    if (!line.trim()) return []
    try {
      const r = parseRecord(JSON.parse(line))
      const key = JSON.stringify([r.originRoom, r.milestoneId])
      if (seen.has(key)) fail(`duplicate record room=${r.originRoom} milestone=${r.milestoneId}`)
      seen.add(key)
      return [r]
    } catch (err) {
      throw new Error(`${file}:${i + 1}: ${err instanceof Error ? err.message : String(err)}`)
    }
  })
}

/** Read-modify-write under `<file>.lock`; `records: null` leaves the file untouched. */
function mutate<T>(
  file: string,
  fn: (records: PendingSignoff[]) => { records: PendingSignoff[] | null; result: T },
): T {
  return withFileLockSync(
    file,
    () => {
      const { records, result } = fn(loadPendingSignoffs(file))
      if (records) writeFileAtomic(file, records.map(r => `${JSON.stringify(r)}\n`).join(''))
      return result
    },
    LOCK_OPTS,
  )
}

const sameKey = (r: PendingSignoff, room: string, milestone: string): boolean =>
  r.originRoom === room && r.milestoneId === milestone

export interface RegisterSignoffInput {
  readonly originRoom: string
  readonly milestoneId: string
  readonly expectedBranches: readonly string[]
  readonly dagRunIds: readonly string[]
  readonly baseSha: string | null
  readonly note: string | null
  readonly now: string
}
export type RegisterAction = 'registered' | 'updated' | 'reopened' | 'unchanged'

/**
 * Register a milestone (idempotent on `originRoom` + `milestoneId`): a repeat merges branches / run ids. New work
 * (a branch or run id the record lacks) on a due or accepted record reopens it; a pure replay changes nothing.
 */
export function registerPendingSignoff(
  input: RegisterSignoffInput,
  file: string,
): { action: RegisterAction; record: PendingSignoff } {
  const originRoom = signoffSlug(input.originRoom, 'originRoom')
  const milestoneId = signoffSlug(input.milestoneId, 'milestoneId')
  const branches = input.expectedBranches.map((b, i) => signoffSlug(b, `branches[${i}]`))
  const runs = input.dagRunIds.map((d, i) => signoffSlug(d, `dag[${i}]`))
  const baseSha = input.baseSha === null ? null : sha(input.baseSha, 'base')
  const note = input.note === null ? null : signoffSlug(input.note, 'note')
  return mutate<{ action: RegisterAction; record: PendingSignoff }>(file, records => {
    const match = records.find(r => sameKey(r, originRoom, milestoneId))
    if (!match) {
      const record: PendingSignoff = {
        status: 'open',
        originRoom,
        milestoneId,
        expectedBranches: branches,
        dagRunIds: runs,
        landedShas: [],
        baseSha,
        registeredAt: iso(input.now, 'now'),
        dueAt: null,
        acceptedAt: null,
        note,
      }
      return { records: [...records, record], result: { action: 'registered', record } }
    }
    const expectedBranches = union(match.expectedBranches, branches)
    const dagRunIds = union(match.dagRunIds, runs)
    const grew =
      expectedBranches.length > match.expectedBranches.length ||
      dagRunIds.length > match.dagRunIds.length
    const merged = {
      ...match,
      expectedBranches,
      dagRunIds,
      baseSha: match.baseSha ?? baseSha, // the earliest base stays an ancestor of every later wave's branches
      note: note ?? match.note,
    }
    const reopen = grew && match.status !== 'open'
    const record: PendingSignoff = reopen
      ? { ...merged, status: 'open', dueAt: null, acceptedAt: null }
      : merged
    const changed = JSON.stringify(record) !== JSON.stringify(match)
    const action: RegisterAction = reopen ? 'reopened' : changed ? 'updated' : 'unchanged'
    return {
      records: changed ? records.map(r => (r === match ? record : r)) : null,
      result: { action, record },
    }
  })
}

/**
 * Which records a mark-due targets. `milestone`: that one record (upserted), the caller already holds its landing
 * proof (dispatch settle) or the operator asserts it. `room`: the room's owned work just closed (coord-backlog
 * `done`), so every open / due record of the room whose expected branches all landed on the mainline (git wire fact
 * under `repoRoot`; a record with no expected branches has nothing to land) turns due; when the room has no open /
 * due record at all, the room-wide record (`milestoneId = originRoom`) is upserted and, being new closed work, an
 * accepted one is due again.
 */
export type MarkDueScope =
  | { readonly kind: 'milestone'; readonly milestoneId: string }
  | { readonly kind: 'room'; readonly repoRoot: string; readonly warn: LandingWarn }

/** Receives one `SIGNOFF_LANDING_UNDECIDED` line per branch whose landing git could not decide. */
export type LandingWarn = (line: string) => void

export interface MarkDueInput {
  readonly originRoom: string
  readonly scope: MarkDueScope
  readonly landedShas: readonly string[]
  readonly dagRunIds: readonly string[]
  readonly now: string
}

/**
 * Mark sign-offs due (see `MarkDueScope`): open -> SIGNOFF_DUE (`dueAt = now`); an already due record only gains
 * shas / run ids (its `dueAt` clock keeps running); an accepted milestone record is due again only when new shas /
 * run ids land. Returns every targeted record that is `SIGNOFF_DUE` afterwards.
 */
export function markSignoffDue(input: MarkDueInput, file: string): PendingSignoff[] {
  const room = signoffSlug(input.originRoom, 'originRoom')
  const scope = input.scope
  const shas = input.landedShas.map((s, i) => sha(s, `sha[${i}]`))
  const runs = input.dagRunIds.map((d, i) => signoffSlug(d, `dag[${i}]`))
  const now = iso(input.now, 'now')
  return mutate(file, records => {
    const live = records.filter(r => r.originRoom === room && r.status !== 'ACCEPTED')
    let keys: string[]
    let reopen = false
    switch (scope.kind) {
      case 'milestone':
        keys = [signoffSlug(scope.milestoneId, 'milestone')]
        break
      case 'room': {
        const landed = branchesLanded(scope.repoRoot, scope.warn)
        keys = live.length
          ? live.filter(r => !r.expectedBranches.length || landed(r)).map(r => r.milestoneId)
          : [room]
        reopen = !live.length
        break
      }
      default:
        return assertNever(scope)
    }
    let next = records
    for (const key of keys) {
      if (!next.some(r => sameKey(r, room, key))) {
        const created: PendingSignoff = {
          status: 'open',
          originRoom: room,
          milestoneId: key,
          expectedBranches: [],
          dagRunIds: [],
          landedShas: [],
          baseSha: null,
          registeredAt: now,
          dueAt: null,
          acceptedAt: null,
          note: null,
        }
        next = [...next, created]
      }
      next = next.map(r => (sameKey(r, room, key) ? dueStep(r, shas, runs, now, reopen) : r))
    }
    const due = next.filter(r => keys.some(k => sameKey(r, room, k)) && r.status === 'SIGNOFF_DUE')
    const changed = JSON.stringify(next) !== JSON.stringify(records)
    return { records: changed ? next : null, result: due }
  })
}

const assertNever = (v: never): never => fail(`unhandled mark-due scope ${JSON.stringify(v)}`)

function dueStep(
  r: PendingSignoff,
  shas: readonly string[],
  runs: readonly string[],
  now: string,
  /** The caller reports newly closed owned work: an accepted record is due again even without new shas. */
  reopen: boolean,
): PendingSignoff {
  const landedShas = union(r.landedShas, shas)
  const dagRunIds = union(r.dagRunIds, runs)
  const grew =
    reopen || landedShas.length > r.landedShas.length || dagRunIds.length > r.dagRunIds.length
  switch (r.status) {
    case 'open':
      return { ...r, landedShas, dagRunIds, status: 'SIGNOFF_DUE', dueAt: now, acceptedAt: null }
    case 'SIGNOFF_DUE':
      return { ...r, landedShas, dagRunIds }
    case 'ACCEPTED':
      return grew
        ? { ...r, landedShas, dagRunIds, status: 'SIGNOFF_DUE', dueAt: now, acceptedAt: null }
        : r
  }
}

export interface AcceptInput {
  readonly originRoom: string
  /** null: every not-yet-accepted record of the room. */
  readonly milestoneId: string | null
  /** When given, only records whose `landedShas` carry this sha (prefix of >= 7 hex) are accepted. */
  readonly sha: string | null
  readonly now: string
}

/** Record the sign-off: matching open / due records -> ACCEPTED. No matching record is a usage error. */
export function recordSignoffAccepted(input: AcceptInput, file: string): PendingSignoff[] {
  const room = signoffSlug(input.originRoom, 'originRoom')
  const milestone = input.milestoneId === null ? null : signoffSlug(input.milestoneId, 'milestone')
  const want = input.sha === null ? null : sha(input.sha, 'sha')
  const now = iso(input.now, 'now')
  return mutate(file, records => {
    const hit = (r: PendingSignoff): boolean =>
      r.originRoom === room &&
      r.status !== 'ACCEPTED' &&
      (milestone === null || r.milestoneId === milestone) &&
      (want === null || r.landedShas.some(s => s.startsWith(want) || want.startsWith(s)))
    const accepted: PendingSignoff[] = []
    const next = records.map(r => {
      if (!hit(r)) return r
      const out: PendingSignoff = { ...r, status: 'ACCEPTED', acceptedAt: now }
      accepted.push(out)
      return out
    })
    if (!accepted.length) {
      const scope = `room=${room}${milestone === null ? '' : ` milestone=${milestone}`}`
      fail(`no open or due sign-off for ${scope}${want === null ? '' : ` sha=${want}`}`)
    }
    return { records: next, result: accepted }
  })
}

/**
 * Overdue sign-offs: every `SIGNOFF_DUE` record due for at least `minutes`, plus (when `landed` is given) every
 * open record whose expected branches are non-empty and all landed on the mainline.
 */
export function listOverdueSignoffs(
  records: readonly PendingSignoff[],
  {
    now,
    minutes,
    landed,
  }: { now: string; minutes: number; landed: ((r: PendingSignoff) => boolean) | null },
): OverdueSignoff[] {
  const cutoff = Date.parse(iso(now, 'now')) - minutes * 60_000
  return records.flatMap((record): OverdueSignoff[] => {
    if (record.status === 'SIGNOFF_DUE')
      return Date.parse(record.dueAt) <= cutoff ? [{ record, reason: 'due_elapsed' }] : []
    if (record.status === 'open' && landed && record.expectedBranches.length && landed(record))
      return [{ record, reason: 'branches_landed' }]
    return []
  })
}

/**
 * Git wire fact: every expected branch carries own commits beyond `baseSha` and sits on a trusted mainline ref. An
 * undecidable landing (`unknown`: ref gone with no merge evidence; a git fault) still counts as not landed (fail
 * closed) but is never silent: it emits one `SIGNOFF_LANDING_UNDECIDED` line so the missed ping is visible.
 */
function branchesLanded(repoRoot: string, warn: LandingWarn): (r: PendingSignoff) => boolean {
  return r => {
    const baseSha = r.baseSha
    if (baseSha === null) return false
    return r.expectedBranches.every(branch => {
      const landing = branchLandedOnMainline({ repoRoot, branch, baseSha })
      if (landing.kind === 'landed') return true
      if (landing.kind === 'unknown' || landing.reason.startsWith('git_fault'))
        warn(
          `SIGNOFF_LANDING_UNDECIDED room=${r.originRoom} milestone=${r.milestoneId} branch=${branch} ` +
            `kind=${landing.kind} reason=${JSON.stringify(landing.reason)}`,
        )
      return false
    })
  }
}

/** `SIGNOFF_DUE room=<slug> milestone=<id> shas=<csv>` (the ping line every caller prints). */
export function signoffDueLine(r: PendingSignoff): string {
  return `SIGNOFF_DUE room=${r.originRoom} milestone=${r.milestoneId} shas=${r.landedShas.join(',')}`
}

const recordLine = (r: PendingSignoff): string =>
  [
    r.status,
    `room=${r.originRoom}`,
    `milestone=${r.milestoneId}`,
    `branches=${r.expectedBranches.join(',')}`,
    `shas=${r.landedShas.join(',')}`,
    `registered=${r.registeredAt}`,
    ...(r.dueAt ? [`due=${r.dueAt}`] : []),
    ...(r.acceptedAt ? [`accepted=${r.acceptedAt}`] : []),
    ...(r.note ? [`note=${JSON.stringify(r.note)}`] : []),
  ].join('  ')

const USAGE = `usage: node scripts/pending-signoffs.mts <register|mark-due|accept|list|overdue|digest> [options]
  register --room <slug> --milestone <id> [--branches <a,b>] [--dag <runId>] [--base <sha>] [--note <text>]
  mark-due --room <slug> [--milestone <id>] [--sha <sha>]... [--dag <runId>]... [--repo <dir>]
  accept   --room <slug> [--milestone <id>] [--sha <sha>]
  list     [--status open|SIGNOFF_DUE|ACCEPTED] [--json]
  overdue  [--minutes ${OVERDUE_AFTER_MINUTES}] [--json] [--check-git [--repo <dir>]]
  digest   --base <sha> [--head <sha>] [--repo <dir>] [--json]
Ledger: $${PENDING_SIGNOFFS_PATH_ENV}, else <kovo state dir>/${PENDING_SIGNOFFS_FILENAME}
`
const OPTIONS = {
  room: { type: 'string' },
  milestone: { type: 'string' },
  branches: { type: 'string' },
  dag: { type: 'string', multiple: true },
  sha: { type: 'string', multiple: true },
  base: { type: 'string' },
  head: { type: 'string' },
  note: { type: 'string' },
  status: { type: 'string' },
  minutes: { type: 'string' },
  repo: { type: 'string' },
  json: { type: 'boolean' },
  'check-git': { type: 'boolean' },
  help: { type: 'boolean', short: 'h' },
} as const
const ALLOWED: Record<string, readonly string[]> = {
  register: ['room', 'milestone', 'branches', 'dag', 'base', 'note'],
  'mark-due': ['room', 'milestone', 'sha', 'dag', 'repo'],
  accept: ['room', 'milestone', 'sha'],
  list: ['status', 'json'],
  overdue: ['minutes', 'json', 'check-git', 'repo'],
  digest: ['base', 'head', 'repo', 'json'],
}

type Writable = { write(chunk: string): unknown }

export function main(
  argv: readonly string[] = process.argv.slice(2),
  {
    stdout = process.stdout,
    stderr = process.stderr,
    env = process.env,
    cwd = process.cwd(),
    now = () => new Date().toISOString(),
  }: {
    stdout?: Writable
    stderr?: Writable
    env?: Readonly<Record<string, string | undefined>>
    cwd?: string
    now?: () => string
  } = {},
): number {
  try {
    const [cmd = '', ...rest] = argv
    if (cmd === '--help' || cmd === '-h') {
      stdout.write(USAGE)
      return 0
    }
    const allowed = ALLOWED[cmd] ?? fail(`unknown command ${JSON.stringify(cmd)}`)
    let parsed
    try {
      parsed = parseArgs({
        args: [...rest],
        options: OPTIONS,
        strict: true,
        allowPositionals: false,
      })
    } catch (err) {
      return fail(err instanceof Error ? err.message : String(err))
    }
    const v = parsed.values
    if (v.help) {
      stdout.write(USAGE)
      return 0
    }
    const stray = Object.keys(v).filter(k => !allowed.includes(k))
    if (stray.length) fail(`${cmd} does not take --${stray.join(', --')}`)
    if (cmd === 'digest') {
      const base = v.base ?? fail('digest needs --base <sha>')
      const repoRoot = resolve(cwd, v.repo ?? '.')
      const d = collectSignoffAuditDigest({ repoRoot, base, head: v.head ?? 'HEAD' })
      stdout.write(v.json ? `${JSON.stringify(d, null, 2)}\n` : signoffAuditMarkdown(d))
      return 0
    }
    const file = pendingSignoffsPath(env)
    const room = (): string => signoffSlug(v.room, '--room')
    const milestone = v.milestone === undefined ? null : signoffSlug(v.milestone, '--milestone')
    const print = (data: unknown, text: string): void => {
      stdout.write(v.json ? `${JSON.stringify(data, null, 2)}\n` : text)
    }
    if (cmd === 'register') {
      const r = registerPendingSignoff(
        {
          originRoom: room(),
          milestoneId: milestone ?? fail('register needs --milestone <id>'),
          expectedBranches: (v.branches ?? '').split(',').filter(b => b.trim()),
          dagRunIds: v.dag ?? [],
          baseSha: v.base ?? null,
          note: v.note ?? null,
          now: now(),
        },
        file,
      )
      stdout.write(`${r.action} ${recordLine(r.record)}\n`)
      return 0
    }
    if (cmd === 'mark-due') {
      const scope: MarkDueScope =
        milestone === null
          ? {
              kind: 'room',
              repoRoot: resolve(cwd, v.repo ?? '.'),
              warn: line => stderr.write(`${line}\n`),
            }
          : { kind: 'milestone', milestoneId: milestone }
      const input = { scope, landedShas: v.sha ?? [], dagRunIds: v.dag ?? [] }
      const due = markSignoffDue({ ...input, originRoom: room(), now: now() }, file)
      for (const r of due) stdout.write(`${signoffDueLine(r)}\n`)
      return 0
    }
    if (cmd === 'accept') {
      if ((v.sha?.length ?? 0) > 1) fail('accept takes at most one --sha')
      const input = { originRoom: room(), milestoneId: milestone, sha: v.sha?.[0] ?? null }
      const accepted = recordSignoffAccepted({ ...input, now: now() }, file)
      for (const r of accepted)
        stdout.write(`ACCEPTED room=${r.originRoom} milestone=${r.milestoneId}\n`)
      return 0
    }
    const records = loadPendingSignoffs(file)
    if (cmd === 'list') {
      const status = v.status
      if (status !== undefined && !(SIGNOFF_STATUSES as readonly string[]).includes(status))
        fail(`--status must be one of ${SIGNOFF_STATUSES.join('|')}`)
      const rows = records.filter(r => status === undefined || r.status === status)
      print(rows, rows.length ? `${rows.map(recordLine).join('\n')}\n` : 'no pending sign-offs\n')
      return 0
    }
    const rawMinutes = v.minutes ?? String(OVERDUE_AFTER_MINUTES)
    const minutes = Number(rawMinutes)
    if (!rawMinutes.trim() || !Number.isFinite(minutes) || minutes < 0)
      fail('--minutes must be a finite non-negative number')
    if (v.repo !== undefined && !v['check-git']) fail('--repo only applies with --check-git')
    const warn: LandingWarn = line => stderr.write(`${line}\n`)
    const landed = v['check-git'] ? branchesLanded(resolve(cwd, v.repo ?? '.'), warn) : null
    const overdue = listOverdueSignoffs(records, { now: now(), minutes, landed })
    print(
      overdue,
      overdue.length
        ? overdue.map(o => `OVERDUE reason=${o.reason} ${recordLine(o.record)}\n`).join('')
        : 'no overdue sign-offs\n',
    )
    return 0
  } catch (err) {
    const usage = err instanceof SignoffLedgerError
    stderr.write(
      `pending-signoffs: ${err instanceof Error ? err.message : String(err)}\n${usage ? USAGE : ''}`,
    )
    return usage ? 2 : 1
  }
}

if (import.meta.main) process.exitCode = main()
