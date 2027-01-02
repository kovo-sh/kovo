#!/usr/bin/env node
// @coord-callable: query and update coordinator backlog
/**
 * coord-backlog (STRUCTURED-COORD-BACKLOG-QUEUE: a + d): the `@coordinator` cross-room work queue CLI over
 * `<state>/coord-backlog.jsonl` (scripts/lib/coord-backlog.mts holds the schema, store and ranking).
 *
 *   add  --json '<obj>' | --source <room> --track <t> --priority p0..p3 --urgency pull|interrupt --files a,b
 *        --summary <text> [--id <id>] [--ref <ref>] [--brief <path>] [--allow-kernel] [--origin-room <slug>]
 *        [--defect missed_finding|wrong_confirmation]   (a P0 of track recall must say it)
 *   list [--track <t>] [--status open|claimed|done] [--source <s>] [--json]
 *   next [--track <t>] [--limit <n>] [--json] [--include-deferred] [--emit-dag <out.dag.json> ...]
 *   triage-c100 [--track <t>] [--json]
 *   claim <id...> [--by <name>]
 *   done  <id...> [--sha <sha>]   (the last open item of an origin room closing prints SIGNOFF_DUE)
 *   defect <id...> --is missed_finding|wrong_confirmation   (says it for rows already there, done ones too)
 *   release <id...> (--by <claimer> | --all-claimers)   (claimed -> open)
 *   reconcile-orphans --before <ISO-date> [--dry-run] [--close-missing-only] [--json]
 *   prune-stale-merge-noise [--dry-run | --apply] [--older-than-hours <n>]
 *   reconcile-pmr [--ledger <post-merge-reviews.jsonl>] [--json]
 *
 * Global: `--file <path>` overrides the store (hermetic tests). Exit 0 ok, 1 store/IO failure, 2 usage/validation.
 */
import { dirname, resolve } from 'node:path'
import {
  BacklogInputError,
  DEFECTS,
  STATUSES,
  addItem,
  claimItems,
  compileDag,
  defaultBacklogPath,
  defectItems,
  doneItems,
  mutateBacklog,
  pruneStaleMergeNoise,
  rankNext,
  readBacklog,
  releaseItems,
  validateInput,
  writeFileAtomic,
} from './lib/coord-backlog.mts'
import type { BacklogItem, Defect, Priority, Status } from './lib/coord-backlog.mts'
import { markSignoffDue, pendingSignoffsPath, signoffDueLine } from './pending-signoffs.mts'
import { gateGitProbe, gateGitRead } from './lib/gate-git.mts'
import {
  deferredFooter,
  formatTriageReport,
  isDeferredToCausalParity,
  triageReport,
} from './c100-delete-triage.mts'
import { writeGeneratedBrief } from './lib/log-redact.mts'
import {
  formatOrphanReport,
  readOrphanEvidence,
  reconcileOrphans,
} from './lib/coord-backlog-orphans.mts'
import { reconcileSettledPmrBacklogItems } from './lib/pmr-backlog-reconcile.mts'
import { ledgerPath, resolveStateDir } from './lib/post-merge-review-ledger.mts'

type Writable = { write(chunk: string): unknown }

/** ENCODE-RECALL-LOOP (b): the recall track. Its p0/p1 rows form Lane 0, ahead of c60/systemic/infra at any priority. */
export const RECALL_TRACK = 'recall'
const LANE0_PRIORITIES: readonly Priority[] = ['p0', 'p1']
export const isRecallLane0 = (item: Pick<BacklogItem, 'track' | 'priority'>): boolean =>
  item.track === RECALL_TRACK && LANE0_PRIORITIES.includes(item.priority)
/** A recall-council wave-ledger room: `recall` or `recall-<suffix>` (the wave twin of `track=recall`). */
export const isRecallRoom = (room: string): boolean =>
  room === RECALL_TRACK || room.startsWith(`${RECALL_TRACK}-`)
const pathsMeet = (a: string, b: string): boolean =>
  a === b || a.startsWith(`${b}/`) || b.startsWith(`${a}/`)

/**
 * `rankNext` with Lane 0 first: the recall p0/p1 wave is ranked alone, then every other open item that is
 * file-disjoint from it is ranked in the remaining `limit`, so Lane 0 never yields a file or a slot to lower lanes.
 */
export function rankWithRecallLane(
  items: readonly BacklogItem[],
  { track, limit }: { track: string | null; limit: number | null },
): BacklogItem[] {
  const open = items.filter(i => track === null || i.track === track)
  const lane0 = rankNext(open.filter(isRecallLane0), { limit })
  const rest = open.filter(
    i =>
      !isRecallLane0(i) && !lane0.some(p => p.files.some(f => i.files.some(g => pathsMeet(f, g)))),
  )
  return [...lane0, ...rankNext(rest, { limit: limit === null ? null : limit - lane0.length })]
}
type Flags = Record<string, string | true>

const USAGE = `usage: node scripts/coord-backlog.mts <add|list|next|triage-c100|claim|done|defect|release|reconcile-orphans|prune-stale-merge-noise|reconcile-pmr> [options] [--file <path>]
  add   --json '<obj>' | --source <room> --track <t> --priority p0|p1|p2|p3 --urgency pull|interrupt
        --files a,b --summary <text> [--id <id>] [--ref <ref>] [--brief <path>] [--allow-kernel]
        [--origin-room <slug>] [--keep-track]  (QA friction reject:/proveResult: rows filed on systemic auto-route to recall/p0 and need --defect)
        [--defect missed_finding|wrong_confirmation]  required for --track recall --priority p0
  list  [--track <t>] [--status open|claimed|done] [--source <s>] [--json]
  next  [--track <t>] [--limit <n>] [--json] [--emit-dag <out.dag.json> [--brief-dir <dir>] [--model <m>]]
        Lane 0: open --track recall p0/p1 items rank ahead of every other track (c60, systemic, ...) at any priority.
        [--include-deferred]  also rank non-p0 pull items whose files are ALL on the C100 Wave 1-3 delete schedule
  triage-c100 [--track <t>] [--json]  open items: dispatch_now vs defer_to_causal_parity grouped by C100 wave
  claim <id...> [--by <name>]
  done  <id...> [--sha <sha>]  (closing an originRoom's last open item marks its sign-off due: SIGNOFF_DUE)
  defect <id...> --is missed_finding|wrong_confirmation  say which defect open, claimed or done rows are about
  release <id...> (--by <claimer> | --all-claimers)  hand claimed rows back to open
  reconcile-orphans --before <ISO-date> [--dry-run] [--close-missing-only] [--json]
        Claimed rows last updated before the date that no agents/<id> branch, live DAG run or merge ticket owns:
        done (missing_files) when no listed file is on main, else back to open (kept with --close-missing-only).
  prune-stale-merge-noise [--dry-run | --apply] [--older-than-hours <n>]
        Preview by default. Close duplicate test classes or classes superseded by a green main commit.
        Only consider rows last updated more than 24 hours ago by default.
  reconcile-pmr [--ledger <file>] [--json]
        Mark open r305-pm-* rows done once every post-merge finding they reference is closed or overridden.
`
const PRUNE = 'prune-stale-merge-noise'
const RECONCILE_PMR = 'reconcile-pmr'
const RECONCILE_ORPHANS = 'reconcile-orphans'
const ID_COMMANDS: ReadonlySet<string> = new Set(['claim', 'done', 'defect', 'release'])
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2}))?$/
const VALUE_FLAGS: Record<string, readonly string[]> = {
  add: [
    '--json',
    '--source',
    '--track',
    '--priority',
    '--urgency',
    '--files',
    '--summary',
    '--id',
    '--ref',
    '--brief',
    '--origin-room',
    '--defect',
  ],
  list: ['--track', '--status', '--source'],
  next: ['--track', '--limit', '--emit-dag', '--brief-dir', '--model'],
  'triage-c100': ['--track'],
  claim: ['--by'],
  done: ['--sha'],
  defect: ['--is'],
  release: ['--by'],
  [RECONCILE_ORPHANS]: ['--before'],
  [PRUNE]: ['--older-than-hours'],
  [RECONCILE_PMR]: ['--ledger'],
}

function parse(argv: readonly string[]): { cmd: string; flags: Flags; ids: string[] } {
  const [cmd = '', ...rest] = argv
  if (cmd === '--help' || cmd === '-h') return { cmd: 'help', flags: {}, ids: [] }
  const allowed = VALUE_FLAGS[cmd]
  if (!allowed) throw new BacklogInputError(`unknown command ${JSON.stringify(cmd)}`)
  const flags: Flags = {}
  const ids: string[] = []
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i] ?? ''
    const bool =
      a === '--help' ||
      (a === '--json' && cmd !== 'add') ||
      (a === '--include-deferred' && cmd === 'next') ||
      (a === '--allow-kernel' && cmd === 'add') ||
      (a === '--keep-track' && cmd === 'add') ||
      (a === '--all-claimers' && cmd === 'release') ||
      (cmd === RECONCILE_ORPHANS && (a === '--dry-run' || a === '--close-missing-only')) ||
      (cmd === PRUNE && (a === '--dry-run' || a === '--apply'))
    if (bool) flags[a] = true
    else if (a === '--file' || allowed.includes(a)) {
      const v = rest[++i]
      if (v === undefined || v.startsWith('--')) throw new BacklogInputError(`${a} needs a value`)
      flags[a] = v
    } else if (a.startsWith('-')) throw new BacklogInputError(`unknown option ${a} for ${cmd}`)
    else if (ID_COMMANDS.has(cmd)) ids.push(a)
    else throw new BacklogInputError(`unexpected argument ${JSON.stringify(a)}`)
  }
  return { cmd, flags, ids }
}

const val = (f: Flags, k: string): string | undefined =>
  typeof f[k] === 'string' ? (f[k] as string) : undefined

function addPayload(f: Flags): unknown {
  const json = val(f, '--json')
  const flagKeys = Object.keys(f).filter(
    k => k !== '--json' && k !== '--file' && k !== '--keep-track',
  )
  if (json !== undefined) {
    if (flagKeys.length)
      throw new BacklogInputError(`--json cannot be combined with ${flagKeys.join(', ')}`)
    try {
      return JSON.parse(json)
    } catch (err) {
      throw new BacklogInputError(
        `--json is not valid JSON: ${err instanceof Error ? err.message : String(err)}`,
      )
    }
  }
  const files = val(f, '--files')
  return Object.fromEntries(
    Object.entries({
      id: val(f, '--id'),
      source: val(f, '--source'),
      track: val(f, '--track'),
      priority: val(f, '--priority'),
      urgency: val(f, '--urgency'),
      files: files === undefined ? undefined : files.split(',').filter(Boolean),
      summary: val(f, '--summary'),
      ref: val(f, '--ref'),
      briefPath: val(f, '--brief'),
      allowKernel: f['--allow-kernel'] === true ? true : undefined,
      originRoom: val(f, '--origin-room'),
      defect: val(f, '--defect'),
    }).filter(([, v]) => v !== undefined),
  )
}

const row = (i: BacklogItem): string =>
  [
    i.id,
    `${i.priority}/${i.urgency}`,
    i.status +
      (i.claimedBy ? `:${i.claimedBy}` : '') +
      (i.landedSha ? `@${i.landedSha.slice(0, 9)}` : ''),
    i.track,
    `files=${i.files.join(',')}`,
    i.summary,
    ...(i.resolutionNote ? [i.resolutionNote] : []),
  ].join('  ')

function limitFlag(f: Flags): number | null {
  const raw = val(f, '--limit')
  if (raw === undefined) return null
  const n = Number(raw)
  if (!Number.isInteger(n) || n < 1)
    throw new BacklogInputError(`--limit must be a positive integer`)
  return n
}

function pruneAgeMs(flags: Flags): number {
  if (flags['--apply'] && flags['--dry-run'])
    throw new BacklogInputError('--apply and --dry-run are mutually exclusive')
  const raw = val(flags, '--older-than-hours') ?? '24'
  const ageMs = Number(raw) * 3_600_000
  if (!raw.trim() || !Number.isFinite(ageMs) || ageMs < 0)
    throw new BacklogInputError('--older-than-hours must be a finite non-negative number')
  return ageMs
}

/** The `--is` of `defect`. */
function defectFlag(flags: Flags): Defect {
  const raw = val(flags, '--is')
  const defect = DEFECTS.find(d => d === raw)
  if (defect === undefined) throw new BacklogInputError(`defect needs --is ${DEFECTS.join('|')}`)
  return defect
}

/** Whose claims `release` hands back: exactly one of `--by` or `--all-claimers` (null). */
function releaseClaimer(flags: Flags): string | null {
  const by = val(flags, '--by')
  const all = flags['--all-claimers'] === true
  if ((by !== undefined) === all)
    throw new BacklogInputError('release needs exactly one of --by <claimer> or --all-claimers')
  return by ?? null
}

/** `--before` as epoch ms: a UTC date or an ISO instant, never in the future (that would cover fresh claims). */
function beforeFlag(flags: Flags, now: string): number {
  const raw = val(flags, '--before')
  if (raw === undefined)
    throw new BacklogInputError(`${RECONCILE_ORPHANS} needs --before <ISO-date>`)
  const ms = ISO_DATE_RE.test(raw) ? Date.parse(raw) : Number.NaN
  if (!Number.isFinite(ms))
    throw new BacklogInputError('--before must be YYYY-MM-DD or an ISO instant with a UTC offset')
  if (ms > Date.parse(now)) throw new BacklogInputError('--before must not be in the future')
  return ms
}

/** Merge-gate PASS notes are written before landing. Require the stamped tree on main's first-parent history. */
function latestGreenMain(cwd: string): { sha: string; committedAtMs: number } | null {
  const resolveRef = (ref: string) =>
    gateGitProbe(cwd, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
  const main =
    resolveRef('refs/remotes/origin/main').stdout.trim() ||
    resolveRef('refs/heads/main').stdout.trim()
  if (!main) return null
  const [sha, seconds, tree, note] = gateGitRead(cwd, [
    'log',
    '-1',
    '--first-parent',
    '--no-show-signature',
    '--notes=refs/notes/merge-gate',
    '--grep=^merge-gate: PASS ',
    '--format=%H%x00%ct%x00%T%x00%N',
    main,
    '--',
  ]).split('\0')
  const stamp = /^merge-gate: PASS [0-9a-f]{64} ([0-9a-f]+)$/.exec(note?.trim() ?? '')
  if (!stamp || stamp[1] !== tree || !sha || !seconds) return null
  return { sha, committedAtMs: Number(seconds) * 1000 }
}

/**
 * Each origin room of a just-closed item whose owned items are now all done: its sign-off is due
 * (pending-signoffs.mts room scope: records whose expected branches landed under `cwd`, else the room-wide record,
 * re-marked even when already accepted because new owned work closed). `closed` holds only items this call moved
 * to done, so a replayed `done` re-marks nothing.
 */
export function markRoomSignoffsDue(
  closed: readonly BacklogItem[],
  items: readonly BacklogItem[],
  io: {
    env: Record<string, string | undefined>
    cwd: string
    now: string
    stdout: Writable
    stderr: Writable
  },
): void {
  const rooms = new Set(closed.flatMap(i => i.originRooms ?? []))
  for (const room of rooms) {
    const ofRoom = items.filter(i => i.originRooms?.includes(room))
    if (ofRoom.some(i => i.status !== 'done')) continue
    const landedShas = [...new Set(ofRoom.flatMap(i => (i.landedSha ? [i.landedSha] : [])))]
    const warn = (line: string): void => void io.stderr.write(`${line}\n`)
    const scope = { kind: 'room', repoRoot: io.cwd, warn } as const
    const input = { originRoom: room, scope, landedShas, dagRunIds: [], now: io.now }
    for (const r of markSignoffDue(input, pendingSignoffsPath(io.env)))
      io.stdout.write(`${signoffDueLine(r)}\n`)
  }
}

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
    env?: Record<string, string | undefined>
    cwd?: string
    now?: () => string
  } = {},
): number {
  try {
    const { cmd, flags, ids } = parse(argv)
    if (cmd === 'help' || flags['--help']) {
      stdout.write(USAGE)
      return 0
    }
    const fileFlag = val(flags, '--file')
    const file = fileFlag ? resolve(cwd, fileFlag) : defaultBacklogPath(env)
    const asJson = flags['--json'] === true
    const print = (data: unknown, text: string): void => {
      stdout.write(asJson ? `${JSON.stringify(data, null, 2)}\n` : text)
    }
    if (cmd === 'add') {
      const input = validateInput(addPayload(flags), cwd)
      const r = mutateBacklog(file, items => {
        const out = addItem(items, input, now(), { preserveTrack: flags['--keep-track'] === true })
        return { items: out.items, result: out }
      })
      stdout.write(
        `${r.action} ${r.item.id} (${r.item.priority}/${r.item.urgency} ${r.item.track})\n`,
      )
      return 0
    }
    if (cmd === 'claim' || cmd === 'done') {
      const by = val(flags, '--by') ?? env.USER ?? 'coordinator'
      const { changed, closed, after } = mutateBacklog(file, items => {
        const out =
          cmd === 'claim'
            ? claimItems(items, ids, by, now())
            : doneItems(items, ids, val(flags, '--sha') ?? null, now())
        // A replayed `done` hands back the stored row unchanged: only rows that moved to done count as closed.
        const moved = out.changed.filter(i => i.status === 'done' && !items.includes(i))
        return {
          items: out.items,
          result: { changed: out.changed, closed: moved, after: out.items },
        }
      })
      for (const i of changed)
        stdout.write(`${i.status} ${i.id}${i.landedSha ? ` @${i.landedSha}` : ''}\n`)
      if (cmd === 'done')
        markRoomSignoffsDue(closed, after, { env, cwd, now: now(), stdout, stderr })
      return 0
    }
    if (cmd === 'defect') {
      const is = defectFlag(flags)
      const stated = mutateBacklog(file, items => {
        const out = defectItems(items, ids, is, now())
        return { items: out.items, result: out.stated }
      })
      for (const { id, was } of stated) stdout.write(`defect ${id} ${was ?? 'not_said'} -> ${is}\n`)
      return 0
    }
    if (cmd === 'release') {
      const by = releaseClaimer(flags)
      const released = mutateBacklog(file, items => {
        const out = releaseItems(items, ids, by, now())
        return { items: out.items, result: out.changed }
      })
      for (const i of released) stdout.write(`${i.status} ${i.id}\n`)
      return 0
    }
    if (cmd === RECONCILE_ORPHANS) {
      const at = now()
      const beforeMs = beforeFlag(flags, at)
      const dryRun = flags['--dry-run'] === true
      const closeMissingOnly = flags['--close-missing-only'] === true
      const evidence = readOrphanEvidence(env, cwd)
      const plan = (items: BacklogItem[]) => {
        const out = reconcileOrphans(items, evidence, { beforeMs, closeMissingOnly, now: at })
        return { items: out.items, result: { ...out, after: out.items ?? items } }
      }
      const r = dryRun ? plan(readBacklog(file)).result : mutateBacklog(file, plan)
      print({ dryRun, ...r.result }, formatOrphanReport(r.result, dryRun))
      // Sign-off lines go to stderr under --json so stdout stays one document.
      const out = asJson ? stderr : stdout
      if (!dryRun)
        markRoomSignoffsDue(r.closedItems, r.after, { env, cwd, now: at, stdout: out, stderr })
      return 0
    }
    if (cmd === PRUNE) {
      const olderThanMs = pruneAgeMs(flags)
      const apply = flags['--apply'] === true
      const greenMain = latestGreenMain(cwd)
      const prune = (items: BacklogItem[]) =>
        pruneStaleMergeNoise(items, { now: now(), olderThanMs, greenMain })
      const rows = apply ? mutateBacklog(file, prune) : prune(readBacklog(file)).result
      const action = apply ? 'closed' : 'would close'
      print(
        rows,
        `${action} ${rows.length} stale merge failure class rows\n` +
          rows.map(i => `${i.id}  ${i.resolutionNote}\n`).join(''),
      )
      return 0
    }
    if (cmd === RECONCILE_PMR) {
      const ledger = val(flags, '--ledger')
      const pmrLedgerPath = ledger ? resolve(cwd, ledger) : ledgerPath(resolveStateDir(env))
      const r = reconcileSettledPmrBacklogItems({ backlogPath: file, pmrLedgerPath }, now())
      if (r.kind === 'skipped') throw new Error(`reconcile-pmr closed nothing: ${r.reason}`)
      print(
        r,
        `closed ${r.closed.length} settled r305-pm rows\n${r.closed.map(i => `${i}\n`).join('')}`,
      )
      return 0
    }
    const items = readBacklog(file)
    const track = val(flags, '--track') ?? null
    if (cmd === 'list') {
      const status = val(flags, '--status')
      if (status !== undefined && !(STATUSES as readonly string[]).includes(status))
        throw new BacklogInputError(`--status must be one of ${STATUSES.join('|')}`)
      const source = val(flags, '--source')
      const rows = items.filter(
        i =>
          (track === null || i.track === track) &&
          (status === undefined || i.status === (status as Status)) &&
          (source === undefined || i.source === source),
      )
      print(rows, rows.length ? `${rows.map(row).join('\n')}\n` : 'no backlog items\n')
      return 0
    }
    if (cmd === 'triage-c100') {
      const report = triageReport(items.filter(i => track === null || i.track === track))
      print(report, formatTriageReport(report))
      return 0
    }
    // THROUGHPUT-WAVE3 (D): non-p0 pull items targeting only C100 delete-scheduled files wait for causal parity.
    const deferred = new Set(
      flags['--include-deferred'] === true
        ? []
        : items.filter(i => i.status === 'open' && isDeferredToCausalParity(i)).map(i => i.id),
    )
    const footer = (): void => {
      const n = items.filter(
        i => deferred.has(i.id) && (track === null || i.track === track),
      ).length
      if (n) (asJson ? stderr : stdout).write(deferredFooter(n))
    }
    const candidates = items.filter(i => !deferred.has(i.id))
    const picked = rankWithRecallLane(candidates, { track, limit: limitFlag(flags) })
    const out = val(flags, '--emit-dag')
    if (out === undefined) {
      print(picked, picked.length ? `${picked.map(row).join('\n')}\n` : 'no open backlog items\n')
      footer()
      return 0
    }
    const outPath = resolve(cwd, out)
    const briefDir = resolve(cwd, val(flags, '--brief-dir') ?? dirname(outPath))
    const dag = compileDag(picked, {
      out: outPath,
      briefDir,
      model: val(flags, '--model') ?? 'opus',
      title: `coord-backlog ${track ?? 'all-tracks'} wave (${picked.length} file-disjoint)`,
    })
    for (const b of dag.briefs) writeGeneratedBrief(b.path, b.text)
    writeFileAtomic(outPath, `${JSON.stringify(dag.manifest, null, 2)}\n`)
    stdout.write(
      `emitted ${outPath} jobs=${picked.length} briefs=${dag.briefs.length} ids=${picked.map(i => i.id).join(',')}\n` +
        `next: dispatch it via the kovo-dispatch --dag ${outPath} lane  then  node scripts/coord-backlog.mts claim <ids>\n`,
    )
    footer()
    return 0
  } catch (err) {
    const usage = err instanceof BacklogInputError
    stderr.write(
      `coord-backlog: ${err instanceof Error ? err.message : String(err)}\n${usage ? USAGE : ''}`,
    )
    return usage ? 2 : 1
  }
}

if (import.meta.main) process.exitCode = main()
