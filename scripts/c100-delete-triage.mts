#!/usr/bin/env node
/**
 * c100-delete-triage (THROUGHPUT-WAVE3 D): machine-checked triage of coord-backlog items against the Council C100
 * Waves 1–3 scheduled-deletion list (`C100-KERNEL-CORE: a`). Non-P0 items whose EVERY target file is scheduled for
 * deletion are `defer_to_causal_parity`: their FP coverage is preserved as a rejecting parity case for the causal
 * evaluator (`src/server/kernel/causal/`) instead of a patch to a file that is about to disappear. P0 / live items and
 * any item touching a retained file always stay `dispatch_now` (fail closed: never silently drop retained-code bugs).
 *
 *   node scripts/c100-delete-triage.mts --check [--root <dir>]
 *     Exit 0 when every schedule entry still exists on disk; exit 1 listing deleted entries ready to prune.
 */
import { existsSync, readdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import type { BacklogItem, Priority } from './lib/coord-backlog.mts'

export type C100Wave = 'w1' | 'w2' | 'w3'
const WAVE_ORDER: readonly C100Wave[] = ['w1', 'w2', 'w3']
export const C100_WAVE_IDS: Readonly<Record<C100Wave, string>> = {
  w1: 'w1-taint-exec-oob-cutover',
  w2: 'w2-authz-wire-witnesses-cutover',
  w3: 'w3-receipt-monolith-purge',
}
const CAUSAL_DIR = 'src/server/kernel/causal/'

/** One schedule entry: an exact file, a whole directory, or `<dir>/<stem>*.ts` (one directory level). */
export type C100ScheduleEntry =
  | { kind: 'file'; wave: C100Wave; path: string }
  | { kind: 'dir'; wave: C100Wave; path: string }
  | { kind: 'stem'; wave: C100Wave; dir: string; stem: string; ext: '.ts' }

const ORACLES = 'src/server/kernel/oracles'
const files = (wave: C100Wave, dir: string, names: readonly string[]): C100ScheduleEntry[] =>
  names.map(n => ({ kind: 'file', wave, path: `${dir}/${n}.ts` }))
const stems = (wave: C100Wave, dir: string, names: readonly string[]): C100ScheduleEntry[] =>
  names.map(stem => ({ kind: 'stem', wave, dir, stem, ext: '.ts' }))

export const C100_DELETE_SCHEDULE: readonly C100ScheduleEntry[] = [
  ...files('w1', ORACLES, [
    'oob-custody',
    'blind-exec-sentinel',
    'browser-exec',
    'compute-expr',
    'egress-exfil',
    'flow-canary',
  ]),
  ...stems('w2', ORACLES, ['tenancy-', 'intra-tenant-rbac', 'protocol-state']),
  ...files('w2', ORACLES, [
    'field-scope-rls',
    'self-role-grant',
    'resource-scoped-rbac',
    'same-tenant-refused-then-done',
    'temporal-revocation',
    'auth-state-machine',
    'query-differential',
    'conservation',
    'anti-abuse-parity',
    'xff-ratelimit-bypass',
    'timing-dose',
    'signed-url-upload-policy',
  ]),
  { kind: 'dir', wave: 'w2', path: 'src/server/proof-kernel' },
  ...['receipts', 'invariants', 'fact-graph', 'ir'].map((d): C100ScheduleEntry => ({
    kind: 'dir',
    wave: 'w3',
    path: `src/server/kernel/${d}`,
  })),
  ...stems('w3', ORACLES, ['family-']),
  ...files('w3', 'src/server/kernel/support', ['tenant-nouns']),
  ...stems('w3', 'src/server/kernel/support', ['hydrate-']),
  ...files('w3', 'src/server', [
    'terminal-oracle-registry',
    'composite-receipt',
    'composite-terminal',
    'proof-receipt',
  ]),
  ...stems('w3', 'src/server', ['v8-oracle-']),
]

/** Does a concrete repo-relative backlog path fall under this entry? A parent directory never matches (fail closed). */
function entryCovers(e: C100ScheduleEntry, file: string): boolean {
  switch (e.kind) {
    case 'file':
      return file === e.path
    case 'dir':
      return file === e.path || file.startsWith(`${e.path}/`)
    case 'stem': {
      const prefix = `${e.dir}/${e.stem}`
      const rest = file.slice(prefix.length)
      return file.startsWith(prefix) && rest.endsWith(e.ext) && !rest.includes('/')
    }
    default:
      return assertNever(e)
  }
}

function assertNever(x: never): never {
  throw new Error(`unhandled C100 schedule entry ${JSON.stringify(x)}`)
}

/** The wave that deletes `file`, or null when the file is retained (not on the C100 schedule). */
export function c100WaveFor(file: string): C100Wave | null {
  const hit = C100_DELETE_SCHEDULE.find(e => entryCovers(e, file))
  return hit ? hit.wave : null
}

export type C100Triage =
  | { kind: 'dispatch_now'; reason: 'live_p0_never_deferred' | 'not_delete_scheduled' }
  | {
      kind: 'defer_to_causal_parity'
      wave: C100Wave
      matchedFiles: readonly string[]
      parityTarget: string
    }

/**
 * Pure triage. `priority === 'p0'` or `liveProdP0` → dispatch now. Otherwise defer only when EVERY file is on the
 * schedule; the item defers to the LAST wave among its files (its code survives until that wave lands).
 */
export function classifyBacklogItemForC100(input: {
  priority: Priority
  files: readonly string[]
  liveProdP0: boolean
}): C100Triage {
  if (input.priority === 'p0' || input.liveProdP0)
    return { kind: 'dispatch_now', reason: 'live_p0_never_deferred' }
  const waves = input.files.map(c100WaveFor)
  if (waves.length === 0 || waves.some(w => w === null))
    return { kind: 'dispatch_now', reason: 'not_delete_scheduled' }
  const wave = WAVE_ORDER.filter(w => waves.includes(w)).at(-1) ?? 'w3'
  return {
    kind: 'defer_to_causal_parity',
    wave,
    matchedFiles: [...input.files],
    parityTarget: `${CAUSAL_DIR} (rejecting parity case before C100 ${C100_WAVE_IDS[wave]})`,
  }
}

/**
 * The coord-backlog seam: an `interrupt` row is a live-production escalation, so it is treated as `liveProdP0` and
 * never deferred regardless of its priority.
 */
export function triageBacklogItem(
  i: Pick<BacklogItem, 'priority' | 'files' | 'urgency'>,
): C100Triage {
  return classifyBacklogItemForC100({
    priority: i.priority,
    files: i.files,
    liveProdP0: i.urgency === 'interrupt',
  })
}

export const isDeferredToCausalParity = (
  i: Pick<BacklogItem, 'priority' | 'files' | 'urgency'>,
): boolean => triageBacklogItem(i).kind === 'defer_to_causal_parity'

export function deferredFooter(n: number): string {
  return `Deferred to C100 causal parity: ${n} item(s); pass --include-deferred to inspect\n`
}

export interface C100TriageReport {
  open: number
  dispatchNow: { live_p0_never_deferred: string[]; not_delete_scheduled: string[] }
  deferred: Record<
    C100Wave,
    { id: string; priority: Priority; files: string[]; parityTarget: string }[]
  >
}

/** `coord-backlog triage-c100`: breakdown of open items, dispatch_now by reason vs deferred grouped by wave. */
export function triageReport(items: readonly BacklogItem[]): C100TriageReport {
  const report: C100TriageReport = {
    open: 0,
    dispatchNow: { live_p0_never_deferred: [], not_delete_scheduled: [] },
    deferred: { w1: [], w2: [], w3: [] },
  }
  for (const i of items) {
    if (i.status !== 'open') continue
    report.open++
    const t = triageBacklogItem(i)
    if (t.kind === 'dispatch_now') report.dispatchNow[t.reason].push(i.id)
    else
      report.deferred[t.wave].push({
        id: i.id,
        priority: i.priority,
        files: [...t.matchedFiles],
        parityTarget: t.parityTarget,
      })
  }
  return report
}

export function formatTriageReport(r: C100TriageReport): string {
  const live = r.dispatchNow.live_p0_never_deferred
  const retained = r.dispatchNow.not_delete_scheduled
  const lines = [
    `C100 delete-schedule triage: ${r.open} open item(s)`,
    `dispatch_now: ${live.length + retained.length} (live_p0_never_deferred=${live.length}, not_delete_scheduled=${retained.length})`,
  ]
  for (const wave of WAVE_ORDER) {
    const rows = r.deferred[wave]
    lines.push(`defer_to_causal_parity ${wave} (${C100_WAVE_IDS[wave]}): ${rows.length}`)
    for (const d of rows) lines.push(`  ${d.id}  ${d.priority}  files=${d.files.join(',')}`)
  }
  return `${lines.join('\n')}\n`
}

/** Entries no longer on disk under `root` (deleted by a landed wave and ready to prune from the schedule). */
export function missingScheduleEntries(root: string): C100ScheduleEntry[] {
  return C100_DELETE_SCHEDULE.filter(e => {
    if (e.kind !== 'stem') return !existsSync(join(root, e.path))
    const dir = join(root, e.dir)
    if (!existsSync(dir)) return true
    return !readdirSync(dir).some(n => n.startsWith(e.stem) && n.endsWith(e.ext))
  })
}

const describe = (e: C100ScheduleEntry): string =>
  e.kind === 'stem' ? `${e.dir}/${e.stem}*${e.ext}` : e.kind === 'dir' ? `${e.path}/**` : e.path

export function main(
  argv: readonly string[] = process.argv.slice(2),
  {
    stdout = process.stdout,
    stderr = process.stderr,
    cwd = process.cwd(),
  }: {
    stdout?: { write(s: string): unknown }
    stderr?: { write(s: string): unknown }
    cwd?: string
  } = {},
): number {
  let root = cwd
  let check = false
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--check') check = true
    else if (a === '--root' && argv[i + 1] !== undefined) root = resolve(cwd, argv[++i] ?? '')
    else {
      stderr.write(
        `c100-delete-triage: unknown argument ${JSON.stringify(a)}\nusage: --check [--root <dir>]\n`,
      )
      return 2
    }
  }
  if (!check) {
    stderr.write('usage: node scripts/c100-delete-triage.mts --check [--root <dir>]\n')
    return 2
  }
  const missing = missingScheduleEntries(root)
  if (missing.length === 0) {
    stdout.write(
      `c100-delete-triage: all ${C100_DELETE_SCHEDULE.length} schedule entries present\n`,
    )
    return 0
  }
  stdout.write(
    `c100-delete-triage: ${missing.length} schedule entr(ies) deleted on disk, ready to prune:\n` +
      missing.map(e => `  ${e.wave}  ${describe(e)}\n`).join(''),
  )
  return 1
}

if (import.meta.main) process.exitCode = main()
