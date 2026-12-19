/**
 * The queued recheck's group pre-check beyond tsc (merge-train-queued-recheck.mts, merge-train-claim-typecheck.mts):
 * collisions between queued branches that would otherwise kill a batch gate in 10-20 s are ejected before it.
 *
 *   - `groupStaticScript`: after a GREEN group typecheck (`$GTC` = 0), the folded tree's own gate registry
 *     (`worker-gate.sh --print-static-checks`, the gate's static lane) runs through its own
 *     `scripts/run-static-checks.ts` in ONE process (shared per-tree parse cache). The rest re-check of a static
 *     regate re-runs only the red labels on the rest tree (after its green typecheck, `$RTC` = 0). Frames
 *     `static:<group|rest>[:absent|:specs|:secs]`.
 *   - `groupStaticVerdict`: a red static run is attributed by merge-batch-static-findings `redGateOwnership` (the
 *     batch gate's own line-level blame: the runner prints the gate's `== <label>` sections, the red labels become the
 *     `FAILED_PHASES=` record). Owners are only candidates (`regate`); `restPrecheckVerdict` ejects them only when
 *     the rest typechecks AND passes those checks green. A check naming no file, an infra fault, or line evidence
 *     naming 0 / 2+ members stays `kept` (the gate decides).
 *   - `GROUP_PRECHECK clean|ejected|kept|unplaced ...`: one line per recheck, also appended to the queue's
 *     `group-precheck.jsonl` ledger; merge-queue-daemon `--status` reports its UNPLACED ticket counts per hour.
 */
import {
  appendFileSync,
  closeSync,
  existsSync,
  fstatSync,
  openSync,
  readSync,
  statSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import type { GitRunner, OwnedBranch, TestOwnershipIo } from './merge-batch-blame.mts'
import { redGateOwnership } from './merge-batch-static-findings.mts'
import { assertNever, childVerdict, shellExit } from './merge-infra-verdict.mts'
import {
  type FrameRead,
  type GroupTypecheck,
  type RecheckTicket,
  type RestOutcome,
  type RestRegate,
  type RestTypecheckRun,
  restTypecheckVerdict,
  type SettledTypecheck,
  type TypecheckGroup,
} from './merge-train-claim-typecheck.mts'
import { shellQuote } from './pool-remote-run.mts'

type Side = 'group' | 'rest'
type StaticRun =
  | { readonly kind: 'absent' }
  | { readonly kind: 'pass'; readonly secs: number | null }
  | { readonly kind: 'fail'; readonly secs: number | null; readonly output: string }
  | { readonly kind: 'error'; readonly detail: string }

/** stdin = the registry TSV; argv[1] = JSON label list (empty = every check); stdout = the selected spec lines. */
const LABEL_FILTER_JS =
  "const w=new Set(JSON.parse(process.argv[1]));let o='';" +
  "for(const l of require('fs').readFileSync(0,'utf8').split('\\n'))" +
  "if(l&&(!w.size||w.has(l.split('\\t')[0])))o+=l+'\\n';process.stdout.write(o)"
/** run-static-checks.ts (no `--json`): `FAILED: <label> (exit <n>)` closes a red check's `== <label>` section. */
const FAILED_CHECK_RE = /^FAILED: (.+) \(exit \d+\)$/gm
/** worker-gate.sh `phase_record` label prefix of a static-registry check (merge-batch-static-findings). */
const STATIC_PHASE_PREFIX = 'static: '

/**
 * Batch-script lines after `groupTypecheckScript(rev, side)` (`f` / `r` / `$N` / `$M` from the recheck's
 * `batchScript`): the static checks `labels` (empty = the whole printed registry) on the tree just typechecked, only
 * when its typecheck was green. Pure.
 */
export function groupStaticScript(side: Side, labels: readonly string[]): string[] {
  const tsc = side === 'group' ? '$GTC' : '$RTC'
  return [
    `SF=${shellQuote(LABEL_FILTER_JS)}`,
    'st() {',
    '  if [ ! -f scripts/run-static-checks.ts ] || [ ! -f scripts/worker-gate.sh ]; then',
    `    f "static:$1:absent" 0 ''; return 0; fi`,
    '  sd=$(mktemp -d); s=$SECONDS',
    '  sp=$(KOVO_GATE_BASE_REF="$M" bash scripts/worker-gate.sh --print-static-checks 2>&1 > "$sd/all.tsv"); sc=$?',
    '  if [ "$sc" -ne 0 ]; then f "static:$1:specs" "$sc" "$sp"; rm -rf "$sd"; return 0; fi',
    '  "$N" -e "$SF" "$2" < "$sd/all.tsv" > "$sd/specs.tsv"',
    '  if [ ! -s "$sd/specs.tsv" ]; then f "static:$1:specs" 1 "no registry check among $2"; rm -rf "$sd"; return 0; fi',
    '  r "static:$1" env KOVO_GATE_BASE_REF="$M" "$N" scripts/run-static-checks.ts --specs "$sd/specs.tsv"',
    '  f "static:$1:secs" 0 "$((SECONDS - s))"; rm -rf "$sd"',
    '}',
    `if [ "${tsc}" = 0 ]; then st ${side} ${shellQuote(JSON.stringify(labels))}; fi`,
  ]
}

/** One side's recorded static run. Missing / duplicate / signaled frames and runner faults are `error`. */
function staticRun(read: FrameRead, side: Side): StaticRun {
  const frame = (key: string) => {
    const f = read(key)
    return f === 'duplicate' ? { rc: -1, output: `${key}: duplicate result frame` } : f
  }
  if (read(`static:${side}:absent`) !== undefined) return { kind: 'absent' }
  const specs = frame(`static:${side}:specs`)
  if (specs) return { kind: 'error', detail: `static registry (rc=${specs.rc}): ${specs.output}` }
  const run = frame(`static:${side}`)
  if (!run) return { kind: 'error', detail: `static:${side}: no result frame` }
  const raw = frame(`static:${side}:secs`)?.output ?? ''
  const secs = /^\d+$/.test(raw) ? Number(raw) : null
  const v = childVerdict(shellExit(run.rc), `static:${side}`, code =>
    code === 0 ? ('pass' as const) : code === 1 ? ('fail' as const) : null,
  )
  if (v.kind === 'inconclusive') return { kind: 'error', detail: `${v.detail}: ${run.output}` }
  return v.value === 'pass' ? { kind: 'pass', secs } : { kind: 'fail', secs, output: run.output }
}

const plus = (a: number | null, b: number | null) => (a === null || b === null ? null : a + b)

/** A queued ticket as a batch-blame member (`sha` = its branch head: line evidence reads its own hunks). */
type OwnedTicket = OwnedBranch & { readonly ticket: RecheckTicket }
/**
 * No test runs in the pre-check: every member's test reach is `full`, so `attributeFailingTests` (the batch gate's
 * fallback when static blame keeps the split) names every member and never ejects anyone.
 */
const NO_TEST_REACH: TestOwnershipIo = {
  reach: () => ({ kind: 'full', reason: 'group pre-check runs no tests' }),
}

/** The settled group check, and whether the static checks ran on the folded tree. */
export interface GroupPrecheck {
  readonly tc: GroupTypecheck
  readonly checks: 'tsc' | 'tsc+static'
}

/**
 * Settle the static step of a GREEN group typecheck (`tc` = its `pass`). Red: `redGateOwnership` over the runner's
 * output (gate sections + a `FAILED_PHASES=` record of the red labels) -> candidate owners (`regate`, `checks` = the
 * red labels), else `kept`. `say` logs the attribution's STATIC_EJECT / STATIC_KEPT lines.
 */
export function groupStaticVerdict(
  read: FrameRead,
  group: TypecheckGroup,
  tc: Extract<GroupTypecheck, { kind: 'pass' }>,
  o: {
    readonly git: GitRunner
    readonly repo: string
    readonly mainSha: string
    readonly say: (line: string) => void
  },
): GroupPrecheck {
  const run = staticRun(read, 'group')
  const kept = (secs: number | null, reason: string): GroupPrecheck => ({
    tc: { kind: 'kept', secs, reason },
    checks: 'tsc+static',
  })
  switch (run.kind) {
    case 'absent':
      return { tc, checks: 'tsc' }
    case 'error':
      return kept(tc.secs, `static checks inconclusive: ${run.detail}`)
    case 'pass':
      return { tc: { kind: 'pass', secs: plus(tc.secs, run.secs) }, checks: 'tsc+static' }
    case 'fail':
      break
    default:
      return assertNever(run)
  }
  const secs = plus(tc.secs, run.secs)
  const labels = [...new Set([...run.output.matchAll(FAILED_CHECK_RE)].map(m => m[1]!))]
  if (!labels.length) return kept(secs, 'static runner failed without a FAILED: <check> line')
  const phases = labels.map(l => `${STATIC_PHASE_PREFIX}${l}`).join(';')
  const gateLog = `${run.output}\nworker-gate: FAILED_PHASES=${phases}\n`
  const members: OwnedTicket[] = group.members.map(t => ({ name: t.branch, sha: t.sha, ticket: t }))
  const red = redGateOwnership(
    o.git,
    o.repo,
    { baseSha: o.mainSha, tip: group.rev, group: members, gateLog, baseRed: [] },
    NO_TEST_REACH,
  )
  for (const line of red.lines) o.say(`GROUP_PRECHECK_STATIC ${line}`)
  const own = red.own
  // Only the line-level static blame ejects here (never the failing-test fallback, which NO_TEST_REACH keeps whole).
  if (own.kind !== 'eject' || !red.lines.some(l => l.startsWith('STATIC_EJECT ')))
    return kept(
      secs,
      `static ${labels.join(';')}: ${own.kind === 'eject' ? 'no line-level owner' : own.reason}`,
    )
  const owners = own.owners.map(w => w.member.ticket)
  const rest = group.members.filter(m => !owners.includes(m))
  if (!rest.length) return kept(secs, 'every member owns a static finding')
  const ejected = new Map(own.owners.map(w => [w.member.ticket.id, red.note(w.member, w.tests)]))
  return {
    tc: { kind: 'regate', secs, ejected, owners, rest, checks: labels },
    checks: 'tsc+static',
  }
}

/**
 * Settle a `regate` from the rest re-check: its typecheck (`restTypecheckVerdict`), then, for a static regate, the
 * same red checks on the rest tree. Eject only when both are green; anything else keeps everyone. Pure.
 */
export function restPrecheckVerdict(
  regate: RestRegate,
  rest: RestTypecheckRun,
): { readonly outcome: RestOutcome; readonly tc: SettledTypecheck } {
  const v = restTypecheckVerdict(regate, rest)
  if (v.outcome !== 'green' || !regate.checks.length || rest.kind !== 'ran') return v
  const without = regate.owners.map(o => o.branch).join(',')
  const kept = (outcome: RestOutcome, why: string) => ({
    outcome,
    tc: { kind: 'kept' as const, secs: regate.secs, reason: `rest without ${without} ${why}` },
  })
  const run = staticRun(rest.read, 'rest')
  switch (run.kind) {
    case 'pass':
      return v
    case 'fail':
      return kept('red', `still fails ${regate.checks.join(';')}`)
    case 'error':
      return kept('error', `static re-check failed: ${run.detail}`)
    case 'absent':
      return kept('error', 'static re-check found no run-static-checks / worker-gate entry')
    default:
      return assertNever(run)
  }
}

// --- GROUP_PRECHECK telemetry + ledger ----------------------------------------------------------------------------

type PrecheckOutcome = 'clean' | 'ejected' | 'kept' | 'unplaced'
/** One recheck's group pre-check outcome (a `group-precheck.jsonl` row). */
export interface GroupPrecheckRow {
  readonly at: string
  readonly outcome: PrecheckOutcome
  readonly members: number
  readonly owners: readonly string[]
  readonly checks: 'tsc' | 'tsc+static'
  readonly secs: number | null
  /** `QUEUED_RECHECK UNPLACED` tickets of this recheck. */
  readonly unplaced: number
}

/** The row of one recheck: an unplaced batch, else the settled check's outcome (`none` / `error` stay `kept`). Pure. */
export function groupPrecheckRow(o: {
  readonly at: string
  readonly unplacedBatch: boolean
  readonly unplaced: number
  readonly group: TypecheckGroup | null
  readonly tc: SettledTypecheck
  readonly checks: 'tsc' | 'tsc+static'
}): GroupPrecheckRow {
  const outcome = (): PrecheckOutcome => {
    if (o.unplacedBatch) return 'unplaced'
    switch (o.tc.kind) {
      case 'pass':
        return 'clean'
      case 'eject':
        return 'ejected'
      case 'kept':
      case 'none':
      case 'error':
        return 'kept'
      default:
        return assertNever(o.tc)
    }
  }
  const ids = o.tc.kind === 'eject' ? o.tc.ejected : new Map<string, string>()
  const owners = (o.group?.members ?? []).filter(m => ids.has(m.id)).map(m => m.branch)
  const secs = 'secs' in o.tc ? o.tc.secs : null
  const members = o.group?.members.length ?? 0
  return {
    at: o.at,
    outcome: outcome(),
    members,
    owners,
    checks: o.checks,
    secs,
    unplaced: o.unplaced,
  }
}

/** `GROUP_PRECHECK <outcome> members=<n> owners=<branches|-> checks=<tsc|tsc+static> secs=<n|->`. Pure. */
export function formatGroupPrecheck(r: GroupPrecheckRow): string {
  const owners = r.owners.length ? r.owners.join(',') : '-'
  return `GROUP_PRECHECK ${r.outcome} members=${r.members} owners=${owners} checks=${r.checks} secs=${r.secs ?? '-'}`
}

/** The ledger beside the queue file it rechecks. */
const ledgerPath = (queueFile: string) => join(dirname(queueFile), 'group-precheck.jsonl')

/** Whether `file` exists and its last byte is not `\n` (a torn append left a partial row). */
function endsTorn(file: string): boolean {
  const size = existsSync(file) ? statSync(file).size : 0
  if (!size) return false
  const fd = openSync(file, 'r')
  try {
    const last = Buffer.alloc(1)
    readSync(fd, last, 0, 1, size - 1)
    return last[0] !== 0x0a
  } finally {
    closeSync(fd)
  }
}

/** Append one row to the queue's group pre-check ledger, on its own line even after a torn trailing row. */
export function recordGroupPrecheck(queueFile: string, row: GroupPrecheckRow): void {
  const file = ledgerPath(queueFile)
  appendFileSync(file, `${endsTorn(file) ? '\n' : ''}${JSON.stringify(row)}\n`)
}

/** `--status` view of the ledger over `[sinceMs, nowMs]`: UNPLACED tickets per UTC hour and outcome counts. */
export interface GroupPrecheckStatus {
  readonly unplacedPerHour: ReadonlyArray<{ readonly hour: string; readonly unplaced: number }>
  readonly outcomes: Readonly<Record<PrecheckOutcome, number>>
  readonly malformed: number
  /** Ledger bytes before the read tail when the tail does not reach back to `sinceMs` (0 = the window is whole). */
  readonly truncatedBytes: number
}

/** `--status` reads only the ledger's tail (the ledger is append-only and grows without bound): one day of rechecks. */
const GROUP_PRECHECK_TAIL_BYTES = 256 * 1024

/** The ledger's last GROUP_PRECHECK_TAIL_BYTES as text, minus a partial first line; `skipped` = the bytes before it. */
function readLedgerTail(file: string): { readonly text: string; readonly skipped: number } {
  if (!existsSync(file)) return { text: '', skipped: 0 }
  const fd = openSync(file, 'r')
  try {
    const size = fstatSync(fd).size
    const start = Math.max(0, size - GROUP_PRECHECK_TAIL_BYTES)
    const buf = Buffer.alloc(size - start)
    readSync(fd, buf, 0, buf.length, start)
    if (start === 0) return { text: buf.toString('utf8'), skipped: 0 }
    const nl = buf.indexOf(0x0a) // the tail starts mid-row: drop it (cut on a byte, never mid UTF-8 char)
    return nl < 0
      ? { text: '', skipped: size }
      : { text: buf.toString('utf8', nl + 1), skipped: start + nl + 1 }
  } finally {
    closeSync(fd)
  }
}

/**
 * Read the tail of the queue's ledger (absent = no recheck yet); an unreadable row is counted as `malformed`, never
 * dropped silently. A tail whose rows all fall at or after `sinceMs` may have cut the window: `truncatedBytes`.
 */
export function readGroupPrecheckStatus(
  queueFile: string,
  sinceMs: number,
  nowMs: number,
): GroupPrecheckStatus {
  const outcomes: Record<PrecheckOutcome, number> = { clean: 0, ejected: 0, kept: 0, unplaced: 0 }
  const perHour = new Map<string, number>()
  let malformed = 0
  let beforeWindow = false
  const { text, skipped } = readLedgerTail(ledgerPath(queueFile))
  for (const line of text.split('\n')) {
    if (!line.trim()) continue
    let row: Partial<GroupPrecheckRow>
    try {
      row = JSON.parse(line) as Partial<GroupPrecheckRow>
    } catch {
      malformed++ // counted and reported on the status line
      continue
    }
    const at = Date.parse(String(row.at))
    if (!Number.isFinite(at) || !row.outcome || !(row.outcome in outcomes)) {
      malformed++
      continue
    }
    beforeWindow ||= at < sinceMs
    if (at < sinceMs || at > nowMs) continue
    outcomes[row.outcome]++
    const hour = new Date(at).toISOString().slice(0, 13)
    perHour.set(hour, (perHour.get(hour) ?? 0) + (Number(row.unplaced) || 0))
  }
  const unplacedPerHour = [...perHour].sort().map(([hour, unplaced]) => ({ hour, unplaced }))
  return { unplacedPerHour, outcomes, malformed, truncatedBytes: beforeWindow ? 0 : skipped }
}

/** `  group_precheck_24h:  unplaced/h <hour>=<n>,... outcomes clean=<n> ejected=<n> kept=<n> unplaced=<n>`. Pure. */
export function groupPrecheckStatusLine(s: GroupPrecheckStatus): string {
  const hours = s.unplacedPerHour.map(h => `${h.hour}=${h.unplaced}`).join(',') || '-'
  const outcomes = Object.entries(s.outcomes)
    .map(([k, n]) => `${k}=${n}`)
    .join(' ')
  const bad = s.malformed ? ` malformed=${s.malformed}` : ''
  const cut = s.truncatedBytes ? ` window_truncated_bytes=${s.truncatedBytes}` : ''
  return `  group_precheck_24h:  unplaced/h ${hours} outcomes ${outcomes}${bad}${cut}`
}
