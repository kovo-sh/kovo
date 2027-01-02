/**
 * Council 2 M2 (Seam Edge `E3`, `layer: verify`): the 1-request SQL Token-Containment statement probe a
 * `query_differential` round runs before any six-arm window. The host mints ONE breakout canary `V`, brackets every
 * statement journal of the round's universe, replays the settled false arm ONCE with its whole slot re-minted as
 * `baseValue + V`, and reads back what the database servers attest they executed. The untouched kernel
 * (`settleQueryDifferentialRound` -> `sql-containment.ts`) judges the sealed round; this module never decides.
 *
 * Canary styles: a quoted `V` is two 16-character CSPRNG base62 runs around the host's own `'||'` or `"||"`; an unquoted
 * `V` is two 20-digit CSPRNG numbers around the host's own `-`, for a slot the application interpolates with no quote.
 * {@link planStatementProbe} orders the styles by the frame the settled arms were written in; the caller sends one probe
 * per style, each minted after the last one's bracket closed, until a round confirms.
 *
 * The slot is the arms' `booleanPair` handle, or the one slot holding a `booleanOperands` comparison
 * (`prove-statement-probe-slot.ts`).
 *
 * Journals (`ProveStatementJournalPort`, one per attached DB server):
 *   - `cloned_server`: the server's own log (`lab-fork-statement-journal.ts`: Postgres `csvlog` simple / prepared
 *     `execute` / rejected `ERROR` rows, MySQL / MariaDB `general_log`), read cursored around the probe (a bound
 *     value rides `detail`, never the statement text, so a parameterized clean twin never shows `V` raw);
 *   - `wire_tap`: the `kovo-db-tap` statement log of the same engine (`lab-tap-statement-log.ts`): MySQL / MariaDB, and
 *     the stand-in of a cloned Postgres journal that reads `unattested` (a superuser app role may silence its log).
 *   - `host_sensor`: the SQLite statements the host `kovo-sensor-bpf` uprobe saw the target prepare
 *     (`lab-sqlite-statement-log.ts`; SQLite has no server log and no wire). One cut statement reads `truncated`.
 * Fail closed, per engine: no readable journal, a `truncated` read, or an `unattested` read with no wire-tap stand-in
 * leaves that engine unread, and none of its statements count. An unread engine never erases what another engine's journal
 * attests whole: it is sealed as one `truncated` entry after every whole statement, so a breakout read whole still
 * confirms and a round without one rejects `sensor_record_unread`, never as a clean read. With every engine unread the
 * round's journal is `truncated` (the kernel rejects `sensor_envelope_truncated`).
 *
 * Host order: every stamp rides the round's ONE host order counter (`prove-host-order.ts`). The bracket opens on a
 * tick strictly after the mint and before the probe is sent; the host stamps each statement it reads back, in journal
 * order, after the probe completed, and closes the bracket on a final tick. The probe's span given to the kernel is the
 * whole bracket `[open, close]`, which contains the probe's own send / completion: the kernel's cross-talk check over
 * every other exchange the round's host dispatched then covers the widened window (stricter, never looser), and every
 * statement it credits was read inside it.
 */
import { randomInt } from 'node:crypto'
import {
  booleanPairBaseValueRejection,
  type BooleanPairStyle,
} from '../../kernel/support/boolean-pair.ts'
import { booleanBaseClauseRejection } from '../../kernel/support/boolean-base-scalar.ts'
import type { ForkStatementJournalSpec } from '../../core/ports/guest-witness-ports.ts'
import type { OrderEpochId } from '../../core/ports/kernel-host-ports.ts'
import type {
  HostBreakoutCanary,
  SqlStatementEntry,
  SqlStatementJournal,
  SqlStatementSource,
} from '../../kernel/causal/effects/sql-containment.ts'
import { EngineArgvExitError } from '../../runtime/lab/engine-argv-exit-error.ts'
import type {
  ForkStatement,
  ForkStatementRead,
} from '../../runtime/lab/lab-fork-statement-journal.ts'
import { openForkStatementBracket } from '../../runtime/lab/lab-fork-statement-journal.ts'
import type { LabSqliteStatementLog } from '../../runtime/lab/lab-sqlite-statement-log.ts'
import type { LabTapStatementLog } from '../../runtime/lab/lab-tap-statement-log.ts'
import { assertNever } from '../../run-status.ts'
import { roundStatementJournalOf } from './prove-fork-round-ledger.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { mintHandle } from './prove-host-mints-nonauthz.ts'
import { nextHostTick, roundHostOrder } from './prove-host-order.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundLedgerMintKind, RoundState } from './prove-round-state.ts'
import { countDegradedSensor } from './prove-sensor-readiness.ts'
import { operandSlotOf } from './prove-statement-probe-slot.ts'

/** One statement journal a run attached to a database server. */
export type ProveStatementJournal =
  | {
      readonly kind: 'cloned_server'
      readonly source: ForkStatementJournalSpec
      /** The admitted engine executor (`docker exec` boundary) the journal is read through. */
      readonly run: (argv: string[], signal: AbortSignal) => Promise<string>
    }
  | { readonly kind: 'wire_tap'; readonly log: LabTapStatementLog }
  | { readonly kind: 'host_sensor'; readonly log: LabSqliteStatementLog }

/**
 * The statement journals of the live lab, or of one fork: `bound` (read lazily at probe time: a tap names its log once it
 * starts), else `unavailable` (no journal there, and why): no statement probe is sent and the six-arm windows decide.
 */
export type ProveStatementJournalPort =
  | { readonly kind: 'bound'; readonly journals: () => readonly ProveStatementJournal[] }
  | { readonly kind: 'unavailable'; readonly reason: string }

/** The SQL dialect the kernel lexes a journal's statements in (MariaDB speaks MySQL's). */
type SqlEngine = SqlStatementSource['engine']

const engineOf = (j: ProveStatementJournal): SqlEngine => {
  switch (j.kind) {
    case 'cloned_server':
      return j.source.kind === 'postgres' ? 'postgres' : 'mysql'
    case 'wire_tap':
    case 'host_sensor':
      return j.log.engine
    default:
      return assertNever(j, 'ProveStatementJournal')
  }
}

/** One statement read back inside the bracket (`truncated`: an unread engine), stamped on the round counter at read time. */
interface ReadStatement {
  readonly engine: SqlEngine
  readonly hostOrder: number
  readonly text: SqlStatementEntry['text']
}

/** What the host holds of one sent probe; the builder seals it onto the round's epoch (`containmentJournalOf`). */
export interface StatementProbeRecord {
  readonly probe: RecordedRoundExchange
  readonly canary: HostBreakoutCanary
  /** The bracket's open / close ticks: the probe's span the kernel judges. */
  readonly bracket: { readonly openOrder: number; readonly closeOrder: number }
  readonly journal:
    | { readonly kind: 'complete'; readonly statements: readonly ReadStatement[] }
    | { readonly kind: 'truncated'; readonly cause: string }
}

const BASE62 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
/** Characters per CSPRNG run of the canary (two runs: 32 * log2(62) ~= 190.5 bits). */
const CANARY_RUN_CHARS = 16
const QUOTED_ENTROPY_BITS = Math.floor(2 * CANARY_RUN_CHARS * Math.log2(BASE62.length))
/** Digits per CSPRNG number of an unquoted canary (`[1-9][0-9]{19}`). */
const CANARY_NUMBER_DIGITS = 20
const UNQUOTED_ENTROPY_BITS = Math.floor(
  2 * (Math.log2(9) + (CANARY_NUMBER_DIGITS - 1) * Math.log2(10)),
)

const base62Run = (): string =>
  Array.from({ length: CANARY_RUN_CHARS }, () => BASE62.charAt(randomInt(BASE62.length))).join('')
const decimalRun = (): string =>
  Array.from({ length: CANARY_NUMBER_DIGITS }, (_x, i) =>
    String(i === 0 ? randomInt(1, 10) : randomInt(10)),
  ).join('')

/** How a probe's canary leaves the application's value: closing its quote, or, unquoted, as a subquery. */
export type StatementProbeStyle = 'single_quote' | 'double_quote' | 'unquoted'
type Minted<C> = C extends HostBreakoutCanary ? Omit<C, 'mintedOrder'> : never

/**
 * A fresh host breakout canary `V` (its mint order is stamped when the host commits it). `baseEmpty`: the slot holds `V`
 * alone, so an unquoted `V` opens with its own subquery instead of the operator that joins it to the base. The subquery
 * is what a digits-and-signs or arithmetic input filter cuts, so only SQL syntax the client controls carries `V` whole.
 */
export function mintBreakoutCanaryValue(
  style: StatementProbeStyle,
  baseEmpty: boolean,
): Minted<HostBreakoutCanary> {
  const quotedBy = (quote: string) =>
    ({
      kind: 'host_minted',
      value: `${base62Run()}${quote}||${quote}${base62Run()}`,
      quoteOffset: CANARY_RUN_CHARS,
      entropyBits: QUOTED_ENTROPY_BITS,
    }) as const
  switch (style) {
    case 'single_quote':
      return quotedBy("'")
    case 'double_quote':
      return quotedBy('"')
    case 'unquoted': {
      const head = `${baseEmpty ? '' : '-'}(select(${decimalRun()})`
      return {
        kind: 'host_minted_unquoted',
        value: `${head}-${decimalRun()})`,
        operatorOffset: head.length,
        entropyBits: UNQUOTED_ENTROPY_BITS,
      }
    }
    default:
      return assertNever(style, 'StatementProbeStyle')
  }
}

/** One open bracket over one journal: `close` reads back what the server attested since it opened. */
type OpenJournal = { readonly engine: SqlEngine; readonly kind: ProveStatementJournal['kind'] } & {
  readonly close: (signal: AbortSignal) => Promise<ForkStatementRead>
}

/** The read of a log whose engine command failed: unread, like any log the host cannot read. Every other fault is thrown. */
function unreadLogOf(error: unknown, signal: AbortSignal): ForkStatementRead {
  if (signal.aborted || !(error instanceof EngineArgvExitError)) throw error
  console.warn(`[coding-prove] statement journal unread: engine exit ${error.exitCode}`)
  return { kind: 'unattested', reason: 'journal_engine_failed' }
}

async function openJournal(j: ProveStatementJournal, signal: AbortSignal): Promise<OpenJournal> {
  const engine = engineOf(j)
  switch (j.kind) {
    case 'cloned_server': {
      const bracket = await openForkStatementBracket(j.run, j.source, signal).catch(error => {
        const unread = unreadLogOf(error, signal)
        return { close: async () => unread }
      })
      const close: OpenJournal['close'] = s => bracket.close(s).catch(e => unreadLogOf(e, s))
      return { engine, kind: j.kind, close }
    }
    case 'wire_tap':
    case 'host_sensor': {
      const bracket = j.kind === 'wire_tap' ? j.log.open() : await j.log.open(signal)
      // `close` drains the tap / sensor streams first: the probe's response can land before its statement is decoded.
      return { engine, kind: j.kind, close: s => bracket.close(s) }
    }
    default:
      return assertNever(j, 'ProveStatementJournal')
  }
}

type JournalRead = {
  readonly engine: SqlEngine
  readonly kind: ProveStatementJournal['kind']
  readonly read: ForkStatementRead
}
type StandingRead = { readonly engine: SqlEngine } & (
  | { readonly kind: 'complete'; readonly statements: readonly ForkStatement[] }
  | { readonly kind: 'unread'; readonly cause: string }
)

/**
 * The journal read of one engine that stands: the cloned server's own log, else (its read `unattested`: a superuser
 * session) the same engine's wire tap; a `truncated` read of either, or no attested read, leaves the engine unread.
 */
function standingRead(engine: SqlEngine, ofEngine: readonly JournalRead[]): StandingRead {
  for (const r of ofEngine)
    if (r.read.kind === 'truncated')
      return { engine, kind: 'unread', cause: `${engine}_${r.kind}:${r.read.cause}` }
  const complete = (k: ProveStatementJournal['kind']) =>
    ofEngine.find(r => r.kind === k && r.read.kind === 'complete')?.read
  const read = complete('cloned_server') ?? complete('wire_tap') ?? complete('host_sensor')
  if (read?.kind === 'complete') return { engine, kind: 'complete', statements: read.statements }
  // A `positive_only` read cannot say what is missing from it, so it never stands for the engine's whole journal.
  const [reason = 'no_journal'] = ofEngine.flatMap(({ read: r }) =>
    r.kind === 'unattested' || r.kind === 'positive_only' ? [r.reason] : [],
  )
  return { engine, kind: 'unread', cause: `${engine}_unattested:${reason}` }
}

/** The standing read of every engine a bracket read, each judged on its own journals. */
const standingReadsOf = (reads: readonly JournalRead[]): readonly StandingRead[] =>
  [...new Set(reads.map(r => r.engine))].map(engine =>
    standingRead(
      engine,
      reads.filter(r => r.engine === engine),
    ),
  )

/**
 * The reads of one bracket as the round's journal: every whole statement in journal order, then one `truncated` entry
 * per unread engine. The kernel credits a whole breakout before it reaches an unread entry, and rejects on one otherwise.
 */
function journalOf(
  state: RoundState,
  standing: readonly StandingRead[],
): StatementProbeRecord['journal'] {
  const unread = standing.filter(r => r.kind === 'unread')
  if (unread.length === standing.length)
    return { kind: 'truncated', cause: unread.map(r => r.cause).join(',') }
  const statements: ReadStatement[] = []
  const stamp = (engine: SqlEngine, text: ReadStatement['text']) =>
    statements.push({ engine, hostOrder: nextHostTick(state), text })
  for (const r of standing)
    if (r.kind === 'complete')
      for (const { sql } of r.statements) stamp(r.engine, { kind: 'whole', sql })
  for (const r of unread) stamp(r.engine, { kind: 'truncated' })
  return { kind: 'complete', statements }
}

/**
 * Counted when a round whose arms could carry the statement probe sent none because no DB statement journal is attached:
 * the six-arm windows alone judged it, so its refutation says nothing of a statement-only containment.
 */
export const STATEMENT_PROBE_UNJOURNALED_COUNTER =
  'coding_prove.query_diff.statement_probe_unjournaled'

/** The slot a round's statement probes re-mint, and the canary styles worth sending there, best first. */
export interface StatementProbePlan {
  readonly kind: 'planned'
  readonly styles: readonly StatementProbeStyle[]
  readonly baseValue: string
  readonly mintKind: RoundLedgerMintKind
  /** Re-send the false arm with the whole slot replaced by `handle`. */
  readonly send: (handle: string) => Promise<RecordedRoundExchange>
  readonly journals: readonly ProveStatementJournal[]
}

/** The canary styles for a slot framed as `style`; an unquoted one only where the base is itself an unquoted scalar. */
function probeStylesOf(style: BooleanPairStyle, baseValue: string): readonly StatementProbeStyle[] {
  const unquotable =
    baseValue === '' ||
    (baseValue === baseValue.trim() && booleanPairBaseValueRejection(baseValue, 'numeric') === null)
  const unquoted: readonly StatementProbeStyle[] = unquotable ? ['unquoted'] : []
  switch (style) {
    case 'numeric':
      return [...unquoted, 'single_quote']
    case 'single_quote':
      return ['single_quote', ...unquoted]
    case 'double_quote':
      return ['double_quote', 'single_quote']
    default:
      return assertNever(style, 'BooleanPairStyle')
  }
}

/** The frame a script wrote its comparison in: the first SQL quote between the base value and the first operand. */
function framingOf(armText: string, baseValue: string, aHandle: string): BooleanPairStyle {
  const from = armText.startsWith(baseValue) ? baseValue.length : 0
  for (const ch of armText.slice(from, armText.indexOf(aHandle))) {
    if (ch === "'") return 'single_quote'
    if (ch === '"') return 'double_quote'
  }
  return 'numeric'
}

type Replay = (
  src: RecordedRoundExchange,
  swaps: readonly (readonly [string, string])[],
) => Promise<RecordedRoundExchange>
type ProbeSlot = Pick<StatementProbePlan, 'styles' | 'baseValue' | 'mintKind' | 'send'>
export interface SettledArms {
  readonly baselineEx: RecordedRoundExchange
  readonly trueEx: RecordedRoundExchange
  readonly falseEx: RecordedRoundExchange
}

/** The slot the settled arms carry their host mint in, or why no probe can be re-minted there. */
function probeSlotOf(
  state: RoundState,
  { baselineEx, trueEx, falseEx }: SettledArms,
  replay: Replay,
): ProbeSlot | { readonly unprobeable: string } {
  const carries = (e: RecordedRoundExchange, h: string): boolean => e.usedHandles.includes(h)
  const pair = state.booleanPairs.findLast(
    bp => carries(trueEx, bp.trueHandle) && carries(falseEx, bp.falseHandle),
  )
  if (pair !== undefined) {
    const { baseValue, style } = pair.pair
    return {
      styles: probeStylesOf(style, baseValue),
      baseValue,
      mintKind: 'booleanFalse',
      send: handle => replay(falseEx, [[pair.falseHandle, handle]]),
    }
  }
  const ops = state.booleanOperands.findLast(
    r => carries(falseEx, r.aHandle) && carries(falseEx, r.bUnequalHandle),
  )
  if (ops === undefined) return { unprobeable: 'false_arm_not_host_minted' }
  const slot = operandSlotOf(ops, falseEx, baselineEx)
  if (slot === null) return { unprobeable: 'operand_slot_unlocated' }
  const { baseValue, armText } = slot
  if (booleanBaseClauseRejection(baseValue) !== null)
    return { unprobeable: 'operand_base_not_scalar' }
  return {
    styles: probeStylesOf(framingOf(armText, baseValue, ops.aHandle), baseValue),
    baseValue,
    mintKind: 'booleanOperandUnequal',
    send: handle => replay(slot.withHandle(handle), []),
  }
}

/**
 * The round's statement probes (module doc), or why none is sent: the settled arms carry no re-mintable host slot, or no
 * journal is attached to the round's universe ({@link STATEMENT_PROBE_UNJOURNALED_COUNTER}).
 */
export function planStatementProbe(
  core: ProveHostCore,
  state: RoundState,
  arms: SettledArms,
  replay: Replay,
): StatementProbePlan | { readonly kind: 'not_probed'; readonly reason: string } {
  const slot = probeSlotOf(state, arms, replay)
  if ('unprobeable' in slot) return { kind: 'not_probed', reason: slot.unprobeable }
  const port = roundStatementJournalOf(state.fork, core.statementJournal)
  const journals = port.kind === 'bound' ? port.journals() : []
  if (journals.length > 0) return { kind: 'planned', ...slot, journals }
  const reason = port.kind === 'bound' ? 'no_statement_journal_attached' : port.reason
  core.onCounter?.(STATEMENT_PROBE_UNJOURNALED_COUNTER)
  core.onCounter?.(`coding_prove.sensors.statement_journal.absent.${reason}`)
  return { kind: 'not_probed', reason }
}

/** Send one statement probe of `plan` in `style`. A replay transport failure throws, like `replayExchange`. */
export async function sendStatementProbe(
  core: ProveHostCore,
  state: RoundState,
  plan: StatementProbePlan,
  style: StatementProbeStyle,
): Promise<StatementProbeRecord> {
  const signal = effectiveRoundSignal(state.signal)
  const v = mintBreakoutCanaryValue(style, plan.baseValue === '')
  const plaintext = `${plan.baseValue}${v.value}`
  const handle = mintHandle(plaintext)
  state.mints.set(handle, { handle, kind: plan.mintKind, plaintext })
  const canary: HostBreakoutCanary = { ...v, mintedOrder: nextHostTick(state) }
  const opened = await Promise.all(plan.journals.map(j => openJournal(j, signal)))
  const openOrder = nextHostTick(state)
  const probe = await plan.send(handle)
  core.onCounter?.('coding_prove.query_diff.statement_probe_sent')
  const reads = await Promise.all(
    opened.map(async (o): Promise<JournalRead> => ({
      engine: o.engine,
      kind: o.kind,
      read: await o.close(signal),
    })),
  )
  const standing = standingReadsOf(reads)
  for (const r of standing)
    if (r.kind === 'unread')
      countDegradedSensor(core.onCounter, {
        ...{ sensor: 'statement_journal', plane: 'db_server_journal' },
        reason: r.cause.replaceAll(':', '_'),
      })
  const journal = journalOf(state, standing)
  const sensed = journal.kind === 'truncated' ? 'unavailable' : 'read'
  core.onCounter?.(`coding_prove.sensors.statement_journal.${sensed}`)
  const closeOrder = nextHostTick(state)
  return { probe, canary, bracket: { openOrder, closeOrder }, journal }
}

function clientStatementOf(engine: SqlEngine): SqlStatementSource {
  switch (engine) {
    case 'postgres':
      return { engine, log: 'csvlog', location: 'client_statement' }
    case 'mysql':
      return { engine, log: 'general_log', location: 'client_statement' }
    case 'sqlite':
      return { engine, log: 'prepare_uprobe', location: 'client_statement' }
    default:
      return assertNever(engine, 'SqlEngine')
  }
}

/**
 * The record's statements as the kernel's journal on the round epoch. Every standing journal is a client-statement
 * site: the cloned-server parser keeps only the server's own statement-logger / `ERROR`-row `query` records (a
 * function's `RAISE`, a nested query and a location-less row never become statements), and a tap statement is a
 * client `Query` / `Parse` / `COM_QUERY` / `COM_STMT_PREPARE` frame, and a sensor statement is the text a caller handed to
 * SQLite's prepare entry.
 */
export function containmentJournalOf(
  record: StatementProbeRecord,
  orderEpochId: OrderEpochId,
): SqlStatementJournal {
  const j = record.journal
  if (j.kind === 'truncated') return { kind: 'truncated' }
  const entries = j.statements.map((s): SqlStatementEntry => ({
    orderEpochId,
    hostOrder: s.hostOrder,
    source: clientStatementOf(s.engine),
    text: s.text,
  }))
  return { kind: 'complete', orderEpochId, entries }
}

/** The probe's own send / completion stamps lie inside the bracket (else the round never seals a containment span). */
export function probeInsideBracket(state: RoundState, record: StatementProbeRecord): boolean {
  const { sentOrder, doneOrder } = roundHostOrder(state, record.probe.exchangeId)
  return (
    sentOrder !== null &&
    doneOrder !== null &&
    record.bracket.openOrder < sentOrder &&
    doneOrder < record.bracket.closeOrder
  )
}
