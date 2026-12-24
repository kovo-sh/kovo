/**
 * Council 2 M2 (Seam Edge `E3`, `layer: verify`): the 1-request SQL Token-Containment statement probe a
 * `query_differential` round runs before any six-arm window. The host mints ONE breakout canary `V` (two 16-character
 * CSPRNG base62 runs around the host's own `'||'`: >= 190 bits, the one placed SQL quote at offset 16), brackets every
 * statement journal the run attached, replays the settled false arm ONCE with its `booleanPair` slot re-minted as
 * `baseValue + V`, and reads back what the database servers attest they executed. The untouched kernel
 * (`settleQueryDifferentialRound` -> `sql-containment.ts`) judges the sealed round; this module never decides.
 *
 * Journals (`ProveStatementJournalPort`, one per attached DB server):
 *   - `cloned_server`: the server's own log (`lab-fork-statement-journal.ts`: Postgres `csvlog` simple / prepared
 *     `execute` / rejected `ERROR` rows, MySQL / MariaDB `general_log`), read cursored around the probe (a bound
 *     value rides `detail`, never the statement text, so a parameterized clean twin never shows `V` raw);
 *   - `wire_tap`: the `kovo-db-tap` statement log of the same engine (`lab-tap-statement-log.ts`): MySQL / MariaDB, and
 *     the stand-in of a cloned Postgres journal that reads `unattested` (a superuser app role may silence its log).
 * Fail closed: an engine with no readable journal, a `truncated` read, or an `unattested` read with no wire-tap
 * stand-in makes the round's journal `truncated` (the kernel rejects `sensor_envelope_truncated`).
 *
 * Host order: every stamp rides the round's ONE host order counter (`prove-host-order.ts`). The bracket opens on a
 * tick strictly after the mint and before the probe is sent; the host stamps each statement it reads back, in journal
 * order, after the probe completed, and closes the bracket on a final tick. The probe's span given to the kernel is the
 * whole bracket `[open, close]`, which contains the probe's own send / completion: the kernel's cross-talk check over
 * every other exchange the round's host dispatched then covers the widened window (stricter, never looser), and every
 * statement it credits was read inside it.
 */
import { randomInt } from 'node:crypto'
import type { OrderEpochId } from '../../core/ports/kernel-host-ports.ts'
import type {
  SqlBreakoutCanary,
  SqlStatementEntry,
  SqlStatementJournal,
} from '../../kernel/causal/effects/sql-containment.ts'
import type {
  ForkStatement,
  ForkStatementRead,
  ForkStatementSource,
} from '../../runtime/lab/lab-fork-statement-journal.ts'
import { readForkStatements } from '../../runtime/lab/lab-fork-statement-journal.ts'
import type {
  LabTapStatementLog,
  TapStatementEngine,
} from '../../runtime/lab/lab-tap-statement-log.ts'
import { assertNever } from '../../run-status.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { mintHandle } from './prove-host-mints-nonauthz.ts'
import { nextHostTick, roundHostOrder } from './prove-host-order.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundState } from './prove-round-state.ts'

/** One statement journal a run attached to a database server. */
export type ProveStatementJournal =
  | {
      readonly kind: 'cloned_server'
      readonly source: ForkStatementSource
      /** The admitted engine executor (`docker exec` boundary) the journal is read through. */
      readonly run: (argv: string[], signal: AbortSignal) => Promise<string>
    }
  | { readonly kind: 'wire_tap'; readonly log: LabTapStatementLog }

/**
 * The run's statement journals: `bound` (read lazily at probe time: a tap names its log once it starts), else
 * `unavailable` (no lab DB reachable): no statement probe is sent and the six-arm windows decide the round.
 */
export type ProveStatementJournalPort =
  | { readonly kind: 'bound'; readonly journals: () => readonly ProveStatementJournal[] }
  | { readonly kind: 'unavailable'; readonly reason: string }

/** The SQL dialect the kernel lexes a journal's statements in (MariaDB speaks MySQL's). */
type SqlEngine = TapStatementEngine

const engineOf = (j: ProveStatementJournal): SqlEngine => {
  switch (j.kind) {
    case 'cloned_server':
      return j.source.engine === 'postgres' ? 'postgres' : 'mysql'
    case 'wire_tap':
      return j.log.engine
    default:
      return assertNever(j, 'ProveStatementJournal')
  }
}

/** One statement the host read back inside the bracket, stamped on the round counter at read time. */
interface ReadStatement {
  readonly engine: SqlEngine
  readonly hostOrder: number
  readonly sql: string
}

/** What the host holds of one sent probe; the builder seals it onto the round's epoch (`containmentJournalOf`). */
export interface StatementProbeRecord {
  readonly probe: RecordedRoundExchange
  readonly canary: Extract<SqlBreakoutCanary, { readonly kind: 'host_minted' }>
  /** The bracket's open / close ticks: the probe's span the kernel judges. */
  readonly bracket: { readonly openOrder: number; readonly closeOrder: number }
  readonly journal:
    | { readonly kind: 'complete'; readonly statements: readonly ReadStatement[] }
    | { readonly kind: 'truncated'; readonly cause: string }
}

/** Why no probe was sent: the round then runs its six-arm windows unchanged. */
export type StatementProbeOutcome =
  | { readonly kind: 'probed'; readonly record: StatementProbeRecord }
  | { readonly kind: 'not_probed'; readonly reason: string }

const BASE62 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
/** Characters per CSPRNG run of the canary (two runs: 32 * log2(62) ~= 190.5 bits). */
const CANARY_RUN_CHARS = 16
/** The host's one placed SQL quote, closing and reopening the literal around a concatenation operator. */
const CANARY_JOINT = "'||'"
const CANARY_ENTROPY_BITS = Math.floor(2 * CANARY_RUN_CHARS * Math.log2(BASE62.length))

const base62Run = (): string =>
  Array.from({ length: CANARY_RUN_CHARS }, () => BASE62.charAt(randomInt(BASE62.length))).join('')

/** A fresh host breakout canary `V` (its value only; the mint order is stamped when the host commits it). */
export function mintBreakoutCanaryValue(): {
  readonly value: string
  readonly quoteOffset: number
} {
  return { value: `${base62Run()}${CANARY_JOINT}${base62Run()}`, quoteOffset: CANARY_RUN_CHARS }
}

/** One open bracket over one journal: `close` reads back what the server attested since it opened. */
type OpenJournal = { readonly engine: SqlEngine; readonly kind: ProveStatementJournal['kind'] } & {
  readonly close: (signal: AbortSignal) => Promise<ForkStatementRead>
}

async function openJournal(j: ProveStatementJournal, signal: AbortSignal): Promise<OpenJournal> {
  const engine = engineOf(j)
  switch (j.kind) {
    case 'cloned_server': {
      const before = await readForkStatements(j.run, j.source, 0, signal)
      if (before.kind === 'unattested') return { engine, kind: j.kind, close: async () => before }
      const since = before.cursor
      return { engine, kind: j.kind, close: s => readForkStatements(j.run, j.source, since, s) }
    }
    case 'wire_tap': {
      const bracket = j.log.open()
      // `close` drains the tap streams first: the probe's response can land before its statement is decoded.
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
type StandingReads =
  | {
      readonly kind: 'complete'
      readonly reads: readonly {
        readonly engine: SqlEngine
        readonly statements: readonly ForkStatement[]
      }[]
    }
  | { readonly kind: 'truncated'; readonly cause: string }

/**
 * Per engine, the journal read that stands: the cloned server's own log, else (its read `unattested`: a superuser
 * session) the same engine's wire tap; a `truncated` read of either, or no attested read, fails the round closed.
 */
function standingReads(reads: readonly JournalRead[]): StandingReads {
  const standing: { engine: SqlEngine; statements: readonly ForkStatement[] }[] = []
  for (const engine of new Set(reads.map(r => r.engine))) {
    const ofEngine = reads.filter(r => r.engine === engine)
    for (const r of ofEngine)
      if (r.read.kind === 'truncated')
        return { kind: 'truncated', cause: `${engine}_${r.kind}:${r.read.cause}` }
    const complete = (k: ProveStatementJournal['kind']) =>
      ofEngine.find(r => r.kind === k && r.read.kind === 'complete')?.read
    const read = complete('cloned_server') ?? complete('wire_tap')
    if (read === undefined || read.kind !== 'complete') {
      const why = ofEngine.find(r => r.read.kind === 'unattested')?.read
      const reason = why?.kind === 'unattested' ? why.reason : 'no_journal'
      return { kind: 'truncated', cause: `${engine}_unattested:${reason}` }
    }
    standing.push({ engine, statements: read.statements })
  }
  return { kind: 'complete', reads: standing }
}

/**
 * Counted when a round whose arms could carry the statement probe sent none because no DB statement journal is attached:
 * the six-arm windows alone judged it, so its refutation says nothing of a statement-only containment.
 */
export const STATEMENT_PROBE_UNJOURNALED_COUNTER =
  'coding_prove.query_diff.statement_probe_unjournaled'

/**
 * Send the round's one statement probe (module doc), or name why none was sent: the settled false arm carries no host
 * `booleanPair` record (its slot is the record's `baseValue + falseSuffix`), or no journal is attached
 * ({@link STATEMENT_PROBE_UNJOURNALED_COUNTER}). A replay transport failure throws, like `replayExchange`.
 */
export async function sendStatementProbe(
  core: ProveHostCore,
  state: RoundState,
  falseEx: RecordedRoundExchange,
  trueEx: RecordedRoundExchange,
  replay: (
    src: RecordedRoundExchange,
    swaps: readonly (readonly [string, string])[],
  ) => Promise<RecordedRoundExchange>,
): Promise<StatementProbeOutcome> {
  const rec = state.booleanPairs.findLast(
    bp =>
      trueEx.usedHandles.includes(bp.trueHandle) && falseEx.usedHandles.includes(bp.falseHandle),
  )
  if (rec === undefined) return { kind: 'not_probed', reason: 'false_arm_not_boolean_pair' }
  const unjournaled = (reason: string): StatementProbeOutcome => {
    core.onCounter?.(STATEMENT_PROBE_UNJOURNALED_COUNTER)
    return { kind: 'not_probed', reason }
  }
  const port = core.statementJournal
  if (port.kind === 'unavailable') return unjournaled(port.reason)
  const journals = port.journals()
  if (journals.length === 0) return unjournaled('no_statement_journal_attached')
  const signal = effectiveRoundSignal(state.signal)
  const v = mintBreakoutCanaryValue()
  const plaintext = `${rec.pair.baseValue}${v.value}`
  const handle = mintHandle(plaintext)
  // The probe's slot is the record's false slot re-minted (`baseValue + V`): a `booleanPair` ledger plaintext.
  state.mints.set(handle, { handle, kind: 'booleanFalse', plaintext })
  const mintedOrder = nextHostTick(state)
  const opened = await Promise.all(journals.map(j => openJournal(j, signal)))
  const openOrder = nextHostTick(state)
  const probe = await replay(falseEx, [[rec.falseHandle, handle]])
  core.onCounter?.('coding_prove.query_diff.statement_probe_sent')
  const reads = await Promise.all(
    opened.map(async (o): Promise<JournalRead> => ({
      engine: o.engine,
      kind: o.kind,
      read: await o.close(signal),
    })),
  )
  const canary = {
    kind: 'host_minted',
    value: v.value,
    quoteOffset: v.quoteOffset,
    entropyBits: CANARY_ENTROPY_BITS,
    mintedOrder,
  } as const
  const standing = standingReads(reads)
  if (standing.kind === 'truncated') {
    const closeOrder = nextHostTick(state)
    const journal = { kind: 'truncated', cause: standing.cause } as const
    return {
      kind: 'probed',
      record: { probe, canary, bracket: { openOrder, closeOrder }, journal },
    }
  }
  const statements: ReadStatement[] = []
  for (const { engine, statements: read } of standing.reads)
    for (const s of read) statements.push({ engine, hostOrder: nextHostTick(state), sql: s.sql })
  const closeOrder = nextHostTick(state)
  return {
    kind: 'probed',
    record: {
      probe,
      canary,
      bracket: { openOrder, closeOrder },
      journal: { kind: 'complete', statements },
    },
  }
}

/**
 * The record's statements as the kernel's journal on the round epoch. Every standing journal is a client-statement
 * site: the cloned-server parser keeps only the server's own statement-logger / `ERROR`-row `query` records (a
 * function's `RAISE`, a nested query and a location-less row never become statements), and a tap statement is a
 * client `Query` / `Parse` / `COM_QUERY` / `COM_STMT_PREPARE` frame.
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
    source:
      s.engine === 'postgres'
        ? { engine: 'postgres', log: 'csvlog', location: 'client_statement' }
        : { engine: 'mysql', log: 'general_log', location: 'client_statement' },
    text: { kind: 'whole', sql: s.sql },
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
