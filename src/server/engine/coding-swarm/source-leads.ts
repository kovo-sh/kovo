/**
 * Coding-swarm source leads -> the host's durable run board (`kernel.postSourceLead`) at emission time. Workers
 * hand off leads via `kovo-board lead` and their final text reply; both otherwise live only in the in-memory
 * `SwarmBoard` / worker summary, which `pool.dispose()` / `board.dispose()` clear at run shutdown.
 *
 *   - `board_lead`  -> each model-authored lead the worker appends to the run's one board, inside the append itself
 *                      (`SwarmBoard.observeOwnLeads`). A `kovo-board attach` names the unrouted lead whose stored row takes the route.
 *   - `refused_write` -> the host's note of that worker's refused shared-explore write, on the same append: durable before
 *                      anyone can acquit it or its worker can exit, and never read as the worker's own claim.
 *   - `final_reply` -> a child session's text-only final reply, persisted before its session ends (the Root's
 *                      replies never end its session, so it has none).
 *   - `wire_fact`   -> a host-authored lead (`workerId: 'host'`) for one bound wire anomaly of the run's route ledger
 *                      (`RunSurfaceAdapterOptions.onAnomaly` -> `postWireFactLead`), anchored to its exact origin and route.
 *
 * It also hands the lead verbs their run facts (`BoardLeadHost`): the checkout, the host-written route ledger rows, and
 * the durable `coding_swarm.board.lead_acquitted` run event, which outlives `board.dispose()`.
 */
import { join } from 'node:path'
import { CANONICAL_UNIVERSE, egressUniverseOf } from '../../core/ids/exchange-universe.ts'
import type { RuntimeSourceLead } from '../../core/ports/kovo-scan-runtime.ts'
import { redact } from '../../redact.ts'
import {
  leadWireAnswerOf,
  type BoardLeadHost,
  type LeadAcquittal,
  type LeadWireRead,
  type LeadWireRow,
  type LeadWireUniverse,
} from './board-lead-lifecycle.ts'
import type { MinimalSwarmRuntime, MinimalWorkerOptions } from './worker-loop.ts'
import { ROOT_ONLY_LEAD_AREA, UNANCHORED_LEAD, type SwarmBoard } from './swarm-board.ts'
import { toCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { ROUTE_LEDGER_FILE } from './seam-surface-adapter.ts'
import { renderWireAnomaly, type WireAnomaly } from './seam-surface-anomaly.ts'
import type { SwarmSessionRole } from './root-session.ts'
import type { CodingSwarmToolOutput } from './tool-surface.ts'
import { assertNever } from './seam-contracts.ts'
import { runKovoBoardCommand } from './kovo-board-command.ts'
import type { RunSharedPlane } from './run-artifacts.ts'
import type { SourceRouteSink } from './source-route-sink.ts'
import { isMissingFile, readFrom } from './wire-index-tail.ts'

/** The run event one acquittal persists as (`detail`: a {@link LeadAcquittal} with its text redacted). */
const LEAD_ACQUITTED_EVENT = 'coding_swarm.board.lead_acquitted'

/** A ledger line's `fork` (`exchangeUniverseIdOf`); anything but an id attests no universe. */
function universeOf(fork: unknown): LeadWireUniverse {
  if (typeof fork !== 'string' || fork === '') return { kind: 'unattested' }
  return egressUniverseOf(fork === CANONICAL_UNIVERSE ? null : { forkId: fork })
}

/** One `route-ledger.jsonl` line; `null` for a malformed row, one naming no origin included (it is no evidence on any route). */
function wireRowOf(line: string, onUnparsable: () => void): LeadWireRow | null {
  let r: Readonly<Record<string, unknown>>
  try {
    r = JSON.parse(line) as Readonly<Record<string, unknown>>
  } catch {
    onUnparsable()
    return null
  }
  const { workerId, roundId, method, pathTemplate, opId, persona, status } = r
  const origin = typeof r.origin === 'string' ? toCanonicalOrigin(r.origin) : null
  if (origin === null || typeof workerId !== 'string' || typeof roundId !== 'string') return null
  if (typeof persona !== 'string' || typeof status !== 'number') return null
  if (typeof pathTemplate !== 'string' || !pathTemplate.startsWith('/')) return null
  const op = typeof opId === 'string' ? opId : `${String(method)} ${pathTemplate}`
  const answer = leadWireAnswerOf(status)
  return { workerId, roundId, origin, op, persona, universe: universeOf(r['fork']), answer }
}

/** The host-written route ledger rows past byte `cursor` (no file yet: no round has run). */
export function readLedgerRows(
  planeDir: string,
  cursor: number,
  onUnparsable: () => void,
): LeadWireRead {
  let bytes: Buffer
  try {
    bytes = readFrom(join(planeDir, ROUTE_LEDGER_FILE), cursor)
  } catch (err) {
    if (isMissingFile(err)) return { rows: [], cursor }
    throw err
  }
  const rows = bytes
    .toString('utf8')
    .split('\n')
    .flatMap(line => (line === '' ? [] : (wireRowOf(line, onUnparsable) ?? [])))
  return { rows, cursor: cursor + bytes.length }
}

function redactedAcquittal(a: LeadAcquittal): LeadAcquittal {
  const { basis } = a
  return basis.kind === 'source'
    ? { ...a, basis: { ...basis, steelman: redact(basis.steelman) } }
    : { ...a, basis: { ...basis, summary: redact(basis.summary) } }
}

export interface SourceLeadEmitterOptions {
  /** The session's run-shared plane (`WorkerScratch.shared`): its route ledger is the lead host's wire. */
  readonly plane: RunSharedPlane
  readonly rt: MinimalSwarmRuntime
  readonly board: SwarmBoard
  readonly workerId: string
  readonly area: string
  readonly role: SwarmSessionRole
  /** The run ledger's source-route sink (`kovo-board route`, `lead --at`, `fact --prelude`). */
  readonly ledger: { readonly sourceRoutes: SourceRouteSink }
}

/** What one emission adds to its session's identity. */
type EmittedLead<L = RuntimeSourceLead> = L extends RuntimeSourceLead
  ? Omit<L, 'workerId' | 'mode' | 'area'>
  : never

/** One worker session's source-lead emitter (`board.dispose()` drops its lead observer). */
export class SourceLeadEmitter {
  private readonly o: SourceLeadEmitterOptions
  private lastReply = ''
  private readonly leadHost: BoardLeadHost

  constructor(o: SourceLeadEmitterOptions) {
    this.o = o
    const { board, workerId } = o
    board.observeOwnLeads(workerId, (lead, attachedFrom) => {
      const { seq: boardSeq, targetArea, route, routePath, oracle, authorship } = lead
      const facts = { targetArea, route, routePath, oracle, text: board.uncutTextOf(lead) }
      switch (authorship.kind) {
        case 'model_authored':
          return this.emit({ ...facts, source: 'board_lead', boardSeq, attachedFrom })
        case 'host_refused_write':
          return this.emit({ ...facts, source: 'refused_write' })
        case 'host_wire_anomaly':
          return this.emit({ ...facts, source: 'wire_fact' })
        default:
          return assertNever(authorship, 'LeadAuthorship')
      }
    })
    this.leadHost = {
      repoRoot: () => o.rt.repo?.rootDir ?? null,
      readWire: cursor =>
        readLedgerRows(o.plane.hostDir, cursor, () =>
          o.rt.telemetry.recordCounter('coding_swarm.board.route_ledger_row_unparsable'),
        ),
      recordAcquittal: a =>
        o.rt.telemetry.recordEvent(
          LEAD_ACQUITTED_EVENT,
          `Lead #${a.seq} acquitted on ${a.basis.kind} evidence`,
          { ...redactedAcquittal(a) },
        ),
    }
  }

  /** One `kovo-board` command on the run's board; each lead it posts persists as it is appended. */
  runBoardCommand(argv: readonly string[], stdin: string | undefined): CodingSwarmToolOutput {
    const { board, workerId, ledger } = this.o
    const { sourceRoutes } = ledger
    return runKovoBoardCommand(board, workerId, argv, stdin, sourceRoutes, this.leadHost)
  }

  /** A child's text-only reply (possibly its session's last word); a blank or repeated reply carries no new lead. */
  finalReply(text: string): void {
    if (this.o.role.kind === 'root' || !text.trim() || text === this.lastReply) return
    this.lastReply = text
    const { route, oracle } = UNANCHORED_LEAD
    this.emit({ source: 'final_reply', targetArea: null, route, routePath: null, oracle, text })
  }

  private emit(post: EmittedLead): void {
    const { rt, workerId, area, role } = this.o
    // Raw worker text: the persistence binding (`bindSwarmLeadPersistence`) redacts it, then encodes it as inert text.
    const mode = role.kind === 'root' ? 'root' : 'child'
    rt.kernel.postSourceLead({ workerId, mode, area, ...post })
  }
}

/** Who posts a wire-fact lead and where: the host id and the area its lead targets (the Root's whole-target area). */
export interface WireFactLeadSink {
  readonly rt: Pick<MinimalSwarmRuntime, 'kernel'>
  readonly board: SwarmBoard
  readonly workerId: string
  readonly area: string
  /** Names the handler file of a source-registered route. */
  readonly sources: Pick<SourceRouteSink, 'areaOfRoute'>
}

/**
 * One bound wire anomaly -> a host-authored board lead (anchored to its exact route, so only a confirmation of that
 * operation settles it) plus its durable `wire_fact` source lead. The ledger hands each anomaly over exactly once. A
 * browser `unexplored_template` is a coverage fact, not a wire differential: only the Root reads it, and dispatches it.
 * A route whose handler file is registered (`kovo-board route`) reaches only the workers on that code, never all of them.
 */
export function postWireFactLead(sink: WireFactLeadSink, a: WireAnomaly): void {
  const { rt, board, workerId, area, sources } = sink
  const text = renderWireAnomaly(a)
  const { origin, target } = a.servedBy
  const anchor = { origin, route: a.route, oracle: null }
  // The checkout registers the target's handlers only.
  const handler = target ? sources.areaOfRoute(a.route) : null
  const targetArea = a.kind === 'unexplored_template' ? ROOT_ONLY_LEAD_AREA : (handler ?? area)
  const post = board.postLead(workerId, targetArea, text, { kind: 'host_wire_anomaly' }, anchor)
  if (post.kind === 'duplicate') return
  // Same synchronous step as the post: the dispatch wake is a microtask, so it never sees this lead queued for a prover.
  board.leads.bindWireFact(post.event.seq, a.kind)
  rt.kernel.postSourceLead({
    workerId,
    mode: 'host',
    area,
    targetArea,
    // A durable lead names a route of the target; an operation elsewhere names its origin in the text.
    route: target ? a.route : null,
    oracle: null,
    routePath: null,
    text,
    source: 'wire_fact',
  })
}
