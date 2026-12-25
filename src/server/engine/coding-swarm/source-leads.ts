/**
 * Coding-swarm source leads -> the host's durable run board (`kernel.postSourceLead`) at emission time. Workers
 * hand off leads via `kovo-board lead` and their final text reply; both otherwise live only in the in-memory
 * `SwarmBoard` / worker summary, which `pool.dispose()` / `board.dispose()` clear at run shutdown.
 *
 *   - `board_lead`  -> the worker's OWN lead events read back from the run's one board after a successful
 *                      `kovo-board` command (incremental cursor: each lead persists at most once; argv never re-parsed).
 *   - `final_reply` -> a child session's text-only final reply, persisted before its session ends (the Root's
 *                      replies never end its session, so it has none).
 *   - `wire_fact`   -> a host-authored lead (`workerId: 'host'`) for one bound wire anomaly of the run's route ledger
 *                      (`RunSurfaceAdapterOptions.onAnomaly` -> `postWireFactLead`), anchored to its exact origin and route.
 *
 * It also hands the lead verbs their run facts (`BoardLeadHost`): the checkout, the host-written route ledger rows, and
 * the durable `coding_swarm.board.lead_acquitted` run event, which outlives `board.dispose()`.
 */
import { join } from 'node:path'
import { redact } from '../../redact.ts'
import type {
  BoardLeadHost,
  LeadAcquittal,
  LeadWireRead,
  LeadWireRow,
} from './board-lead-lifecycle.ts'
import type { MinimalSwarmRuntime, MinimalWorkerOptions } from './worker-loop.ts'
import {
  ROOT_ONLY_LEAD_AREA,
  UNANCHORED_LEAD,
  type LeadAnchor,
  type SwarmBoard,
} from './swarm-board.ts'
import { toCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { ROUTE_LEDGER_FILE } from './seam-surface-adapter.ts'
import { renderWireAnomaly, type WireAnomaly } from './seam-surface-anomaly.ts'
import type { SwarmSessionRole } from './root-session.ts'
import type { CodingSwarmToolOutput } from './tool-surface.ts'
import { runKovoBoardCommand } from './kovo-board-command.ts'
import type { RunSharedPlane } from './run-artifacts.ts'
import type { SourceRouteSink } from './source-route-sink.ts'
import { isMissingFile, readFrom } from './wire-index-tail.ts'

/** The run event one acquittal persists as (`detail`: a {@link LeadAcquittal} with its text redacted). */
export const LEAD_ACQUITTED_EVENT = 'coding_swarm.board.lead_acquitted'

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
  return { workerId, roundId, origin, op, persona, status }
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

/** One worker session's source-lead emitter (its board cursor is session-scoped; no per-run state outlives it). */
export class SourceLeadEmitter {
  private readonly o: SourceLeadEmitterOptions
  private cursor = 0
  private lastReply = ''
  private readonly leadHost: BoardLeadHost

  constructor(o: SourceLeadEmitterOptions) {
    this.o = o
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

  /** One `kovo-board` command on the run's board; a successful one persists the worker's new lead posts. */
  runBoardCommand(argv: readonly string[], stdin: string | undefined): CodingSwarmToolOutput {
    const { board, workerId, ledger } = this.o
    const { sourceRoutes } = ledger
    const out = runKovoBoardCommand(board, workerId, argv, stdin, sourceRoutes, this.leadHost)
    if (out.exitCode === 0) this.persistOwnLeads()
    return out
  }

  /**
   * Persist every lead this worker posted since the previous call, uncut (the board event is display-clipped). A
   * refused-write lead a sibling already ruled out is skipped (`BoardLeadLifecycle.awaitsStore`).
   */
  private persistOwnLeads(): void {
    const { board } = this.o
    const { cursor, events } = board.readDeltaSince(this.cursor)
    this.cursor = cursor
    for (const e of events) {
      if (e.kind !== 'note' || e.audience !== 'lead' || e.workerId !== this.o.workerId) continue
      if (!board.leads.awaitsStore(e.seq)) continue
      this.emit('board_lead', e.targetArea, e, e.routePath, board.uncutTextOf(e))
      board.leads.markStored(e.seq)
    }
  }

  /** A child's text-only reply (possibly its session's last word); a blank or repeated reply carries no new lead. */
  finalReply(text: string): void {
    if (this.o.role.kind === 'root' || !text.trim() || text === this.lastReply) return
    this.lastReply = text
    this.emit('final_reply', null, UNANCHORED_LEAD, null, text)
  }

  private emit(
    source: 'board_lead' | 'final_reply',
    targetArea: string | null,
    { route, oracle }: LeadAnchor,
    routePath: string | null,
    text: string,
  ): void {
    const { rt, workerId, area, role } = this.o
    // Raw worker text: the persistence binding (`bindSwarmLeadPersistence`) redacts it, then encodes it as inert text.
    rt.kernel.postSourceLead({
      workerId,
      mode: role.kind === 'root' ? 'root' : 'child',
      area,
      targetArea,
      route,
      routePath,
      oracle,
      text,
      source,
    })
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
  const post = board.postLead(workerId, targetArea, text, anchor)
  if (post.kind === 'duplicate') return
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
  board.leads.markStored(post.event.seq)
}
