/**
 * Coding-swarm source leads -> the host's durable run board (`kernel.postSourceLead`) at emission time. Workers
 * hand off leads via `kovo-board lead` and their final text reply; both otherwise live only in the in-memory
 * `SwarmBoard` / worker summary, which `pool.dispose()` / `board.dispose()` clear at run shutdown.
 *
 *   - `board_lead`  -> each model-authored lead the worker appends to the run's one board, inside the append itself
 *                      (`SwarmBoard.observeOwnLeads`). A `kovo-board attach` names the unrouted lead whose stored row takes the route.
 *   - `refused_write` -> a host-authored note of a refused shared-explore write, never read as the worker's own claim.
 *                      Refusals live in `RefusedWriteFrontier` alone now, so no production path posts one.
 *   - `final_reply` -> a child session's text-only final reply, persisted before its session ends (the Root's
 *                      replies never end its session, so it has none).
 *
 * It also hands the lead verbs their run facts (`BoardLeadHost`): the checkout, the host-written route ledger rows, and
 * the durable `coding_swarm.board.lead_acquitted` run event, which outlives `board.dispose()`.
 */
import { join } from 'node:path'
import { CANONICAL_UNIVERSE, egressUniverseOf } from '../../core/ids/exchange-universe.ts'
import type { RuntimeSourceLead } from '../../core/ports/kovo-scan-runtime.ts'
import {
  parseVariantOperationKey,
  splitLeadOperationKey,
} from '../../core/url/lead-operation-key.ts'
import { hiddenText } from '../../core/redact/hidden-text.ts'
import { redact } from '../../redact.ts'
import {
  type BoardLeadHost,
  type LeadAcquittal,
  type LeadWireRead,
} from './board-lead-lifecycle.ts'
import {
  leadWireAnswerOf,
  sentPathOf,
  type LeadWireRow,
  type LeadWireUniverse,
} from './lead-wire-answer.ts'
import type { MinimalSwarmRuntime, MinimalWorkerOptions } from './worker-loop.ts'
import type { SwarmBoard } from './swarm-board.ts'
import { toCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { ROUTE_LEDGER_FILE } from './seam-surface-adapter.ts'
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

/** Whether a ledger line's `graphqlErrors` (`GraphqlErrorReading`) says no field was served. */
const isGraphqlRefused = (errors: unknown): boolean =>
  typeof errors === 'object' && errors !== null && 'kind' in errors && errors.kind === 'refused'

/** A ledger line's `attestedOwners`; anything but a list of persona ids names none. */
const ownersOf = (owners: unknown): readonly string[] =>
  Array.isArray(owners) ? owners.filter(o => typeof o === 'string') : []

/** One `route-ledger.jsonl` line; `null` for a malformed row, one naming no origin included (it is no evidence on any route). */
function wireRowOf(line: string, onUnparsable: () => void): LeadWireRow | null {
  let r: Readonly<Record<string, unknown>>
  try {
    r = JSON.parse(line) as Readonly<Record<string, unknown>>
  } catch {
    onUnparsable()
    return null
  }
  const { workerId, roundId, method, pathTemplate, opId, surfacePath, persona, status } = r
  const { wireRoute } = r
  const origin = typeof r.origin === 'string' ? toCanonicalOrigin(r.origin) : null
  if (origin === null || typeof workerId !== 'string' || typeof roundId !== 'string') return null
  if (typeof persona !== 'string' || typeof status !== 'number') return null
  if (typeof pathTemplate !== 'string' || !pathTemplate.startsWith('/')) return null
  const named = typeof opId === 'string' ? opId : `${String(method)} ${pathTemplate}`
  // `opId` leaves out the query a page script picks its handler by; the hop's surface path spells it.
  const spelled =
    typeof surfacePath === 'string'
      ? `${splitLeadOperationKey(named).method} ${surfacePath}`
      : named
  const op = parseVariantOperationKey(spelled) ?? named
  const answer = leadWireAnswerOf(status, isGraphqlRefused(r['graphqlErrors']))
  const universe = universeOf(r['fork'])
  return {
    workerId,
    roundId,
    origin,
    op,
    path: typeof wireRoute === 'string' ? sentPathOf(wireRoute) : null,
    persona,
    universe,
    answer,
    attestedOwners: ownersOf(r['attestedOwners']),
  }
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
  return { ...a, basis: { ...basis, summary: redact(basis.summary) } }
}

export interface SourceLeadEmitterOptions {
  /** The session's run-shared plane (`WorkerScratch.shared`): its route ledger is the lead host's wire. */
  readonly plane: RunSharedPlane
  readonly rt: MinimalSwarmRuntime
  readonly board: SwarmBoard
  readonly workerId: string
  readonly area: string
  readonly role: SwarmSessionRole
  /** The run ledger's source-route sink (`kovo-board route`, `lead --at`). */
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
  /** The host-written route ledger past a cursor: the lead verbs' wire, and the turn boundary's. */
  readonly readWire: BoardLeadHost['readWire']

  constructor(o: SourceLeadEmitterOptions) {
    this.o = o
    const { board, workerId } = o
    board.observeOwnLeads(workerId, (lead, attachedFrom) => {
      const { seq: boardSeq, targetArea, origin, route, routePath, oracle, authorship } = lead
      const facts = { targetArea, origin, route, routePath, oracle, text: lead.text }
      switch (authorship.kind) {
        case 'model_authored':
          return this.emit({ ...facts, source: 'board_lead', boardSeq, attachedFrom })
        case 'host_refused_write':
          return this.emit({ ...facts, source: 'refused_write' })
        default:
          return assertNever(authorship, 'LeadAuthorship')
      }
    })
    this.readWire = cursor =>
      readLedgerRows(o.plane.hostDir, cursor, () =>
        o.rt.telemetry.recordCounter('coding_swarm.board.route_ledger_row_unparsable'),
      )
    this.leadHost = {
      readWire: this.readWire,
      recordAcquittal: a =>
        o.rt.telemetry.recordEvent(
          LEAD_ACQUITTED_EVENT,
          hiddenText`Lead #${a.seq} acquitted on ${a.basis.kind} evidence`,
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
    this.emit({
      source: 'final_reply',
      targetArea: null,
      ...{ origin: null, route: null, oracle: null },
      routePath: null,
      text,
    })
  }

  private emit(post: EmittedLead): void {
    const { rt, workerId, area, role } = this.o
    // Raw worker text: the persistence binding (`bindSwarmLeadPersistence`) redacts it, then encodes it as inert text.
    const mode = role.kind === 'root' ? 'root' : 'child'
    rt.kernel.postSourceLead({ workerId, mode, area, ...post })
  }
}
