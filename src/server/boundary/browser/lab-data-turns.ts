/**
 * The turns of the changes that pages make at the lab's Firestore while a scan runs (`boundary/egress/lab-firestore-turns.ts`). A page
 * calls it under Google's name and a proof under the address of the project, its data address, and both change the same data. So a
 * change of a page is, for the scan, the plain call `POST <data address>/documents:commit`:
 *
 *   asked    a page of the scan, what every write of a page is asked: the guard of its visit, the approval of the scan, the judge of
 *            the live target. Most of them go by paths, so they are asked of each changed document too: the address of a `commit` names
 *            none. It is one list for every write that leaves (`askBeforeWire` in `transport/broker-exchange-hop-custody.ts`). A `guarded`
 *            visit only reads. Its guard is not asked, as for a message on a WebSocket: a veto of it would end the visit
 *   waits    until no proof of another worker holds the address, as a write that the broker sends does
 *   counted  toward the rate of the scan at that address, and toward its budget of requests, as every write of a page is
 *   marked   as sent and without a record in the run's list of requests (`wire-tap-dispatch-span.ts`): a proof whose time it falls into
 *            reads it as a write of somebody else. It is no evidence, and nobody makes a record of a call that never left in this form.
 *            The round whose page it is hears of it as of a request without an answer
 *
 * A sign-in in the middle of a scan is marked the same way, and waits as long as only the clock asked for it. Once a request asks for it
 * too, a proof may be waiting for that very sign-in while it holds the address: such a change leaves at once, also one that waits
 * already, and its mark is what keeps every proof of that time from standing.
 *
 * A mark ends when its change has its answer, whoever is gone by then (`egress/lab-vendor-route.ts`), or when the run ends. The one limit,
 * a connection that the gate or the server breaks, is that of every write of a page (systemic-05bfd04083).
 */
import type { LabGateway } from '../../../domain.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { RequestAsks } from '../auth/persona-auth-types.ts'
import { brokerRoundIdOf } from '../../broker-session-isolation.ts'
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import { FIRESTORE_HOST } from '../egress/lab-firebase-service.ts'
import {
  OUTSIDE_SCAN,
  type AskedChange,
  type ChangeTurn,
  type ChangeTurns,
  type WhyNoTurn,
} from '../egress/lab-firestore-turns.ts'
import type { BrokerHttpRequest, Grant, RequestBroker } from '../transport/broker.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import type { SlotRefusal } from '../transport/broker-errors.ts'
import { isErr, ok, type Result } from '../../core/fx/result.ts'
import { isBrokerDenied } from '../transport/broker-denial.ts'
import type { PlainWrite } from '../transport/broker-exchange-hop-custody.ts'
import { egressRefusalReasonCode } from '../transport/live-egress-judge.ts'
import { type NoOriginTurn, OriginQuiesceError } from '../transport/origin-quiesce-barrier.ts'
import {
  isCustodyDenialCode,
  type CustodyDenialCode,
} from '../transport/persona-principal-vetoes.ts'
import type { NamedSecret } from '../../redact.ts'
import type { LiveUnansweredHop } from './scoped-browser-live-page-types.ts'
import {
  brokerLeaseOf,
  openBrowserHopDispatch,
  type BrowserHopDispatch,
} from './wire-tap-dispatch-span.ts'
import { wireGuardRefuses, type BrowserRequestGuard } from './wire-tap-request-guard.ts'
import type { BrowserQuiesceOf } from './wire-tap.ts'

/** One visit of a scan, as the changes of its pages need it. `persona`: none for a visitor's. */
export interface DataVisit {
  readonly broker: Pick<RequestBroker, 'admitPageWrite' | 'enterPageWrite' | 'untilRunEnds'>
  readonly grant: Grant
  readonly persona: string | undefined
  readonly runId: string | undefined
  readonly assignmentId: string | undefined
  readonly requestGuard: BrowserRequestGuard
  readonly quiesceOf: BrowserQuiesceOf
  readonly secrets: readonly NamedSecret[]
  /** Told of each change that is about to leave, as the plain call that it is. */
  readonly onLeaving: (change: LiveUnansweredHop) => void
}

/** Where a scan asks for the data that the app's pages have at the lab's Firestore; null when it has no address for it. */
function commitAt(gateway: LabGateway | undefined): URL | null {
  if (gateway === undefined || gateway.kind === 'none') return null
  const { origin, calledAs } = gateway
  if (calledAs.kind === 'itself' || calledAs.origin !== `https://${FIRESTORE_HOST}`) return null
  return new URL(`${origin}${calledAs.dataPath}:commit`)
}

/** The address of a document, by its path below `documents`. */
const documentAt = (commit: URL, path: readonly string[]): URL => {
  const documents = commit.href.slice(0, commit.href.lastIndexOf(':'))
  return new URL([documents, ...path.map(encodeURIComponent)].join('/'))
}

const refused = (why: WhyNoTurn): ChangeTurn => ({ kind: 'refused', why })

/** The plain writes that would change what `change` does, one for each document. A document that it writes and deletes has both. */
function plainWrites({ writes, documents }: AskedChange, commit: URL): PlainWrite[] {
  const deleted = writes.map(write => (write as { readonly delete?: unknown } | null)?.delete)
  return documents.map(path => {
    const url = documentAt(commit, path)
    // A new document without an id has only the path of its collection.
    if (path.length % 2 === 1) return { method: 'POST', url }
    const at = deleted.findIndex(name => documentIn(name) === path.join('/'))
    if (at !== -1) deleted[at] = null
    return { method: at === -1 ? 'PATCH' : 'DELETE', url }
  })
}

/** The path below `documents` in the full name of a document. */
const documentIn = (name: unknown): string | null =>
  typeof name === 'string' ? name.split('/').slice(5).join('/') : null

/** Why the data was not to be had: a test held it for as long as a write waits, or whoever it was for is gone. */
function whyNoData({ code }: NoOriginTurn): WhyNoTurn {
  switch (code) {
    case 'wait_timeout':
      return 'no_turn'
    case 'aborted':
    case 'barrier_disposed':
    case 'unknown_lease':
    case 'lease_revoked':
    case 'lease_released':
      return 'stopped'
    default:
      return assertNever(code, 'NoOriginTurn')
  }
}

/** Why the broker does not let a change begin. Whatever else is wrong there, the change is not allowed. */
function whyRefused(error: unknown, signal: AbortSignal): WhyNoTurn {
  if (signal.aborted) return 'over'
  // The hold of the proof whose page it is (`quiesceOf`).
  if (error instanceof OriginQuiesceError) return whyNoData(error.noTurn)
  if (error instanceof KillSwitchTrippedError) return 'stopped'
  if (!isBrokerDenied(error)) return 'not_allowed'
  const { reasonCode } = error
  if (reasonCode === egressRefusalReasonCode({ code: 'live_principal_write' }))
    return 'shared_account'
  return isCustodyDenialCode(reasonCode) ? whyShielded(reasonCode) : 'not_allowed'
}

/** Why the address takes no more requests for now: a test holds it, too many errors, or too many requests. */
function whyNoSlot(refusal: SlotRefusal): WhyNoTurn {
  const { kind } = refusal
  switch (kind) {
    case 'no_turn':
      return whyNoData(refusal)
    case 'circuit_open':
    case 'throttled':
      return 'no_room'
    default:
      return assertNever(kind, 'SlotRefusal')
  }
}

/** What the change would have done to the accounts of the scan. */
function whyShielded(code: CustodyDenialCode): WhyNoTurn {
  switch (code) {
    case 'own_principal_mutation':
      return 'own_account'
    case 'lane_isolation':
    case 'session_ending_shared_principal':
      return 'shared_account'
    case 'self_brick_quarantined':
    case 'shared_route_quarantined':
      return 'ended_session'
    case 'persona_degraded':
      return 'signed_out'
    default:
      return assertNever(code, 'CustodyDenialCode')
  }
}

/** The scan whose data changes, and until when a change of it may last. */
interface Marking {
  readonly broker: Pick<RequestBroker, 'untilRunEnds'>
  readonly grant: Pick<Grant, 'scopePolicy'>
  readonly runId: string | undefined
}

/** Marks a change at `commit` from the moment `enter` lets it begin until it is over. The end of the run cuts it. */
async function markedTurn(
  { broker, grant, runId }: Marking,
  commit: URL,
  signal: AbortSignal,
  cut: () => void,
  enter: (
    mark: Pick<BrowserHopDispatch, 'chargeUnrecorded'>,
  ) => Promise<Result<() => void, SlotRefusal>>,
): Promise<ChangeTurn> {
  const mark = openBrowserHopDispatch({
    ...{ grant, url: commit, method: 'POST', assetHydration: false },
    universe: { kind: 'canonical' },
  })
  try {
    const entered = await enter(mark)
    if (isErr(entered)) {
      mark.settle()
      return refused(signal.aborted ? 'over' : whyNoSlot(entered.error))
    }
    const leave = entered.value
    mark.onQuiesceAdmitted()
    const run = runId === undefined ? {} : { runId }
    const forget = broker.untilRunEnds(run, grant, cut)
    // The mark ends first: whoever waits for the address starts after it.
    return { kind: 'begun', over: () => (mark.settle(), leave(), forget()) }
  } catch (error) {
    mark.settle()
    return refused(whyRefused(error, signal))
  }
}

/** Whether the visit's own guard refuses a change at `commit`. */
async function visitRefuses(guard: BrowserRequestGuard, commit: URL): Promise<boolean> {
  switch (guard.kind) {
    case 'guarded':
      return true
    case 'unguarded':
    case 'admitted':
      return wireGuardRefuses(guard, { method: 'POST', url: commit.href })
    default:
      return assertNever(guard, 'BrowserRequestGuard')
  }
}

/** The turns of what the pages of one visit change. */
export const scanChangeTurns = (visit: DataVisit): ChangeTurns => ({
  begin: async (change, signal, cut) => {
    const { broker, grant, persona, runId, assignmentId, secrets } = visit
    const commit = commitAt(grant.labGateway)
    if (commit === null) return refused('no_address')
    if (await visitRefuses(visit.requestGuard, commit)) return refused('visit')
    const headers = { 'content-type': 'application/json' }
    const body = JSON.stringify({ writes: change.writes })
    return markedTurn(visit, commit, signal, cut, async mark => {
      const admitted = await visit.quiesceOf(commit.origin)
      const asked: BrokerHttpRequest = {
        ...{ origin: commit.origin, method: 'POST', pathAndQuery: commit.pathname, headers, body },
        ...(persona === undefined ? {} : { persona }),
        ...(runId === undefined ? {} : { runId }),
        ...(assignmentId === undefined ? {} : { assignmentId }),
        ...brokerLeaseOf(admitted),
        ...{ hopCustody: admitted.hopCustody, secrets, followRedirects: false },
        egress: {
          ...{ plane: 'page_http', load: 'subresource', roundId: brokerRoundIdOf(admitted.round) },
          // It leaves once, and not through the broker.
          admitRepeatedWrite: async () => undefined,
        },
      }
      const changes = plainWrites(change, commit)
      const { takesSlot } = await broker.admitPageWrite(asked, changes, grant, signal)
      const turn = await broker.enterPageWrite(asked, grant, signal)
      if (isErr(turn)) return turn
      const leave = turn.value
      try {
        const slot = await takesSlot()
        if (isErr(slot)) {
          leave()
          return slot
        }
        mark.chargeUnrecorded()
        visit.onLeaving({
          ...{ url: commit, method: 'POST', headers: asRawCallerHeaders(headers) },
          ...{ body: { kind: 'text', text: body }, resourceType: 'fetch' },
          ...{ persona: persona ?? null, sentAtMs: Date.now() },
        })
        return ok(leave)
      } catch (error) {
        leave()
        throw error
      }
    })
  },
})

/** The turns of what the page of a sign-in changes while the run goes on. */
export type RunSignInTurns = (requestAsks: RequestAsks) => ChangeTurns

export function runSignInTurns({
  broker,
  grant,
  runId,
}: {
  readonly broker: Pick<RequestBroker, 'enterPageWrite' | 'untilRunEnds'>
  readonly grant: Pick<Grant, 'scopePolicy' | 'labGateway'>
  readonly runId: string
}): RunSignInTurns {
  return requestAsks => ({
    begin: async (change, signal, cut) => {
      const commit = commitAt(grant.labGateway)
      // Nobody asks for this data by an address, so no proof about it stands anywhere.
      if (commit === null) return OUTSIDE_SCAN.begin(change, signal, cut)
      return markedTurn({ broker, grant, runId }, commit, signal, cut, async () => {
        const leavesAtOnce = (): boolean => requestAsks.aborted && !signal.aborted
        if (leavesAtOnce()) return ok(() => undefined)
        const waits = AbortSignal.any([signal, requestAsks])
        const turn = await broker.enterPageWrite({ origin: commit.origin, runId }, grant, waits)
        const isLetGo = isErr(turn) && turn.error.code === 'aborted'
        return isLetGo && leavesAtOnce() ? ok(() => undefined) : turn
      })
    },
  })
}
