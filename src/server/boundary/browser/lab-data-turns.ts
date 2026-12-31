/**
 * The turns of the changes that pages make at the lab's Firestore while a scan runs (`boundary/egress/lab-firestore-turns.ts`). A page
 * calls it under Google's name and a proof under the address of the project, its data address, and both change the same data. So a
 * change of a page is, for the scan, the plain call `POST <data address>/documents:commit`:
 *
 *   asked    a page of the scan, what every write of a page is asked: the guard of its visit, the approval of the scan, the judge of
 *            the live target. That one goes by paths, so it is asked of each changed document too: the address of a `commit` names none.
 *            A `guarded` visit only reads. Its guard is not asked, as for a message on a WebSocket: a veto of it would end the visit
 *   waits    until no proof of another worker holds the address, as a write that the broker sends does
 *   marked   as sent and without a record in the run's list of requests (`wire-tap-dispatch-span.ts`): a proof whose time it falls into
 *            reads it as a write of somebody else. It is no evidence, and nobody makes a record of a call that never left in this form.
 *            The round whose page it is hears of it as of a request without an answer
 *
 * A sign-in in the middle of a scan is marked the same way, and waits when only the clock asked for it. When a request asked for it, a
 * proof may be waiting for that very sign-in while it holds the address: such a change leaves at once, and its mark is what keeps every
 * proof of that time from standing.
 */
import type { LabGateway } from '../../../domain.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { brokerRoundIdOf } from '../../broker-session-isolation.ts'
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import { FIRESTORE_HOST } from '../egress/lab-firebase-service.ts'
import {
  OUTSIDE_SCAN,
  type ChangeTurn,
  type ChangeTurns,
  type WhyNoTurn,
} from '../egress/lab-firestore-turns.ts'
import type { BrokerHttpRequest, Grant, RequestBroker } from '../transport/broker.ts'
import { isBrokerDenied } from '../transport/broker-denial.ts'
import { egressRefusalReasonCode } from '../transport/live-egress-judge.ts'
import { OriginQuiesceError } from '../transport/origin-quiesce-barrier.ts'
import type { NamedSecret } from '../../redact.ts'
import type { LiveUnansweredHop } from './scoped-browser-live-page-types.ts'
import { brokerLeaseOf, openBrowserHopDispatch } from './wire-tap-dispatch-span.ts'
import { wireGuardRefuses, type BrowserRequestGuard } from './wire-tap-request-guard.ts'
import type { BrowserQuiesceOf } from './wire-tap.ts'

/** One visit of a scan, as the changes of its pages need it. `persona`: none for a visitor's. */
export interface DataVisit {
  readonly broker: Pick<RequestBroker, 'admitPageWrite' | 'enterPageWrite'>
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

/** Why the broker does not let a change begin. Whatever else is wrong there, the change is not allowed. */
function whyRefused(error: unknown, signal: AbortSignal): WhyNoTurn {
  if (signal.aborted) return 'over'
  if (error instanceof OriginQuiesceError) return 'no_turn'
  const isOfLiveTarget =
    isBrokerDenied(error) &&
    error.reasonCode === egressRefusalReasonCode({ code: 'live_principal_write' })
  return isOfLiveTarget ? 'shared_account' : 'not_allowed'
}

/** Marks a change at `commit` from the moment `enter` lets it begin until it is over. */
async function markedTurn(
  grant: Pick<Grant, 'scopePolicy'>,
  commit: URL,
  signal: AbortSignal,
  enter: () => Promise<() => void>,
): Promise<ChangeTurn> {
  const mark = openBrowserHopDispatch({
    ...{ grant, url: commit, method: 'POST', assetHydration: false },
    universe: { kind: 'canonical' },
  })
  try {
    const leave = await enter()
    mark.onQuiesceAdmitted()
    // The mark ends first: whoever waits for the address starts after it.
    return { kind: 'begun', over: () => (mark.settle(), leave()) }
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
  begin: async (change, signal) => {
    const { broker, grant, persona, runId, assignmentId, secrets } = visit
    const commit = commitAt(grant.labGateway)
    if (commit === null) return refused('no_address')
    if (await visitRefuses(visit.requestGuard, commit)) return refused('visit')
    const headers = { 'content-type': 'application/json' }
    const body = JSON.stringify({ writes: change.writes })
    return markedTurn(grant, commit, signal, async () => {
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
      const changed = change.documents.map(path => documentAt(commit, path))
      await broker.admitPageWrite(asked, changed, grant, signal)
      const leave = await broker.enterPageWrite(asked, grant, signal)
      visit.onLeaving({
        ...{ url: commit, headers: asRawCallerHeaders(headers) },
        ...{ body: { kind: 'text', text: body }, sentAtMs: Date.now() },
      })
      return leave
    })
  },
})

/** Who asked for a sign-in: the clock, or a request of the scan that needs a session and waits for it. */
export type SignInAsker = 'clock' | 'request'

/** The turns of what the page of a sign-in changes while the run goes on. */
export type RunSignInTurns = (asker: SignInAsker) => ChangeTurns

export function runSignInTurns({
  broker,
  grant,
  runId,
}: {
  readonly broker: Pick<RequestBroker, 'enterPageWrite'>
  readonly grant: Pick<Grant, 'scopePolicy' | 'labGateway'>
  readonly runId: string
}): RunSignInTurns {
  return asker => ({
    begin: async (change, signal) => {
      const commit = commitAt(grant.labGateway)
      // Nobody asks for this data by an address, so no proof about it stands anywhere.
      if (commit === null) return OUTSIDE_SCAN.begin(change, signal)
      return markedTurn(grant, commit, signal, async () => {
        switch (asker) {
          case 'clock':
            return broker.enterPageWrite({ origin: commit.origin, runId }, grant, signal)
          case 'request':
            return () => undefined
          default:
            return assertNever(asker, 'SignInAsker')
        }
      })
    },
  })
}
