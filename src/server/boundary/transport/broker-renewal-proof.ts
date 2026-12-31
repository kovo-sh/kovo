/**
 * Whose session a cookie is that a refused read (`403` / `404`) minted. An app that renews its session on every answer
 * renews it there too, but an app may as well hand a signed-out caller a visitor cookie, and both look the same. So
 * before the next persona hop rides such a cookie, the broker asks the app: one `GET` of a path that is known to answer
 * by caller (`persona-identity-reads.ts`), with that cookie as the ONLY credential, since beside a token or a second cookie
 * the answer may speak for that one. The persona's own id proves the cookie; any other answer ends the session's
 * lineage. With no such path, or another credential in the way, nothing is asked and the cookie stays unattested.
 */
import type { BrokerHttpRequest } from './broker-types.ts'
import type { JarIsolationScope } from './broker-jar-key.ts'
import { PERSONA_LIVENESS_PROBE_CLASS } from './persona-custody-host.ts'
import type { IdentityAnswer, PersonaIdentityReads } from './persona-identity-reads.ts'
import type { RenewedCookieLedger, StoreId } from './renewed-cookie-lineage.ts'
import type { VaultStampedAtom } from './wire-auth-atoms.ts'

/** Storage event: how the identity read of an unproven session cookie ended. */
export const RENEWAL_PROOF_EVENT = 'broker.renewed_session.identity_read'

/** Storage event: the identity read got no answer. */
export const RENEWAL_PROOF_FAILED_EVENT = 'broker.renewed_session.identity_read_failed'

/** Whether `req` rides its persona's session as it stands, nothing withheld, swapped, mutated or replayed. */
export const ridesOwnSession = (req: BrokerHttpRequest): boolean =>
  !req.authMutation &&
  req.hostCookieSlotSwap === undefined &&
  req.hostOnlyVaultAtom === undefined &&
  req.hostOmitCredentialAtoms === undefined &&
  req.pinnedJarSnapshot === undefined &&
  req.frozenForkFromJarId === undefined

/** The host's one `GET` of `page`: as `req`'s persona in the very jar it rides, or as a visitor with no cookie. */
export function identityReadRequest(
  req: BrokerHttpRequest & JarIsolationScope,
  page: Pick<BrokerHttpRequest, 'origin' | 'pathAndQuery'>,
  as: 'persona' | 'signed_out',
): BrokerHttpRequest & JarIsolationScope {
  const jar = {
    ...(req.persona !== undefined ? { persona: req.persona } : {}),
    ...(req.personaHandle !== undefined ? { personaHandle: req.personaHandle } : {}),
    ...(req.session !== undefined ? { session: req.session } : {}),
    ...(req.sessionGroupRole !== undefined ? { sessionGroupRole: req.sessionGroupRole } : {}),
    ...(req.jarIsolation !== undefined ? { jarIsolation: req.jarIsolation } : {}),
    ...(req.forkFromRound !== undefined ? { forkFromRound: req.forkFromRound } : {}),
  }
  return {
    ...{ ...page, method: 'GET', followRedirects: false, disableAutoReauth: true },
    ...{ probeClass: PERSONA_LIVENESS_PROBE_CLASS, hopCustody: req.hopCustody },
    egress: { plane: 'auth_handshake', roundId: req.egress.roundId },
    ...(as === 'persona' ? jar : { discardResponseCookies: true }),
    ...(req.runId !== undefined ? { runId: req.runId } : {}),
    ...(req.assignmentId !== undefined ? { assignmentId: req.assignmentId } : {}),
    ...(req.scopeRevision !== undefined ? { scopeRevision: req.scopeRevision } : {}),
    ...(req.lane !== undefined ? { lane: req.lane } : {}),
    ...(req.leaseToken !== undefined ? { leaseToken: req.leaseToken } : {}),
    ...(req.timeoutMs !== undefined ? { timeoutMs: req.timeoutMs } : {}),
    ...(req.forkDial !== undefined ? { forkDial: req.forkDial } : {}),
  }
}

/** An identity answer and the credentials its request carried. */
export interface CarriedIdentityAnswer extends IdentityAnswer {
  readonly atoms: readonly VaultStampedAtom[]
}

export interface RenewalProofInput {
  readonly runKey: string
  readonly store: StoreId
  readonly ledger: Pick<RenewedCookieLedger, 'unprovenOn' | 'prove' | 'refute'>
  readonly reads: Pick<PersonaIdentityReads, 'readOf'>
  /** The credentials a persona `GET` of the path would carry now: cookie name -> value HMAC; `null`: a token rides too. */
  readonly wouldSend: (pathAndQuery: string) => ReadonlyMap<string, string> | null
  readonly ask: (
    pathAndQuery: string,
    as: 'persona' | 'signed_out',
  ) => Promise<CarriedIdentityAnswer>
  readonly event: (kind: string, message: string, detail: Record<string, unknown>) => void
}

/** Settle the unproven cookies of `store`, if the app can be asked about them. A failed read settles nothing. */
export async function settleUnprovenRenewal(x: RenewalProofInput): Promise<void> {
  const { ledger, store, runKey } = x
  const unproven = ledger.unprovenOn(store)
  if (unproven === null) return
  const find = () => x.reads.readOf(runKey, store.origin, store.personaHandle)
  let identity = find()
  if (identity === null) return
  const planned = x.wouldSend(identity.pathAndQuery)
  const ridesAlone =
    planned !== null &&
    planned.size === unproven.links.length &&
    unproven.links.every(l => planned.get(l.name) === l.valueHmac)
  if (!ridesAlone) return
  const { pathAndQuery } = identity
  if (!identity.visitorAsked) {
    await x.ask(pathAndQuery, 'signed_out')
    identity = find()
    if (identity?.pathAndQuery !== pathAndQuery || !identity.visitorAsked) return
  }
  const answer = await x.ask(pathAndQuery, 'persona')
  const carriedAlone =
    answer.atoms.length === unproven.links.length &&
    unproven.links.every(l =>
      answer.atoms.some(
        a => a.carrier === 'cookie' && a.name === l.name && a.valueHmac === l.valueHmac,
      ),
    )
  if (!carriedAlone) return
  const proven = identity.names(answer) && ledger.prove(store, answer.atoms)
  if (!proven) ledger.refute(store, unproven)
  x.event(
    RENEWAL_PROOF_EVENT,
    proven
      ? 'A session cookie minted by a refused read answered as its persona.'
      : 'A session cookie minted by a refused read did not answer as its persona.',
    { persona: store.personaHandle, status: answer.status, proven },
  )
}
