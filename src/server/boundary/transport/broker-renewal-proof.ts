/**
 * Whose session a cookie is that a refused read (`403` / `404`) minted. An app that renews its session on every answer
 * renews it there too, but an app may as well hand a signed-out caller a visitor cookie, and both look the same. So
 * before the next persona hop rides such a cookie, the broker asks the app: one `GET` of a page that is known to answer
 * by caller (`persona-identity-reads.ts`), with that cookie as the ONLY credential, since beside a token or a second cookie
 * the answer may speak for that one. The answer that identifies the persona proves the cookie; any other ends the session's
 * lineage. With no such page, or where the cookie does not reach it, nothing is asked and the cookie stays unattested.
 */
import type { IncomingHttpHeaders } from 'node:http'
import { isHttp2xxStatus } from '../../core/http/next-flight.ts'
import { custodySetCookieLines } from '../custody/set-cookie-lines.ts'
import type { HopCookieBinding } from './broker-hop-cookie-merge.ts'
import { parseSetCookieHeaderEntries } from './broker-jar-cookies.ts'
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

/** The host's one `GET` of `page` as `req`'s persona, in the very jar it rides. */
export function identityReadRequest(
  req: BrokerHttpRequest & JarIsolationScope,
  page: Pick<BrokerHttpRequest, 'origin' | 'pathAndQuery'>,
): BrokerHttpRequest & JarIsolationScope {
  return {
    ...{ ...page, method: 'GET', followRedirects: false, disableAutoReauth: true },
    ...{ probeClass: PERSONA_LIVENESS_PROBE_CLASS, hopCustody: req.hopCustody },
    egress: { plane: 'auth_handshake', roundId: req.egress.roundId },
    ...(req.persona !== undefined ? { persona: req.persona } : {}),
    ...(req.personaHandle !== undefined ? { personaHandle: req.personaHandle } : {}),
    ...(req.session !== undefined ? { session: req.session } : {}),
    ...(req.sessionGroupRole !== undefined ? { sessionGroupRole: req.sessionGroupRole } : {}),
    ...(req.jarIsolation !== undefined ? { jarIsolation: req.jarIsolation } : {}),
    ...(req.forkFromRound !== undefined ? { forkFromRound: req.forkFromRound } : {}),
    ...(req.runId !== undefined ? { runId: req.runId } : {}),
    ...(req.assignmentId !== undefined ? { assignmentId: req.assignmentId } : {}),
    ...(req.scopeRevision !== undefined ? { scopeRevision: req.scopeRevision } : {}),
    ...(req.lane !== undefined ? { lane: req.lane } : {}),
    ...(req.leaseToken !== undefined ? { leaseToken: req.leaseToken } : {}),
    ...(req.timeoutMs !== undefined ? { timeoutMs: req.timeoutMs } : {}),
    ...(req.forkDial !== undefined ? { forkDial: req.forkDial } : {}),
  }
}

/** A cookie a proof hop may carry, by the exact value it asks about. */
export interface ProofCookie {
  readonly name: string
  readonly valueHmac: string
}

/**
 * What a proof hop carries of `binding`: only the cookies `only` names, each under its exact value. Beside a second
 * session cookie, a preference or a device cookie, the answer may speak for that one.
 */
export function keepOnlyProofCookies(
  binding: HopCookieBinding,
  only: readonly ProofCookie[],
  hmac: (value: string) => string,
): HopCookieBinding {
  const kept = [...binding.mergedCookies].filter(([name, value]) =>
    only.some(c => c.name === name && c.valueHmac === hmac(value.trim())),
  )
  const mergedCookies = new Map(kept)
  return {
    mergedCookies,
    jarCookieNames: binding.jarCookieNames.filter(name => mergedCookies.has(name)),
    vaultCookieNames: binding.vaultCookieNames.filter(name => mergedCookies.has(name)),
  }
}

/**
 * The `Set-Cookie` lines of a proof hop's answer by whether the persona's jar takes them, each as headers of their own.
 * The app saw only the cookies `only` names, so it may answer as to a new browser: a device cookie, a language or an
 * anti-forgery token it hands out would replace the one the persona holds. The jar takes a clear of an asked cookie, and
 * its new value from a `2xx` (a single-use cookie is spent by the read); elsewhere that value may be a visitor's.
 */
export function splitRenewalProofSetCookies(
  only: readonly ProofCookie[],
  status: number,
  headers: IncomingHttpHeaders,
  url: URL,
): { readonly stored: IncomingHttpHeaders; readonly refused: IncomingHttpHeaders } {
  const lines = custodySetCookieLines(headers['set-cookie'])
  const isKept = (line: string) =>
    parseSetCookieHeaderEntries({ 'set-cookie': [line] }, url).some(
      ({ action, entry }) =>
        only.some(c => c.name === entry.cookie.name) &&
        (action === 'delete' || isHttp2xxStatus(status)),
    )
  return {
    stored: { 'set-cookie': lines.filter(isKept) },
    refused: { 'set-cookie': lines.filter(line => !isKept(line)) },
  }
}

/** An identity answer, the credentials its request carried and the exchange the run stored it as (`null`: none). */
export interface CarriedIdentityAnswer extends IdentityAnswer {
  readonly atoms: readonly VaultStampedAtom[]
  readonly exchangeId: string | null
}

export interface RenewalProofInput {
  readonly runKey: string
  readonly store: StoreId
  readonly ledger: Pick<RenewedCookieLedger, 'unprovenOn' | 'prove' | 'refute'>
  readonly reads: Pick<PersonaIdentityReads, 'readOf'>
  /** The cookies a persona `GET` of the path would carry now: name -> value HMAC. */
  readonly wouldSend: (pathAndQuery: string) => ReadonlyMap<string, string>
  /** Ask the path with the cookies `only` as the sole credential. */
  readonly ask: (
    pathAndQuery: string,
    only: readonly ProofCookie[],
  ) => Promise<CarriedIdentityAnswer>
  readonly event: (kind: string, message: string, detail: Record<string, unknown>) => void
}

/** Settle the unproven cookies of `store`, if the app can be asked about them. A failed read settles nothing. */
export async function settleUnprovenRenewal(x: RenewalProofInput): Promise<void> {
  const { ledger, store, runKey } = x
  const unproven = ledger.unprovenOn(store)
  if (unproven === null) return
  const identity = x.reads.readOf(runKey, store.origin, store.personaHandle)
  if (identity === null) return
  const { pathAndQuery } = identity
  const planned = x.wouldSend(pathAndQuery)
  const reachesPath = unproven.links.every(l => planned.get(l.name) === l.valueHmac)
  if (!reachesPath) return
  const answer = await x.ask(pathAndQuery, unproven.links)
  const carriedAlone =
    answer.atoms.length === unproven.links.length &&
    unproven.links.every(l =>
      answer.atoms.some(
        a => a.carrier === 'cookie' && a.name === l.name && a.valueHmac === l.valueHmac,
      ),
    )
  if (!carriedAlone) return
  const { status, exchangeId } = answer
  const proven = identity.names(answer) && ledger.prove(store, answer.atoms, exchangeId)
  if (!proven) ledger.refute(store, unproven)
  x.event(
    RENEWAL_PROOF_EVENT,
    proven
      ? 'A session cookie minted by a refused read answered as its persona.'
      : 'A session cookie minted by a refused read did not answer as its persona.',
    { persona: store.personaHandle, status, proven, pathAndQuery, exchangeId },
  )
}
