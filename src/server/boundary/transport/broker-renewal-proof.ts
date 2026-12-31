/**
 * Whose session a cookie is that a refused read (`403` / `404`) minted. An app that renews its session on every answer
 * renews it there too, but an app may as well hand a signed-out caller a visitor cookie, and both look the same. So
 * before the next persona hop rides such a cookie, the broker asks the app: one `GET` of a page that is known to answer
 * by caller (`persona-identity-reads.ts`), with that cookie as the ONLY credential, since beside a token or a second cookie
 * the answer may speak for that one. The answer that identifies the persona proves the cookie; any other ends the session's
 * lineage. With no such page, or where the cookie does not reach it, nothing is asked and the cookie stays unattested.
 *
 * The same page settles which cookie signs a persona in when vault cookies that never change ride beside a renewed one
 * ({@link settleCompanionRenewal}): the steady ones alone must not name anybody, and the renewed one alone must name it.
 */
import type { IncomingHttpHeaders } from 'node:http'
import { isHttp2xxStatus } from '../../core/http/next-flight.ts'
import { custodySetCookieLines } from '../custody/set-cookie-lines.ts'
import type { HopCookieBinding } from './broker-hop-cookie-merge.ts'
import { parseSetCookieHeaderEntries } from './broker-jar-cookies.ts'
import type { BrokerHttpRequest } from './broker-types.ts'
import type { JarIsolationScope } from './broker-jar-key.ts'
import { PERSONA_LIVENESS_PROBE_CLASS } from './persona-custody-host.ts'
import {
  type IdentityAnswer,
  type IdentityRead,
  isSettledStatus,
  type PersonaIdentityReads,
} from './persona-identity-reads.ts'
import { readCompleteBrokerBody } from './broker-response-custody.ts'
import type { RawHttpResponse } from './broker-types.ts'
import type { WireBindingHmac } from '../../core/ports/kernel-host-ports.ts'
import {
  type CookieAtom,
  isUnnamedProof,
  type PersonaRequest,
  type PersonaStoreHop,
  type RenewedCookieLedger,
  type StoreId,
} from './renewed-cookie-lineage.ts'
import type { VaultStampedAtom } from './wire-auth-atoms.ts'

/** Storage event: how the identity read of an unproven session cookie ended. */
export const RENEWAL_PROOF_EVENT = 'broker.renewed_session.identity_read'

/** Storage event: the identity read got no answer. */
export const RENEWAL_PROOF_FAILED_EVENT = 'broker.renewed_session.identity_read_failed'

/** Storage event: which of a persona's cookies the app signs it in by, beside vault cookies that never change. */
export const COMPANION_PROOF_EVENT = 'broker.companion_renewal.identity_read'

/** Whether `req` rides its persona's session as it stands, nothing withheld, swapped, mutated or replayed. */
export const ridesOwnSession = (req: BrokerHttpRequest): boolean =>
  !req.authMutation &&
  req.hostCookieSlotSwap === undefined &&
  req.hostOnlyVaultAtom === undefined &&
  req.hostOmitCredentialAtoms === undefined &&
  req.pinnedJarSnapshot === undefined &&
  req.frozenForkFromJarId === undefined

/** What makes a host read ride the login and the jar of `req`. */
const ownSessionScopeOf = (
  req: BrokerHttpRequest & JarIsolationScope,
): Partial<BrokerHttpRequest & JarIsolationScope> => ({
  ...(req.session !== undefined ? { session: req.session } : {}),
  ...(req.sessionGroupRole !== undefined ? { sessionGroupRole: req.sessionGroupRole } : {}),
  ...(req.jarIsolation !== undefined ? { jarIsolation: req.jarIsolation } : {}),
  ...(req.forkFromRound !== undefined ? { forkFromRound: req.forkFromRound } : {}),
})

/**
 * A liveness `probe` of `req`'s persona on the very login and jar of `req`; an anonymous one is sent as it is. A cookie the
 * read renews stays out of that jar: only a hop of the round may continue its session there.
 */
export const probeOnOwnSession = (
  probe: BrokerHttpRequest,
  req: BrokerHttpRequest & JarIsolationScope,
): BrokerHttpRequest & JarIsolationScope =>
  probe.personaHandle === undefined
    ? probe
    : { ...probe, ...ownSessionScopeOf(req), discardResponseCookies: true }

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
    ...ownSessionScopeOf(req),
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

/** A companion proof hop: the persona's steady vault cookies alone, or its renewed session cookies alone. */
export type CompanionProofHop =
  | { readonly rides: 'steady' }
  | { readonly rides: 'renewed'; readonly names: IdentityRead['names'] }

/** The hop as the renewed cookie ledger and the jar read it: both take its cookies only when the answer names the persona. */
export function companionRequestOf(
  hop: CompanionProofHop,
  response: Pick<RawHttpResponse, 'status' | 'body' | 'bodyTruncated'>,
): PersonaRequest {
  if (hop.rides === 'steady') return { kind: 'companion_proof', rides: 'steady' }
  const read = readCompleteBrokerBody(response)
  const body = read.kind === 'complete' ? read.text : null
  const isNamed = hop.names({ status: response.status, body })
  return { kind: 'companion_proof', rides: 'renewed', isNamed }
}

/** Whether the answer to a companion proof hop says nothing of the persona's session (`null`: no such hop). */
export const isUnnamedAnswer = (
  hop: CompanionProofHop | null,
  response: Parameters<typeof companionRequestOf>[1],
): boolean => hop !== null && isUnnamedProof(companionRequestOf(hop, response))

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

/** Whether `atoms` are exactly the cookies `only`: beside another credential, an answer may speak for that one. */
const rodeAlone = (atoms: readonly CookieAtom[], only: readonly ProofCookie[]): boolean =>
  atoms.length === only.length &&
  only.every(c =>
    atoms.some(a => a.carrier === 'cookie' && a.name === c.name && a.valueHmac === c.valueHmac),
  )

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
  if (!rodeAlone(answer.atoms, unproven.links)) return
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

/** The cookies a persona `GET` of one path would carry now, as the renewed cookie ledger reads a hop. */
export interface PlannedHop {
  readonly hop: PersonaStoreHop
  readonly atoms: readonly CookieAtom[]
}

export interface CompanionProofInput {
  readonly runKey: string
  readonly store: StoreId
  readonly ledger: Pick<
    RenewedCookieLedger,
    'renewedOn' | 'companionStanding' | 'settleCompanion' | 'noteNonAuthSteady' | 'citeIdentityRead'
  >
  readonly reads: Pick<PersonaIdentityReads, 'readOf' | 'namesAnyPersona'>
  readonly plan: (pathAndQuery: string) => PlannedHop
  /** Ask the path with the cookies `only` as the sole credential; `minted`: what the answer set, by name. */
  readonly askCompanion: (
    pathAndQuery: string,
    only: readonly ProofCookie[],
    hop: CompanionProofHop,
  ) => Promise<CarriedIdentityAnswer & { readonly minted: ReadonlyMap<string, WireBindingHmac> }>
  readonly event: RenewalProofInput['event']
}

/**
 * The steady vault cookies and the one renewed cookie a `GET` of `pathAndQuery` mixes, if nobody asked about them yet.
 * Beside a second renewed cookie nothing is asked: the answer would not say which of the two signs the persona in.
 */
function openCompanion({ store, ledger, plan }: CompanionProofInput, pathAndQuery: string) {
  const { hop, atoms } = plan(pathAndQuery)
  const links = ledger.renewedOn(hop, atoms)
  const steady = atoms.filter(a => hop.vaultCookies.get(a.name) === a.valueHmac)
  if (links.size !== 1 || steady.length === 0) return null
  const { personaHandle, origin } = store
  const roots = [...links.values()].map(({ root }) => root)
  const cookies = { personaHandle, origin, steady: steady.map(a => a.valueHmac), roots }
  if (ledger.companionStanding(cookies) !== null) return null
  return { cookies, steady, renewed: [...links.keys()] }
}

/** Whether {@link settleCompanionRenewal} has something to ask before a `GET` of `pathAndQuery`. */
export const hasOpenCompanion = (x: CompanionProofInput, pathAndQuery: string): boolean =>
  openCompanion(x, pathAndQuery) !== null &&
  x.reads.readOf(x.runKey, x.store.origin, x.store.personaHandle) !== null

/**
 * Ask the app which cookie signs the persona in when steady vault cookies ride beside one it renewed. The steady ones alone
 * must get an answer that names nobody, then the renewed one alone one that names the persona; anything else refutes the
 * pair for the run. A read that carried other cookies than asked, or failed, settles nothing.
 */
export async function settleCompanionRenewal(
  x: CompanionProofInput,
  pathAndQuery: string,
): Promise<void> {
  const { ledger, store, runKey } = x
  const open = openCompanion(x, pathAndQuery)
  const identity = x.reads.readOf(runKey, store.origin, store.personaHandle)
  if (open === null || identity === null) return
  const page = identity.pathAndQuery
  const planned = x.plan(page).atoms
  if (
    ![...open.steady, ...open.renewed].every(c =>
      rodeAlone(
        planned.filter(a => a.name === c.name),
        [c],
      ),
    )
  )
    return
  const settle = (standing: 'proven' | 'refuted', status: number): void => {
    ledger.settleCompanion(open.cookies, standing)
    x.event(COMPANION_PROOF_EVENT, 'Asked the app which cookies sign the persona in.', {
      ...{ persona: store.personaHandle, standing, status, pathAndQuery: page },
    })
  }
  const without = await x.askCompanion(page, open.steady, { rides: 'steady' })
  if (!rodeAlone(without.atoms, open.steady)) return
  if (!isSettledStatus(without.status) || x.reads.namesAnyPersona(runKey, store.origin, without))
    return settle('refuted', without.status)
  // Known from here on, whatever the renewed cookie says: its session may be over already.
  ledger.noteNonAuthSteady(store, open.cookies.steady)
  const { names } = identity
  const alone = await x.askCompanion(page, open.renewed, { rides: 'renewed', names })
  if (!rodeAlone(alone.atoms, open.renewed)) return
  if (!isHttp2xxStatus(alone.status) || !names(alone)) return settle('refuted', alone.status)
  ledger.citeIdentityRead(store, open.renewed, alone.minted, alone.exchangeId)
  settle('proven', alone.status)
}
