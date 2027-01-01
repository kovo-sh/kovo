/**
 * Whose session a cookie is that a refused read (`401` / `403` / `404`) minted. An app that renews its session on every answer
 * renews it there too, but an app may as well hand a signed-out caller a visitor cookie, and both look the same. So
 * before the next persona hop rides such a cookie, the broker asks the app: one `GET` of a page that is known to answer
 * by caller (`persona-identity-reads.ts`), with that cookie as the ONLY credential, since beside a token or a second cookie
 * the answer may speak for that one. The answer that identifies the persona proves the cookie; any other ends the session's
 * lineage. With no such page, or where the cookie does not reach it, nothing is asked and the cookie stays unattested.
 *
 * The same page settles which cookies sign a persona in when vault cookies that never change ride beside renewed ones: the
 * steady ones alone must not name anybody, nor may they beside all but one of several renewed ones, and the renewed ones
 * alone must name it. {@link settleHopRenewals} asks both questions of one hop with one read of the renewed cookies.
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
import type {
  NecessityProof,
  NecessityStatus,
  WireBindingHmac,
} from '../../core/ports/kernel-host-ports.ts'
import {
  type CookieAtom,
  isUnnamedProof,
  type PersonaRequest,
  type PersonaStoreHop,
  type RenewedCookieLedger,
  type StoreId,
  type UnprovenRenewal,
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

/**
 * A companion proof hop: the persona's steady vault cookies alone, those and all but one of its renewed session cookies
 * (`partial`), or its renewed session cookies alone.
 */
export type CompanionProofHop =
  | { readonly rides: 'steady' | 'partial' }
  | { readonly rides: 'renewed'; readonly names: IdentityRead['names'] }

/** The hop as the renewed cookie ledger and the jar read it: both take its cookies only when the answer names the persona. */
export function companionRequestOf(
  hop: CompanionProofHop,
  response: Pick<RawHttpResponse, 'status' | 'body' | 'bodyTruncated'>,
): PersonaRequest {
  if (hop.rides !== 'renewed') return { kind: 'companion_proof', rides: hop.rides }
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

/** Whether a page read would carry each of `cookies`, by its exact value. */
const reaches = (planned: ReadonlyMap<string, string>, cookies: readonly ProofCookie[]): boolean =>
  cookies.every(c => planned.get(c.name) === c.valueHmac)

/** The cookies a persona `GET` of one path would carry now, as the renewed cookie ledger reads a hop. */
export interface PlannedHop {
  readonly hop: PersonaStoreHop
  readonly atoms: readonly CookieAtom[]
}

/** What the host asks with to learn which cookies of a `GET` of `pathAndQuery` sign the persona in. */
export interface CompanionProofInput {
  readonly pathAndQuery: string
  readonly ledger: Pick<
    RenewedCookieLedger,
    'renewedOn' | 'companionStanding' | 'settleCompanion' | 'noteNonAuthSteady' | 'citeIdentityRead'
  >
  readonly reads: Pick<PersonaIdentityReads, 'namesAnyPersona'>
  readonly plan: (pathAndQuery: string) => PlannedHop
  /** Ask the path with the cookies `only` as the sole credential; `minted`: what the answer set, by name. */
  readonly askCompanion: (
    pathAndQuery: string,
    only: readonly ProofCookie[],
    hop: CompanionProofHop,
  ) => Promise<CarriedIdentityAnswer & { readonly minted: ReadonlyMap<string, WireBindingHmac> }>
}

export interface HopRenewalInput extends RenewalProofInput {
  /** `null`: the hop may not ask which of its cookies sign the persona in. */
  readonly companion: CompanionProofInput | null
}

/** A renewed cookie and the vault value it descends from. */
type RenewedCookie = Pick<UnprovenRenewal['links'][number], 'name' | 'valueHmac' | 'root'>

interface OpenCompanion {
  readonly cookies: Parameters<RenewedCookieLedger['companionStanding']>[0]
  readonly steady: readonly CookieAtom[]
  readonly renewed: readonly RenewedCookie[]
  /** The renewed cookies themselves are still unproven, and are exactly these; `null`: every one is attested. */
  readonly unproven: UnprovenRenewal | null
}

/** The cookies of `hop` that left their vault value, when each is attested or `unproven` holds exactly these. */
function renewedCookiesOf(
  { hop, atoms }: PlannedHop,
  ledger: CompanionProofInput['ledger'],
  unproven: UnprovenRenewal | null,
): Pick<OpenCompanion, 'renewed' | 'unproven'> {
  const attested = [...ledger.renewedOn(hop, atoms)]
  if (attested.length > 0) {
    const renewed = attested.map(([{ name, valueHmac }, { root }]) => ({ name, valueHmac, root }))
    return { renewed, unproven: null }
  }
  const moved = atoms.filter(
    a => hop.vaultCookies.has(a.name) && hop.vaultCookies.get(a.name) !== a.valueHmac,
  )
  return unproven !== null && rodeAlone(moved, unproven.links)
    ? { renewed: unproven.links, unproven }
    : { renewed: [], unproven: null }
}

/**
 * The steady vault cookies and the renewed ones a `GET` of the hop's path mixes, if nobody asked about them yet. Where two
 * of them share a value or a vault value nothing is asked: no answer would say which of the two it speaks for.
 */
function openCompanion(x: HopRenewalInput, unproven: UnprovenRenewal | null): OpenCompanion | null {
  const { companion, store } = x
  if (companion === null) return null
  const planned = companion.plan(companion.pathAndQuery)
  const steady = planned.atoms.filter(a => planned.hop.vaultCookies.get(a.name) === a.valueHmac)
  const of = renewedCookiesOf(planned, companion.ledger, unproven)
  if (of.renewed.length === 0 || steady.length === 0) return null
  const roots = of.renewed.map(({ root }) => root)
  const steadyHmacs = steady.map(a => a.valueHmac)
  const apart = new Set([...steadyHmacs, ...roots, ...of.renewed.map(r => r.valueHmac)])
  if (apart.size !== new Set(steadyHmacs).size + 2 * of.renewed.length) return null
  const { personaHandle, origin } = store
  const cookies = { personaHandle, origin, steady: steadyHmacs, roots }
  return companion.ledger.companionStanding(cookies) === null ? { cookies, steady, ...of } : null
}

/** Whether {@link settleHopRenewals} may have something to ask before the hop. */
export function isHopRenewalOpen(x: HopRenewalInput): boolean {
  const unproven = x.ledger.unprovenOn(x.store)
  if (unproven === null && openCompanion(x, null) === null) return false
  return x.reads.readOf(x.runKey, x.store.origin, x.store.personaHandle) !== null
}

/** File what the app said of the unproven cookies `unproven` when they were its only credential. */
function fileProof(
  x: HopRenewalInput,
  identity: IdentityRead,
  unproven: UnprovenRenewal,
  answer: CarriedIdentityAnswer,
): boolean {
  const { ledger, store } = x
  const { status, exchangeId } = answer
  const proven = identity.names(answer) && ledger.prove(store, answer.atoms, exchangeId)
  if (!proven) ledger.refute(store, unproven)
  const { pathAndQuery } = identity
  x.event(
    RENEWAL_PROOF_EVENT,
    proven
      ? 'A session cookie minted by a refused read answered as its persona.'
      : 'A session cookie minted by a refused read did not answer as its persona.',
    { persona: store.personaHandle, status, proven, pathAndQuery, exchangeId },
  )
  return proven
}

/** `unknown`: a read carried other cookies than asked, or nothing stores it, so it settles nothing. */
type Necessity =
  | { readonly kind: 'each_needed'; readonly proofs: readonly NecessityProof[] }
  | { readonly kind: 'refuted'; readonly status: number }
  | { readonly kind: 'unknown' }

/**
 * The status of `answer` when the app took the caller for a signed-out one (`null`: it did not, or something else may have
 * answered). A page served with a `200` must be the very one it gives the steady cookies alone, `signedOut`: a page that
 * only leaves the name out may do so because a preference is missing.
 */
function signedOutStatus(
  answer: IdentityAnswer,
  signedOut: IdentityAnswer,
): NecessityStatus | null {
  const { status, body } = answer
  if (status === 401) return status
  const isSamePage = body !== null && signedOut.status === status && signedOut.body === body
  return status === 200 && isSamePage ? status : null
}

/**
 * Leave out each of several renewed cookies in turn, beside the steady ones: any answer but that of a signed-out caller
 * ({@link signedOutStatus}) refutes them. Sent before the renewed ones ride alone: a preference among them would name the persona there too.
 */
async function askEachNeeded(
  x: HopRenewalInput,
  companion: CompanionProofInput,
  page: string,
  { steady, renewed }: OpenCompanion,
  signedOut: IdentityAnswer,
): Promise<Necessity> {
  const proofs: NecessityProof[] = []
  const cookieOf = ({ name, valueHmac, root }: RenewedCookie) => ({
    ...{ name, valueHmac, rootHmac: root },
  })
  for (const withheld of renewed.length > 1 ? renewed : []) {
    const others = renewed.filter(r => r !== withheld)
    const only = [...steady, ...others]
    const answer = await companion.askCompanion(page, only, { rides: 'partial' })
    const { exchangeId } = answer
    if (!rodeAlone(answer.atoms, only)) return { kind: 'unknown' }
    const isNamed = companion.reads.namesAnyPersona(x.runKey, x.store.origin, answer)
    const status = signedOutStatus(answer, signedOut)
    if (status === null || isNamed) return { kind: 'refuted', status: answer.status }
    if (exchangeId === null) return { kind: 'unknown' }
    proofs.push({
      ...{ withheld: cookieOf(withheld), renewed: others.map(cookieOf) },
      steady: steady.map(({ name, valueHmac }) => ({ name, valueHmac })),
      ...{ status, proofExchangeId: exchangeId },
    })
  }
  return { kind: 'each_needed', proofs }
}

/**
 * Ask the app which cookies sign the persona in when steady vault cookies ride beside renewed ones: the steady ones alone,
 * then with all but one of several renewed ones, must get an answer that names nobody, and the renewed ones alone one that
 * names the persona. Anything else refutes them for the run. That last read also settles cookies still unproven, so they
 * are renewed once. `false`: it was not sent.
 */
async function settleCompanion(
  x: HopRenewalInput,
  companion: CompanionProofInput,
  identity: IdentityRead,
  open: OpenCompanion,
): Promise<boolean> {
  const { store, runKey } = x
  const { ledger, askCompanion } = companion
  const { names, pathAndQuery: page } = identity
  const settle = (status: number, proofs: readonly NecessityProof[] | null): void => {
    const standing = proofs === null ? 'refuted' : 'proven'
    ledger.settleCompanion(open.cookies, standing, proofs ?? [])
    x.event(COMPANION_PROOF_EVENT, 'Asked the app which cookies sign the persona in.', {
      ...{ persona: store.personaHandle, standing, status, pathAndQuery: page },
    })
  }
  const without = await askCompanion(page, open.steady, { rides: 'steady' })
  if (!rodeAlone(without.atoms, open.steady)) return false
  const isNamed = companion.reads.namesAnyPersona(runKey, store.origin, without)
  if (!isSettledStatus(without.status) || isNamed) {
    settle(without.status, null)
    return false
  }
  // Known from here on, whatever the renewed cookies say: their session may be over already.
  ledger.noteNonAuthSteady(store, open.cookies.steady)
  const needed = await askEachNeeded(x, companion, page, open, without)
  if (needed.kind === 'refuted') settle(needed.status, null)
  if (needed.kind !== 'each_needed') return false
  const alone = await askCompanion(page, open.renewed, { rides: 'renewed', names })
  if (!rodeAlone(alone.atoms, open.renewed)) return true
  let proven = isHttp2xxStatus(alone.status) && names(alone)
  if (open.unproven !== null) proven = fileProof(x, identity, open.unproven, alone)
  else if (proven)
    ledger.citeIdentityRead(
      store,
      open.renewed.map(({ name, valueHmac }) => ({ carrier: 'cookie', name, valueHmac })),
      alone.minted,
      alone.exchangeId,
    )
  settle(alone.status, proven ? needed.proofs : null)
  return true
}

/**
 * Settle what the cookies of one hop leave open, if the app can be asked: whose the unproven ones are, and which of them
 * all sign the persona in. Where both questions are about the same cookies one read of them answers both, so the value a
 * refused read minted is renewed once and its proof names that value. A failed read settles nothing.
 */
export async function settleHopRenewals(x: HopRenewalInput): Promise<void> {
  const { companion, ledger, store } = x
  const identity = x.reads.readOf(x.runKey, store.origin, store.personaHandle)
  if (identity === null) return
  const page = identity.pathAndQuery
  const planned = x.wouldSend(page)
  const held = ledger.unprovenOn(store)
  const unproven = held !== null && reaches(planned, held.links) ? held : null
  const open = openCompanion(x, unproven)
  // Cookies nobody has proven come first: a companion question about others waits for the next hop.
  const isNext = open !== null && (unproven === null || open.unproven !== null)
  if (companion !== null && isNext && reaches(planned, [...open.steady, ...open.renewed])) {
    const wasRead = await settleCompanion(x, companion, identity, open)
    if (wasRead) return
  }
  if (unproven === null) return
  const answer = await x.ask(page, unproven.links)
  if (rodeAlone(answer.atoms, unproven.links)) fileProof(x, identity, unproven, answer)
}
