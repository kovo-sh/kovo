/**
 * Live egress witness-field extraction (split from `live-egress.ts`): session-liveness
 * expiry verdict, and the same-tenant live role-denial ledger feed of one recorded broker exchange.
 */
import type { BrokerExchangeResult, BrokerHttpRequest } from '../boundary/transport/broker.ts'
import type { SeamCounter } from '../core/ports/run-graph.ts'
import type { CredentialCustodySnapshot, ExchangeOriginKind } from '../evidence-provenance.ts'
import { hostWireAuthCustodyOf } from '../boundary/transport/wire-auth-atoms.ts'
import { detectSessionExpiry } from '../boundary/auth/session-liveness.ts'
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import type { HostExchangeFact, HostExchangeFactInput } from '../host-fact-log.ts'
import { hopJarLineageOf } from '../boundary/transport/broker-response-custody.ts'
import { NO_CSRF_BOUND, personaHopWireProvenance } from '../core/ports/kernel-host-ports.ts'
import {
  credentialCustodySnapshotOf,
  recordFactCredentialCustody,
} from '../verify/fact-credential-custody.ts'
import { recordFactRequestBinary } from '../verify/fact-request-custody.ts'
import { recordFactResponseBinary } from '../verify/fact-response-custody.ts'
import { assertNever } from '../../shared/run-status.ts'
import type { EgressUniverse } from '../core/ports/universe-dial.ts'
import { sessionReadingOf } from './live-role-denial-alive.ts'
import type { LiveRoleDenialLedger } from './live-role-denial-ledger.ts'

/** Same-tenant live role-denial store: fed every fact-logged exchange. */
export interface LiveRoleDenialSink {
  readonly ledger: LiveRoleDenialLedger
}

/**
 * Fact-log actor witness fields of one hop; a persona hop also carries its broker-attested wire credentials (names
 * only). C104a W0-A2 (E1): every broker-projected hop persists its wire-auth custody (run-scoped HMAC atoms), persona
 * bound only on a persona hop, (ABN R6) the CSRF binder's names-only wire binding, and the broker's arm identity.
 */
export function factActorWitnessOf(
  actorPersona: string | null,
  pRec: ResolvedPersona | undefined,
  usePersona: boolean,
  res: BrokerExchangeResult,
): Pick<
  HostExchangeFactInput,
  | 'actor'
  | 'actorTenant'
  | 'actorPrivilege'
  | 'wireCredentialProvenance'
  | 'wireAuthCustody'
  | 'csrfWireBinding'
  | 'armIdentity'
  | 'jarLineage'
  | 'wireFraming'
> {
  const provenance = usePersona ? (res.wireCredentialProvenance ?? null) : null
  const stamped = personaHopWireProvenance(usePersona, res.wireCredentialProvenance)
  const jarLineage = hopJarLineageOf(res)
  return {
    ...(res.wireAuth ? { wireAuthCustody: hostWireAuthCustodyOf(res.wireAuth, provenance) } : {}),
    // COUNCIL-ARM-IDENTITY W1 (E1): the broker's egress arm identity rides every hop it projected.
    ...(res.armIdentity ? { armIdentity: res.armIdentity } : {}),
    // ABN R6: the binder's pre-redaction CSRF wire binding rides every projected hop (`null`: it bound nothing).
    ...(res.csrfWireBinding === undefined
      ? {}
      : { csrfWireBinding: res.csrfWireBinding ?? NO_CSRF_BOUND }),
    // L9-05 K1: the hop's session-jar lineage (a cut `Set-Cookie` reads `header_truncated`) and framing lines.
    ...(jarLineage ? { jarLineage } : {}),
    ...(res.wireFraming ? { wireFraming: res.wireFraming } : {}),
    actor: actorPersona,
    actorTenant: pRec?.tenantRef ?? null,
    actorPrivilege: pRec?.privilege ?? null,
    // Kernels prove auth-dependence from the broker-attested wire credentials of a persona hop.
    ...(stamped ? { wireCredentialProvenance: stamped } : {}),
  }
}

/** EP-W1 M4c: the live egress telemetry stamp event (one per fact-logged exchange; never a verdict input). */
export const LIVE_EGRESS_STAMP_EVENT = 'fact_log.exchange_egress_stamped'

/**
 * EP-W1 M4c telemetry stamp of one fact-logged live egress exchange, frozen when it lands: the host surface that put it
 * on the wire (`null` = its caller stamped none) and the immutable historical credential custody it rode. Kept beside
 * the fact (never inside it), so no kernel reads it: verdicts rest on wire facts, not on where traffic came from.
 */
export interface LiveEgressStamp {
  readonly exchangeId: string
  readonly factLogSeq: number
  readonly originKind: ExchangeOriginKind | null
  readonly credentialCustody: CredentialCustodySnapshot
}

/** Run telemetry sinks of the stamp: the seam counter trace and the run's event store. */
export interface LiveEgressStampSink {
  readonly runId: string
  readonly trace: { count(counter: SeamCounter): void }
  readonly storage: {
    event(
      runId: string | null,
      kind: string,
      message: string,
      detail: Record<string, unknown>,
    ): void
  }
}

/**
 * Stamp one fact-logged exchange: its credential custody snapshot is taken from THIS hop's broker attestation (a
 * non-persona hop is `anonymous`, as its fact carries no actor) and recorded write-once on its frozen fact
 * (`recordFactCredentialCustody`, the per-fact identity the prove host's `priorRunGrants` read), so a later persona
 * re-login never rewrites it. Counts `fact_log.origin_kind.stamped` (or `.unstamped`) and
 * `fact_log.historical_credential_fp.stamped` per attested hop.
 */
export function stampLiveEgressExchange(
  sink: LiveEgressStampSink,
  hop: {
    readonly exchangeId: string
    readonly fact: Readonly<HostExchangeFact>
    readonly originKind: ExchangeOriginKind | undefined
    readonly usePersona: boolean
    readonly res: BrokerExchangeResult
  },
): void {
  const credentialCustody: CredentialCustodySnapshot = hop.usePersona
    ? credentialCustodySnapshotOf(hop.res)
    : Object.freeze({ kind: 'anonymous' })
  recordFactCredentialCustody(hop.fact, credentialCustody)
  if (hop.res.rawResponseBodyBase64 !== undefined) recordFactResponseBinary(hop.fact)
  recordFactRequestBinary(hop.fact, hop.res.requestBinaryCustody)
  const stamp: LiveEgressStamp = Object.freeze({
    exchangeId: hop.exchangeId,
    factLogSeq: hop.fact.seq,
    originKind: hop.originKind ?? null,
    credentialCustody,
  })
  sink.trace.count(
    stamp.originKind === null ? 'fact_log.origin_kind.unstamped' : 'fact_log.origin_kind.stamped',
  )
  if (credentialCustody.kind === 'attested')
    sink.trace.count('fact_log.historical_credential_fp.stamped')
  try {
    sink.storage.event(sink.runId, LIVE_EGRESS_STAMP_EVENT, 'Live egress exchange stamped.', {
      ...stamp,
    })
  } catch (err) {
    // A closed event store never fails the already-recorded exchange; the counters above still attest the stamp.
    void err
  }
}

/** Auth teardown / challenge headers: a 401 carrying any of them is session loss, never a role denial. */
const SESSION_TEARDOWN_HEADERS: readonly string[] = [
  'www-authenticate',
  'set-cookie',
  'clear-site-data',
]

/**
 * Audit #1 P0-2 session-liveness expiry verdict of one persona hop: a superseded-generation expiry, a fork refusal
 * nothing shows the persona was signed in for (`sessionDoubt`), a 401 auth challenge / teardown, or any non-bare-401
 * dead verdict of the shared liveness classifier (login redirect, login shell, protocol unauthenticated). Any other
 * bare 401 stays a candidate the ledger bridges only within one generation.
 */
export function sessionExpiredOf(
  res: BrokerExchangeResult,
  headers: Readonly<Record<string, string>>,
  body: string,
  loginUrl: string | null,
): boolean {
  if (res.evidenceInvalid === 'stale_generation' || res.sessionDoubt === true) return true
  const lower = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v.trim()]))
  if (res.status === 401 && SESSION_TEARDOWN_HEADERS.some(h => Boolean(lower.get(h)))) return true
  const sig = detectSessionExpiry({
    status: res.status,
    headers,
    body,
    requestOrigin: res.origin,
    loginUrl,
    request: { method: res.method, pathAndQuery: res.pathAndQuery },
  })
  return sig.expired && sig.reason !== 'http_401'
}

/** One fact-logged exchange as the live role-denial ledger witnesses it (C62: ordered by the fact log's `seq`). */
export interface LiveRoleDenialWitness {
  readonly factLogSeq: number
  readonly exchangeId: string
  readonly res: BrokerExchangeResult
  readonly sent: Pick<BrokerHttpRequest, 'pathAndQuery'>
  readonly actorPersona: string | null
  readonly actorTenant: string | null
  readonly loginUrl: string | null
  readonly dispatchedAfter: number
  readonly requestBody: string | null
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly responseBody: string
  readonly traceBody: string
}

/** The ledger a hop of `universe` feeds: the canonical one, or its own fork's (`null`: no round opened that one). */
export function roleDenialLedgerOf(
  sink: LiveRoleDenialSink,
  universe: EgressUniverse,
): LiveRoleDenialLedger | null {
  switch (universe.kind) {
    case 'canonical':
      return sink.ledger
    case 'fork':
      return sink.ledger.forks.ledgerOf(universe.forkId)
    default:
      return assertNever(universe)
  }
}

/** The broker put a token header on an earlier request of this exchange, but not on the last one (a followed redirect). */
const isCsrfHeaderSentEarlier = (res: BrokerExchangeResult): boolean =>
  (res.csrfWireCarriers ?? []).includes('header') && !res.csrfWireBinding?.headerName

/**
 * C62: feed one fact-logged exchange to the live role-denial ledger.
 *
 * C2-W0 M1 (E1): the ledger is CANONICAL-universe custody. A prove-host fork-dial hop (`kovo.fork`) reached a lab fork
 * whose grants and denials never happened on the live target, yet its exchange records the canonical origin: it never
 * enters any canonical ledger plane (pairs, liveness windows, identities, soft candidates, veto transcript), so a
 * fork-made refusal or grant never becomes a live RBAC premise. Each excluded hop counts
 * `rbac.live_denial_ledger.fork_excluded`; it feeds only its own fork's ledger, when the proof round on it opened one.
 */
export function recordLiveRoleDenialWitness(
  sink: LiveRoleDenialSink,
  universe: EgressUniverse,
  trace: { count(counter: SeamCounter): void },
  w: LiveRoleDenialWitness,
): void {
  if (universe.kind === 'fork') trace.count('rbac.live_denial_ledger.fork_excluded')
  const { res, sent, actorPersona } = w
  roleDenialLedgerOf(sink, universe)?.recordExchange({
    hostOrder: { kind: 'fact_log', seq: w.factLogSeq },
    exchangeId: w.exchangeId,
    origin: res.origin,
    method: res.method,
    pathAndQuery: sent.pathAndQuery,
    status: res.status,
    credKey: actorPersona,
    tenant: w.actorTenant,
    dispatchedAfter: w.dispatchedAfter,
    // The headers on the wire: the broker adds the anti-forgery carrier after the caller's own.
    requestHeaders: res.reqHeaders,
    csrfHeaderSentEarlier: isCsrfHeaderSentEarlier(res),
    requestBody: w.requestBody,
    responseHeaders: w.responseHeaders,
    responseBody: w.responseBody,
    attestedAuthHeaders: res.wireCredentialProvenance?.vaultHeaderNames ?? [],
    session: sessionReadingOf(
      sessionExpiredOf(res, w.responseHeaders, w.traceBody, w.loginUrl),
      actorPersona ? (res.credentialFingerprint ?? null) : null,
    ),
  })
}
