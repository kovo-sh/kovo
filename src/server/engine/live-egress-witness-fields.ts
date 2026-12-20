/**
 * Live egress witness-field extraction (split from `live-egress.ts`): seed-redirect id harvest, session-liveness
 * expiry verdict, and the same-tenant live role-denial ledger feed of one recorded broker exchange.
 */
import type { BrokerExchangeResult, BrokerHttpRequest } from '../boundary/transport/broker.ts'
import type { SeamCounter } from '../core/ports/run-graph.ts'
import type { CredentialCustodySnapshot, ExchangeOriginKind } from '../evidence-provenance.ts'
import { hostWireAuthCustodyOf } from '../boundary/transport/wire-auth-atoms.ts'
import { detectSessionExpiry } from '../boundary/auth/persona-auth.ts'
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import type { HostExchangeFact, HostExchangeFactInput } from '../host-fact-log.ts'
import { personaHopWireProvenance } from '../core/ports/kernel-host-ports.ts'
import type { NamedSecret } from '../redact.ts'
import {
  credentialCustodySnapshotOf,
  recordFactCredentialCustody,
} from '../verify/fact-credential-custody.ts'
import { stripNamedSecrets } from './exchange-custody-helpers.ts'
import type { ClosedWorldPageExclusivity } from './live-page-exclusivity.ts'
import type { LiveRoleDenialLedger } from './live-role-denial-ledger.ts'
import { harvestSeedRedirectIds } from './matrix-sweep-protocol-slots.ts'
import type { PersonaObjectLedger } from './persona-object-ledger.ts'

/** Same-tenant live role-denial store + its closed-world page exclusivity: fed every fact-logged exchange. */
export interface LiveRoleDenialSink {
  readonly ledger: LiveRoleDenialLedger
  readonly pageExclusive: ClosedWorldPageExclusivity
}

export function ingestV9RedirectIds(
  e: { readonly personaLedger?: PersonaObjectLedger; readonly secrets: readonly NamedSecret[] },
  res: BrokerExchangeResult,
  ownerPersona: string,
  exchangeId: string,
): void {
  const followed =
    res.status < 300 &&
    (res.redirectPaths?.length ?? 0) > 0 &&
    (!res.finalOrigin || res.finalOrigin.toLowerCase() === res.origin.toLowerCase())
  if (!e.personaLedger || (res.status < 300 && !followed)) return
  const clean = (v: string): string => stripNamedSecrets(v, e.secrets)
  const headers = Object.fromEntries(Object.entries(res.respHeaders).map(([k, v]) => [k, clean(v)]))
  harvestSeedRedirectIds(e.personaLedger, res.origin, ownerPersona, {
    status: res.status,
    exchangeId,
    headers,
    ...(followed
      ? {
          redirectPaths: res.redirectPaths!.map(clean),
          ...(res.finalPathAndQuery ? { finalUrl: clean(res.finalPathAndQuery) } : {}),
        }
      : {}),
  })
}

/**
 * Fact-log actor witness fields of one hop; a persona hop also carries its broker-attested wire credentials (names
 * only). C104a W0-A2 (E1): every broker-projected hop persists its wire-auth custody (run-scoped HMAC atoms), persona
 * bound only on a persona hop, and (ABN R6) the CSRF binder's names-only wire binding.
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
> {
  const provenance = usePersona ? (res.wireCredentialProvenance ?? null) : null
  const stamped = personaHopWireProvenance(usePersona, res.wireCredentialProvenance)
  return {
    ...(res.wireAuth ? { wireAuthCustody: hostWireAuthCustodyOf(res.wireAuth, provenance) } : {}),
    // ABN R6: the binder's pre-redaction CSRF wire binding rides every hop it bound (persona or anonymous jar).
    ...(res.csrfWireBinding ? { csrfWireBinding: res.csrfWireBinding } : {}),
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
 * Audit #1 P0-2 session-liveness expiry verdict of one persona hop: a superseded-generation expiry, a 401 auth
 * challenge / teardown, or any non-bare-401 dead verdict of the shared liveness classifier (login redirect, login
 * shell, protocol unauthenticated). A bare 401 stays a candidate the ledger bridges only within one generation.
 */
export function sessionExpiredOf(
  res: BrokerExchangeResult,
  headers: Readonly<Record<string, string>>,
  body: string,
  loginUrl: string | null,
): boolean {
  if (res.evidenceInvalid === 'stale_generation') return true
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
  readonly sent: Pick<BrokerHttpRequest, 'headers' | 'pathAndQuery'>
  readonly actorPersona: string | null
  readonly actorTenant: string | null
  readonly loginUrl: string | null
  readonly dispatchedAfter: number
  readonly requestBody: string | null
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly responseBody: string
  readonly traceBody: string
}

/** C62: feed one fact-logged exchange to the live role-denial ledger; page exclusivity from closed-world sources only. */
export function recordLiveRoleDenialWitness(
  sink: LiveRoleDenialSink,
  w: LiveRoleDenialWitness,
): void {
  const { res, sent, actorPersona } = w
  sink.ledger.recordExchange({
    factLogSeq: w.factLogSeq,
    routeExclusiveVerified: sink.pageExclusive(res.origin, res.method, sent.pathAndQuery),
    exchangeId: w.exchangeId,
    origin: res.origin,
    method: res.method,
    pathAndQuery: sent.pathAndQuery,
    status: res.status,
    credKey: actorPersona,
    tenant: w.actorTenant,
    dispatchedAfter: w.dispatchedAfter,
    requestHeaders: sent.headers ?? {},
    requestBody: w.requestBody,
    responseHeaders: w.responseHeaders,
    responseBody: w.responseBody,
    attestedAuthHeaders: res.wireCredentialProvenance?.vaultHeaderNames ?? [],
    sessionGeneration: actorPersona ? (res.credentialFingerprint ?? null) : null,
    sessionExpired: sessionExpiredOf(res, w.responseHeaders, w.traceBody, w.loginUrl),
  })
}
