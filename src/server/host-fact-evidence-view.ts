/**
 * C60-S8a: the `HostFactLog` -> `EvidenceView` seal boundary (D1). Pure, sync, zero-I/O.
 *
 * Only host-attested exchanges are sealed into the live view:
 *   - every exchange of an in-process log (this host recorded it through `recordExchange`);
 *   - an exchange of a rebuilt log (`HostFactLog.fromTranscript`) whose SOURCE transcript
 *     entry carries a host signature that verifies under the caller's signing key.
 * Everything else (an unsigned rebuilt record, a signature with no key to check it, a forged signature) stays a
 * value-less `Claimed` box: it can veto, never credit. A rebuilt log's own re-signing never attests.
 *
 * The view gets order only from the host clock window (`getExchangeTiming`, or the signed source entry's window on a
 * rebuilt log) and the log's completion rank: no raw `seq` and no fabricated stamp crosses this boundary. Both recorded
 * header planes cross as wire lines (C63-W0F), and a response cut by the broker (`x-kovo-truncated`) or disagreeing
 * with its declared `Content-Length` (when no non-identity `Content-Encoding` applies) seals as a truncated capture
 * that never credits. On a rebuilt log, sealed headers, timing, clock placement and body come only from the verified
 * signed source entry (request body and `Set-Cookie` cut flag included), so an unsigned duplicate on the same exchange
 * id never shadows them. Offline corpus fixtures
 * keep using the test-only `sealOfflineSnapshotForTests` minter (`scripts/brand-registry.json`), which production code
 * can never reach.
 */
import type { Claimed } from '../shared/brands.ts'
import {
  signedEntryRequestBody,
  type HostFactLog,
  type HostFactLogCustody,
} from './host-fact-log.ts'
import { headerRecord, sealLiveEvidenceView, wrapClaim } from './kernel/evidence-view/seal.ts'
import type {
  EvidenceView,
  SealInputCarriedExchange,
  TimelineEpoch,
  WireHeaderLines,
} from './kernel/evidence-view/types.ts'
import { frameResponseWireBody } from './kernel/evidence-view/wire-completeness.ts'
import { verifyHostRecordSignature } from './kernel/invariants/crypto-forgery.ts'
import { BROKER_CUT_MARK_HEADER } from './core/http/stream-horizon.ts'

/** Why a rebuilt exchange stays a claim. */
export type HostFactClaimReason =
  | 'rebuilt_unsigned'
  | 'rebuilt_signature_unverifiable'
  | 'rebuilt_signature_invalid'

type SignedSourceEntry =
  Extract<HostFactLogCustody, { readonly kind: 'rebuilt' }>['sourceSigned'] extends ReadonlyMap<
    string,
    infer Entry
  >
    ? Entry
    : never

type HostFactAttestation =
  | { readonly kind: 'attested'; readonly source: SignedSourceEntry | null }
  | { readonly kind: 'claimed'; readonly reason: HostFactClaimReason }

/**
 * A sealed host fact log: the view holds the attested exchanges; every other exchange is a claim. `unplaced` lists every
 * exchange (attested or claimed) with no positive host clock stamp: it has no place on the timeline, so no consumer may
 * hydrate it to a stand-in stamp that could tie or invert a strict `<` order check.
 */
export interface SealedHostFactEvidence {
  readonly view: EvidenceView
  readonly claimed: ReadonlyMap<string, Claimed<HostFactClaimReason>>
  readonly unplaced: ReadonlySet<string>
}

const IN_PROCESS_ATTESTED: HostFactAttestation = Object.freeze({ kind: 'attested', source: null })
const attestedSource = (source: SignedSourceEntry): HostFactAttestation =>
  Object.freeze({ kind: 'attested', source })
const claim = (reason: HostFactClaimReason): HostFactAttestation =>
  Object.freeze({ kind: 'claimed', reason })

function attestationOf(
  log: HostFactLog,
  exchangeId: string,
  signingKey: string | null,
): HostFactAttestation {
  const custody = log.custody()
  switch (custody.kind) {
    case 'in_process':
      return IN_PROCESS_ATTESTED
    case 'rebuilt': {
      const source = custody.sourceSigned.get(exchangeId)
      if (source === undefined) return claim('rebuilt_unsigned')
      if (signingKey === null) return claim('rebuilt_signature_unverifiable')
      return verifyHostRecordSignature(source, signingKey)
        ? attestedSource(source)
        : claim('rebuilt_signature_invalid')
    }
    default:
      return assertNeverCustody(custody)
  }
}

function assertNeverCustody(c: never): never {
  throw new TypeError(`unknown host fact log custody ${JSON.stringify(c)}`)
}

/** The `timestampMs` projection of `toHostSignedTranscript`, admitted only as a positive finite host clock stamp. */
const isHostClockStamp = (stamp: number | undefined): boolean =>
  typeof stamp === 'number' && Number.isFinite(stamp) && stamp > 0

const OMITTED_RESPONSE_PLANE: Readonly<Record<string, string>> = Object.freeze({})

/**
 * One wire line per recorded header entry, in recorded order: names keep their recorded spelling, so two case-variant
 * entries stay two lines and are never folded last-wins. An omitted (`null` / `undefined`) plane or a non-string value
 * leaves the whole plane unrecorded (`null`, matching the kernel seal's `headerLines`); only a recorded `{}` is an
 * observed empty plane (`[]`), so two arms with no recorded headers never bind on an absent header.
 */
const wireHeaderLines = (
  headers: Readonly<Record<string, unknown>> | null | undefined,
): WireHeaderLines | null => {
  if (headers === null || headers === undefined || typeof headers !== 'object') return null
  const lines: (readonly [string, string])[] = []
  for (const [name, value] of Object.entries(headers)) {
    const values: readonly unknown[] = Array.isArray(value) ? value : [value]
    for (const one of values) {
      if (one === null || one === undefined) continue
      if (typeof one !== 'string') return null
      lines.push(Object.freeze([name, one] as const))
    }
  }
  return Object.freeze(lines)
}

function timingWindowOf(
  log: HostFactLog,
  exchangeId: string,
  source: SignedSourceEntry | null,
): { readonly startedAtMs: number; readonly endedAtMs: number } | null {
  if (source === null) {
    const timing = log.getExchangeTiming(exchangeId)
    return timing?.kind === 'windowed' ? timing : null
  }
  const startedAtMs = source.startedAt ?? source.step.startedAt
  const endedAtMs = source.endedAt ?? source.step.endedAt
  if (
    typeof startedAtMs === 'number' &&
    Number.isFinite(startedAtMs) &&
    startedAtMs >= 0 &&
    typeof endedAtMs === 'number' &&
    Number.isFinite(endedAtMs) &&
    endedAtMs >= startedAtMs
  ) {
    return { startedAtMs, endedAtMs }
  }
  return null
}

/**
 * Seals the host-attested exchanges of `log` into a live `EvidenceView` and boxes the rest as claims. `signingKey` is
 * the verifier's key (`null` = none: a rebuilt log then attests nothing).
 */
export function sealHostFactEvidence(
  log: HostFactLog,
  signingKey: string | null,
): SealedHostFactEvidence {
  const epoch: TimelineEpoch = Object.freeze({ id: log.runId ?? 'host-fact-log' })
  const sealed: SealInputCarriedExchange[] = []
  const claimed = new Map<string, Claimed<HostFactClaimReason>>()
  const unplaced = new Set<string>()
  log.orderedExchanges().forEach((fact, rank) => {
    const attestation = attestationOf(log, fact.exchangeId, signingKey)
    // R3-05: for a rebuilt log, judge placement, headers, timing and body from the HMAC-verified source entry, never
    // from an unsigned duplicate fact that could shadow it on the same exchangeId.
    const source = attestation.kind === 'attested' ? attestation.source : null
    const clockStamp =
      source !== null
        ? (source.timestampMs ?? source.startedAt ?? source.step.startedAt)
        : (fact.timestampMs ?? fact.startedAt)
    if (!isHostClockStamp(clockStamp)) unplaced.add(fact.exchangeId)
    if (attestation.kind === 'claimed') {
      claimed.set(fact.exchangeId, wrapClaim(attestation.reason))
      return
    }
    const windowed = timingWindowOf(log, fact.exchangeId, source)
    const requestHeaders = wireHeaderLines(
      source !== null ? source.step.requestHeaders : fact.requestHeaders,
    )
    // systemic-26b15aeae5 is scoped to the request plane: an omitted response plane still seals as the producer's
    // pre-fix projection of an observed empty map (a cut entry always carries the broker cut mark), so body credit and
    // framing are unchanged. Sealing it unrecorded too is a follow-up that migrates json-only transcript fixtures.
    const responseHeaders = wireHeaderLines(
      (source !== null ? source.step.responseHeaders : fact.responseHeaders) ??
        OMITTED_RESPONSE_PLANE,
    )
    const target =
      source !== null ? (source.step.pathAndQuery ?? source.step.route ?? '/') : fact.pathAndQuery
    // A null status is an exchange that never got a response.
    const status = (source !== null ? source.step.status : fact.status) ?? 0
    // The sealed final-hop request line frames the response (RFC 9110), never an SDK helper argument.
    const method = source !== null ? (source.step.method || 'GET').toUpperCase() : fact.method
    // R3-05 (C63-W0F): the broker's cut mark, or an unreadable response header plane, is the capture's truncation state.
    const responseBody = frameResponseWireBody(
      source !== null ? source.step.body : fact.rawResponseBody,
      source !== null ? source.step.json : null,
      { method, status, target, requestHeaders, responseHeaders },
      responseHeaders === null,
    )
    sealed.push({
      exchangeId: fact.exchangeId,
      epoch,
      seq: rank,
      sent: windowed?.startedAtMs ?? null,
      done: windowed?.endedAtMs ?? null,
      target,
      status,
      responseBody,
      request: {
        origin: source !== null ? (source.origin ?? source.step.origin ?? '') : fact.origin,
        method,
        headers: headerRecord(requestHeaders),
        attestedAuthHeaders:
          (source !== null ? source.wireCredentialProvenance : fact.wireCredentialProvenance)
            ?.vaultHeaderNames ?? [],
        // CO-S1: a rebuilt exchange's request bytes and Set-Cookie cut come from the HMAC-verified source only.
        body: source !== null ? signedEntryRequestBody(source) : fact.rawRequestBody,
      },
      // DJ-RCP S0 (CE-21): a cut raw `Set-Cookie` line seals that header unobserved; never the body-cut mark.
      wire: {
        requestHeaders,
        responseHeaders,
        responseSetCookieTruncated:
          (source !== null
            ? source.responseSetCookieHeaderTruncated
            : fact.responseSetCookieHeaderTruncated) === true,
      },
    })
  })
  return Object.freeze({ view: sealLiveEvidenceView(sealed), claimed, unplaced })
}

/**
 * An exchange a verdict may credit: sealed into the view, never a claim, and never a response the capture cut (the bytes
 * past the cut are unobserved, so no value read from the kept prefix is attested). An absent body has nothing to cut.
 * A blind `304` (no matched issuing `200`) frames a complete envelope whose content was never observed: no credit.
 */
export function assessHostFactCredit(sealed: SealedHostFactEvidence, exchangeId: string): boolean {
  if (sealed.claimed.has(exchangeId)) return false
  const ref = sealed.view.ref(exchangeId)
  if ('suffix' in ref) return false
  const envelope = sealed.view.envelope(ref)
  if (envelope.kind === 'truncated') return false
  if (envelope.kind === 'complete' && 'suffix' in sealed.view.rawBodyText(ref, 'response'))
    return false
  if (envelope.kind === 'pre_parsed_lossy') {
    const marks = sealed.view.wireHeaders(ref, 'response', BROKER_CUT_MARK_HEADER)
    if (!Array.isArray(marks) || marks.length > 0) return false
  }
  return true
}
