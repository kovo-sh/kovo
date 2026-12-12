/**
 * C60-S8a: the `HostFactLog` -> `EvidenceView` seal boundary (D1). Pure, sync, zero-I/O.
 *
 * Only host-attested exchanges are sealed into the live view:
 *   - every exchange of an in-process log (this host recorded it through `recordExchange`);
 *   - an exchange of a rebuilt log (`HostFactLog.fromTranscript` / `fromTranscriptStore`) whose SOURCE transcript
 *     entry carries a host signature that verifies under the caller's signing key.
 * Everything else (an unsigned rebuilt record, a signature with no key to check it, a forged signature) stays a
 * value-less `Claimed` box: it can veto, never credit. A rebuilt log's own re-signing never attests.
 *
 * The view gets order only from the host clock window (`getExchangeTiming`) and the log's completion rank: no raw
 * `seq` and no fabricated stamp crosses this boundary. Offline corpus fixtures keep using the test-only
 * `sealOfflineSnapshotForTests` minter (`scripts/brand-registry.json`), which production code can never reach.
 */
import type { Claimed } from '../shared/brands.ts'
import type { HostFactLog } from './host-fact-log.ts'
import { sealLiveEvidenceView, wrapClaim } from './kernel/evidence-view/seal.ts'
import type {
  EvidenceView,
  SealInputRequestedExchange,
  TimelineEpoch,
  WireBody,
} from './kernel/evidence-view/types.ts'
import { verifyHostRecordSignature } from './kernel/invariants/crypto-forgery.ts'

/** Why a rebuilt exchange stays a claim. */
export type HostFactClaimReason =
  | 'rebuilt_unsigned'
  | 'rebuilt_signature_unverifiable'
  | 'rebuilt_signature_invalid'

type HostFactAttestation =
  | { readonly kind: 'attested' }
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

const ATTESTED: HostFactAttestation = Object.freeze({ kind: 'attested' })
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
      return ATTESTED
    case 'rebuilt': {
      const source = custody.sourceSigned.get(exchangeId)
      if (source === undefined) return claim('rebuilt_unsigned')
      if (signingKey === null) return claim('rebuilt_signature_unverifiable')
      return verifyHostRecordSignature(source, signingKey)
        ? ATTESTED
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

const responseWireBody = (raw: string | null): WireBody =>
  raw === null
    ? { kind: 'absent' }
    : {
        kind: 'raw_wire',
        text: raw,
        wireBytes: Buffer.byteLength(raw, 'utf8'),
        // The log holds the content-decoded body, so a wire `Content-Length` never sizes it.
        declaredBytes: null,
        captureTruncated: false,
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
  const sealed: SealInputRequestedExchange[] = []
  const claimed = new Map<string, Claimed<HostFactClaimReason>>()
  const unplaced = new Set<string>()
  log.orderedExchanges().forEach((fact, rank) => {
    if (!isHostClockStamp(fact.timestampMs ?? fact.startedAt)) unplaced.add(fact.exchangeId)
    const attestation = attestationOf(log, fact.exchangeId, signingKey)
    if (attestation.kind === 'claimed') {
      claimed.set(fact.exchangeId, wrapClaim(attestation.reason))
      return
    }
    const timing = log.getExchangeTiming(fact.exchangeId)
    const windowed = timing?.kind === 'windowed' ? timing : null
    sealed.push({
      exchangeId: fact.exchangeId,
      epoch,
      seq: rank,
      sent: windowed?.startedAtMs ?? null,
      done: windowed?.endedAtMs ?? null,
      target: fact.pathAndQuery,
      // A null status is an exchange that never got a response.
      status: fact.status ?? 0,
      responseBody: responseWireBody(fact.rawResponseBody),
      request: {
        origin: fact.origin,
        method: fact.method,
        headers: fact.requestHeaders,
        attestedAuthHeaders: fact.wireCredentialProvenance?.vaultHeaderNames ?? [],
        body: fact.rawRequestBody,
      },
    })
  })
  return Object.freeze({ view: sealLiveEvidenceView(sealed), claimed, unplaced })
}

/** An exchange a verdict may credit: sealed into the view, never a claim. */
export function assessHostFactCredit(sealed: SealedHostFactEvidence, exchangeId: string): boolean {
  if (sealed.claimed.has(exchangeId)) return false
  const ref = sealed.view.ref(exchangeId)
  return !('suffix' in ref)
}
