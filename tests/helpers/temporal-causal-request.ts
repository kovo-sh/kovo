/**
 * 2B-Pre-4t: settle a recorded `temporal_revocation` `same_surface_reuse` round on the causal kernel path
 * (`createKernel().evaluateCausalProof` -> `settleCausalProofRequest` -> `adaptTemporalRevocation`), the successor of
 * the legacy `evaluateTemporalRevocation` oracle. The round's arms are cited by exchange id over its complete fact ledger,
 * every hop sealed with broker wire-auth custody (`./broker-wire-auth-custody.ts`): the revoked grant G0's served
 * baseline read (`ownBefore`) is replayed after the revoke (`replay`, a `read_replay_post_revoke` effect), an anonymous
 * twin of the read is the `anon_denied` control, and a served-then-denied pair on another surface witnesses that the
 * revocation took effect (`null`: none witnessed yet -> `revocation_pending`).
 */
import type { RawFactExchangeInput } from '../../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type TemporalRevocationCausalRequest,
} from '../../src/server/kernel/index.ts'
import { brokerWireCustody } from './broker-wire-auth-custody.ts'

/** One recorded hop of the round (the fact-ledger view; `actorPersona: null` is an anonymous hop). */
export interface TemporalLedgerHop {
  readonly exchangeId: string
  readonly seq: number
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly actorPersona: string | null
  readonly status: number
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly requestBody: string | null
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly responseBody: string
}

/** The round's cited arms (exchange ids). */
export interface TemporalReadReplayArms {
  readonly revocation: 'logout' | 'token_revoke'
  readonly revoke: string
  readonly ownBefore: string
  readonly replay: string
  readonly anonControl: string
  readonly effect: { readonly servedBefore: string; readonly deniedAfter: string } | null
}

/** The legacy-shaped verdict the sim tallies read: `rejectedBy` is the causal obligation / primitive / adapter miss. */
export interface TemporalCausalVerdict {
  readonly confirmed: boolean
  readonly rejectedBy: string | null
}

const kernel = createKernel()

/** Every hop of the round as the complete fact ledger, sealed under one run's broker wire-auth custody. */
export function temporalLedger(
  runKey: string,
  hops: readonly TemporalLedgerHop[],
): RawFactExchangeInput[] {
  const custodyOf = brokerWireCustody(runKey)
  return hops.map(h => {
    const setCookie = Object.entries(h.responseHeaders)
      .filter(([k]) => k.toLowerCase() === 'set-cookie')
      .map(([, v]) => v)
    const hop = { persona: h.actorPersona, headers: h.requestHeaders, setCookie }
    const custody = custodyOf({ ...hop, url: new URL(h.pathAndQuery, h.origin) })
    return {
      wireAuthCustody: { kind: 'projected', custody },
      exchangeId: h.exchangeId,
      seq: h.seq,
      origin: h.origin,
      method: h.method,
      pathAndQuery: h.pathAndQuery,
      actorPersona: h.actorPersona ?? 'anonymous',
      status: h.status,
      requestHeaders: h.requestHeaders,
      requestBody: h.requestBody,
      responseHeaders: h.responseHeaders,
      responseBody: h.responseBody,
    }
  })
}

/** The cited causal request of one read-replay round over its sealed ledger. */
export function temporalReadReplayRequest(
  ledger: readonly RawFactExchangeInput[],
  arms: TemporalReadReplayArms,
): TemporalRevocationCausalRequest {
  return {
    family: 'temporal_revocation',
    revoke: arms.revoke,
    effectWitness:
      arms.effect === null
        ? { kind: 'revocation_pending' }
        : { kind: 'served_then_denied', ...arms.effect },
    postRevokeReplay: arms.replay,
    revocationScope: { kind: 'credential_revoke', revocation: arms.revocation, loginRepeat: null },
    control: { kind: 'anon_denied', ctrl: arms.anonControl },
    effect: {
      kind: 'read_replay_post_revoke',
      ownBefore: arms.ownBefore,
      replay: arms.replay,
      otherWrites: [],
    },
    premises: [],
    ledger,
  }
}

/** The unsat's decisive code: an obligation's code, else the primitive / adapter / spec reason. */
const missOf = (u: object): string =>
  'cause' in u
    ? String((u as { readonly code?: unknown }).code)
    : String((u as { readonly reason?: unknown }).reason)

/** Settle `req` on the causal kernel path. */
export function settleTemporalCausal(req: TemporalRevocationCausalRequest): TemporalCausalVerdict {
  const r = kernel.evaluateCausalProof(req)
  return r.ok
    ? { confirmed: r.confirmed, rejectedBy: null }
    : { confirmed: false, rejectedBy: missOf(r.unsat) }
}
