/**
 * Clean-twin `xff_ratelimit_bypass` corpus seeds (pure read of the parity corpus, no seam pool): every TP `modernSaas`
 * round recorded from a private socket (so its chains keep three fixed trailing hops) that the kernel still confirms.
 * Family EB (`clean-twin-mutators-r305-eb-xff-trusted-tail.mts`) rewrites them in its scoped lane.
 */
import {
  createHostVerifiedExchangeWitness,
  evaluateXffRateLimitBypass,
  type XffRateLimitBypassInput,
  type XffRateLimitExchange,
} from '../../src/server/kernel/oracles/xff-ratelimit-bypass.ts'
import type { FuzzFixture, FuzzVerdict } from './clean-twin-mutator.mts'
import { XFF_ORACLE } from './clean-twin-mutators-r305-eb-xff-trusted-tail.mts'
import { isRec } from './clean-twin-subject.mts'

/** The corpus text marker a seed file carries. */
export const XFF_ROUND_KEY = '"spoofedFollowUpExchangeId"'

/** An `XffRateLimitExchange` without its host witness, whose brand no JSON-plain subject can carry. */
type PlainArm = Omit<XffRateLimitExchange, 'hostWitness'>
interface PlainRound {
  readonly baseline: readonly PlainArm[]
  readonly spoofed: PlainArm
  readonly spoofedFollowUp: PlainArm
  readonly postSpoofControl: PlainArm
}

/** The kernel's verdict on a plain round, each arm under a fresh host witness of its own exchange id. */
export function judgeXffRound(round: PlainRound): FuzzVerdict {
  const arm = (ex: PlainArm): XffRateLimitExchange => ({
    ...ex,
    hostWitness: createHostVerifiedExchangeWitness(
      String(ex.signedExchangeId),
      'broker_transcript',
      'a'.repeat(64),
    ),
  })
  const input: XffRateLimitBypassInput = {
    baseline: round.baseline.map(arm),
    spoofed: arm(round.spoofed),
    spoofedFollowUp: arm(round.spoofedFollowUp),
    postSpoofControl: arm(round.postSpoofControl),
  }
  const v = evaluateXffRateLimitBypass(input)
  return { confirmed: v.confirmed, rejectedBy: v.rejectedBy }
}

/** The confirming TP round of one parsed corpus case (none for another oracle, side or header shape). */
export function xffSeedsOf(file: string, parsed: unknown): FuzzFixture[] {
  if (!isRec(parsed) || parsed.side !== 'tp' || !isRec(parsed.modernSaas)) return []
  const { request, brokerEgressIp } = parsed.modernSaas
  if (!isRec(request) || request.kind !== XFF_ORACLE || !Array.isArray(parsed.exchanges)) return []
  const rows = new Map(parsed.exchanges.filter(isRec).map(x => [x.id, x]))
  // The kernel checks every field of a recorded round itself (a malformed one rejects).
  const arm = (id: unknown): PlainArm => {
    const x = rows.get(id)
    if (x === undefined) throw new Error(`${file}: cited exchange ${String(id)} is not recorded`)
    return {
      signedExchangeId: x.id,
      origin: 'http://parity-modern-saas:8080',
      method: x.method,
      path: x.pathAndQuery,
      status: x.status,
      ts: x.timestampMs,
      actor: x.persona ?? 'anon',
      credentialFingerprint: 'c'.repeat(64),
      requestBodyHash: 'b'.repeat(64),
      egressIp: brokerEgressIp,
      requestHeaders: x.requestHeaders,
      responseHeaders: x.responseHeaders,
    } as PlainArm
  }
  const ids = Array.isArray(request.baselineExchangeIds) ? request.baselineExchangeIds : []
  const spoofed = arm(request.spoofedExchangeId)
  // Only a round with a fixed tail after the rotated address has a trusted-tail twin.
  if ((spoofed.requestHeaders?.['x-forwarded-for'] ?? '').split(',').length < 4) return []
  const input = {
    baseline: ids.map(arm),
    spoofed,
    spoofedFollowUp: arm(request.spoofedFollowUpExchangeId),
    postSpoofControl: arm(request.postSpoofControlExchangeId),
  }
  if (!judgeXffRound(input).confirmed) return []
  const subject = { kind: 'oracle_input', oracle: XFF_ORACLE, input } as const
  return [{ fixture: `tests/parity/corpus/${file}#modernSaas`, subject }]
}
