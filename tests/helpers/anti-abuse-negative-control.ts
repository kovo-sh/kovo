/**
 * Test double of the host's `anti_abuse_parity` readback liveness bracket (`prove-anti-abuse-readback-control.ts`):
 * the negative control (the readback replayed with its token swapped, in request headers only, for a deterministic
 * shape-alike stand-in: each shaped char rotated within its kernel shape alphabet), then the liveness replay (the
 * readback resent verbatim, answered like the readback). A `token_bound` route refuses the control (`401`); a
 * `token_ignoring` route (a public profile, an echo of the principal or a control id in any spelling) answers it alike.
 */
import assert from 'node:assert/strict'
import { EFFECT_POLICY_OPEN } from '../../src/server/core/ports/reject-reason-codes.ts'
import * as kernelFacade from '../../src/server/kernel/index.ts'
import type {
  AntiAbuseExchange,
  AntiAbuseParityInput,
} from '../../src/server/verify/coding-prove/oracles/anti-abuse-parity.variant.ts'
import * as variantModule from '../../src/server/verify/coding-prove/oracles/anti-abuse-parity.variant.ts'
import { tokenShapeAlphabet } from '../../src/server/kernel/support/anti-abuse-readback-control.ts'
import { settlePreparedAntiAbuse } from '../../src/server/verify/coding-prove/projector/anti-abuse-settlement.ts'
import { testProveHostCore } from './prove-host-test-ports.ts'

export type ReadbackRoute = 'token_bound' | 'token_ignoring'

/** The host stand-in for `token`: every shaped char rotated to the next char of its alphabet, others verbatim. */
export function foreignTokenOf(token: string): string {
  let out = ''
  for (const c of token) {
    const a = tokenShapeAlphabet(c)
    out += a === null ? c : a[(a.indexOf(c) + 1) % a.length]!
  }
  return out
}

/** `rb` resent `ticks` host ticks (and seconds) after it under `suffix` (same request and answer). */
const resent = (rb: AntiAbuseExchange, suffix: string, ticks: number): AntiAbuseExchange => ({
  ...rb,
  exchangeId: `${rb.exchangeId}-${suffix}`,
  seq: rb.seq + ticks,
  ...(rb.timestampMs != null ? { timestampMs: rb.timestampMs + ticks * 1000 } : {}),
})

/** The host negative control of `rb` (sealed one host tick and one second after it). */
export function negativeControlOf(
  rb: AntiAbuseExchange,
  token: string,
  route: ReadbackRoute,
): AntiAbuseExchange {
  const foreign = foreignTokenOf(token)
  const swap = (s: string) => s.split(token).join(foreign)
  return {
    ...resent(rb, 'negative-control', 1),
    requestHeaders: Object.fromEntries(
      Object.entries(rb.requestHeaders ?? {}).map(([k, v]) => [k, swap(v)]),
    ),
    ...(route === 'token_bound'
      ? {
          status: 401,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: '{"error":"invalid_token"}',
        }
      : {}),
  }
}

/** The host liveness replay of `rb`: resent verbatim two host ticks after it (after its negative control). */
export const livenessReplayOf = (rb: AntiAbuseExchange): AntiAbuseExchange =>
  resent(rb, 'liveness-replay', 2)

/** The kernel's `tokenReadback` input: the readback plus its host liveness bracket (pos -> neg -> pos2). */
export const readbackPair = (rb: AntiAbuseExchange, token: string, route: ReadbackRoute) => ({
  readback: rb,
  negativeControl: negativeControlOf(rb, token, route),
  livenessReplay: livenessReplayOf(rb),
})

type PinInput = Omit<AntiAbuseParityInput, 'authCustody'>
type RoundInput = PinInput & Partial<Pick<AntiAbuseParityInput, 'authCustody'>>
const finite = (xs: readonly unknown[]): number[] =>
  xs.filter((x): x is number => typeof x === 'number' && Number.isFinite(x))

/**
 * Corpus pins recorded before the liveness replay arm existed carry only `{ readback, negativeControl }`. Each gains
 * the host's verbatim liveness replay of its readback, host-ordered after every arm, so the pin still isolates its own
 * defect instead of failing on the missing arm. A pin that names `livenessReplay` (even `null`) keeps it as recorded.
 */
export function withLivenessReplay(input: PinInput): PinInput {
  const tr = input.tokenReadback
  if (!tr || Object.hasOwn(tr, 'livenessReplay')) return input
  const rb = tr.readback
  const arms = [...input.invalidBurst, input.validControl, rb, tr.negativeControl].filter(
    (a): a is AntiAbuseExchange => !!a && typeof a === 'object',
  )
  const after = (pick: (a: AntiAbuseExchange) => unknown, step: number) =>
    Math.max(0, ...finite(arms.map(pick))) + step
  const livenessReplay: AntiAbuseExchange = {
    ...rb,
    exchangeId: `${rb.exchangeId}-liveness-replay`,
    seq: after(a => a.seq, 1),
    ...(rb.timestampMs != null ? { timestampMs: after(a => a.timestampMs, 1000) } : {}),
    ...(rb.sentOrder != null ? { sentOrder: after(a => a.doneOrder, 1) } : {}),
    ...(rb.doneOrder != null ? { doneOrder: after(a => a.doneOrder, 2) } : {}),
  }
  return { ...input, tokenReadback: { ...tr, livenessReplay } }
}

/**
 * The Tier-1 `anti_abuse_parity` evaluator is deleted, so no recorded round can confirm: neither the kernel facade, its
 * bound instance nor the host variant spells it, and the host settlement leaves the sealed round `effect_policy_open`.
 * A trace with no valid control is never sealed (`missing_valid_control`), so only the first half applies to it.
 */
export function assertAntiAbuseUnconfirmable(input: RoundInput, label = 'anti-abuse round'): void {
  for (const surface of [kernelFacade, kernelFacade.createKernel(), variantModule])
    assert.equal('evaluateAntiAbuseParity' in surface, false, label)
  const control = input.validControl
  if (!control) return
  const out = settlePreparedAntiAbuse(testProveHostCore(), {
    kind: 'sealed',
    input: { authCustody: null, ...input },
    control,
    exchangeIds: [...input.invalidBurst, control].map(e => e.exchangeId),
  })
  assert.equal(out.confirmed, false, label)
  assert.equal(out.reasonCode, EFFECT_POLICY_OPEN, label)
  assert.equal(out.receipt, undefined, label)
}
