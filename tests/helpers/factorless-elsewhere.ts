/**
 * The control that every in-session `step_up_bypass` confirmation needs: the same user sent another action without a
 * code before the whole round, and was refused with a request for the factor (kernel `ruleSignInGrace`). Synthetic only.
 */
import type { HostExchangeFact } from '../../src/server/host-fact-log.ts'
import type { StepArm, StepUpArm } from '../../src/server/kernel/oracles/protocol-state.ts'

const ELSEWHERE = {
  exchangeId: 'guarded-factorless',
  method: 'POST',
  pathAndQuery: '/sessions/revoke-others',
  status: 403,
} as const
const REFUSED = '{"error":"code_required"}'
const asking = (factor: string) => ({ 'content-type': 'application/json', [factor]: 'required' })

/** The refused request as a kernel arm: `probe`'s user and session, sent at `seq` 0. */
export const factorlessElsewhereArm = (probe: StepUpArm, factor: string): StepUpArm => {
  const { requestJson: _sent, responseJson: _got, ...rest } = probe
  const at = typeof probe.startedAtMs === 'number' ? { startedAtMs: -10, endedAtMs: -5 } : {}
  const order = typeof probe.sentOrder === 'number' ? { sentOrder: 0, doneOrder: 1 } : {}
  return {
    ...{ ...rest, ...ELSEWHERE, ...at, ...order, seq: 0, stepUpFactor: 'omitted' },
    ...{ requestBody: '{}', responseHeaders: asking(factor), responseBody: REFUSED },
  }
}

interface Round {
  readonly factorlessProbe: StepArm
  readonly transcript: readonly StepArm[]
}

/** `round` with that control, in its slot and in the transcript. */
export function withFactorlessElsewhere<R extends Round>(
  round: R,
  factor: string,
): R & { readonly guardedFactorless: StepUpArm } {
  const guardedFactorless = factorlessElsewhereArm(round.factorlessProbe!, factor)
  return { ...round, guardedFactorless, transcript: [guardedFactorless, ...round.transcript] }
}

/** The same refused request as a host fact, answered before `probe`'s round began. */
export const factorlessElsewhereFact = (
  probe: HostExchangeFact,
  factor: string,
  span: readonly [number, number],
): HostExchangeFact => ({
  ...probe,
  ...ELSEWHERE,
  ...{ seq: 0, url: `${probe.origin}${ELSEWHERE.pathAndQuery}`, rawRequestBody: '{}' },
  ...{ requestHeaders: { 'content-type': 'application/json' }, responseHeaders: asking(factor) },
  ...{ rawResponseBody: REFUSED, startedAt: span[0], endedAt: span[1] },
  durationMs: span[1] - span[0],
})
