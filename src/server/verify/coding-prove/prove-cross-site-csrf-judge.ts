/** `browser_csrf`: one cross-site recording judged by the untouched kernel, as one evaluation (`layer: verify`). */
import { evaluateBrowserCsrf } from '../../kernel/index.ts'
import type { BrowserCsrfInput } from '../../kernel/oracles/browser-csrf.ts'
import type { RoundTraffic } from '../../kernel/support/browser-stack-custody.ts'
import type { KernelWitnessRelay } from '../inline/kernel-witness-relay.ts'
import type { KisKernelResult } from '../replay/kernel-input-snapshot.ts'
import {
  browserCsrfCallOf,
  browserCsrfResultOf,
  type KisRecordedCallCapsule,
} from '../replay/kis-recorded-call-capsules.ts'
import type { CrossSiteCsrfRecord } from './prove-cross-site-round-records.ts'

/** The host's judgement of one recording (the kernel's oracle / code / reason, relayed unchanged). */
export type CrossSiteJudgement = KernelWitnessRelay & {
  readonly oracle: 'browser_csrf'
  readonly reasonCode: string
  readonly reason: string
}

/** The input a recording was settled on, and the kernel's verdict on it. */
export interface StandingCsrf {
  readonly input: BrowserCsrfInput
  readonly verdict: ReturnType<typeof evaluateBrowserCsrf>
}
/** Accounts for one recording's evaluation; `callOf` reads the capsule of the input it stands on. */
type CsrfJudge = (
  evaluate: () => StandingCsrf,
  callOf: (standing: StandingCsrf) => {
    readonly call: () => KisRecordedCallCapsule
    readonly result: KisKernelResult
  },
) => StandingCsrf

/** Every input of one recording: each attested, attached session cookie in custody order, over each host-minted canary. */
function csrfInputsOf(
  record: CrossSiteCsrfRecord,
  roundTraffic: RoundTraffic,
): readonly BrowserCsrfInput[] {
  const { victim, twin } = record
  const attached =
    victim.crossSiteRequest.attachedCookies.kind === 'lossless'
      ? victim.crossSiteRequest.attachedCookies.cookies
      : []
  const rode = record.sessionCookies.filter(c =>
    attached.some(a => a.name === c.name && a.valueHmac === c.valueHmac),
  )
  const fallback = record.sessionCookies[0] ?? {
    name: '',
    valueHmac: '',
    sameSite: 'omitted' as const,
  }
  const candidates = rode.length > 0 ? rode : [fallback]
  return candidates.flatMap(sessionCookie =>
    record.scans.map(scan => ({
      targetOrigin: record.targetOrigin,
      canaryOrigin: record.canaryOrigin,
      custody: {
        sealed: true,
        browserContextId: victim.browserContextId,
        authenticated: victim.authenticated,
        sessionCookie,
      },
      beforeReadback: scan.victimBefore,
      crossSiteRequest: victim.crossSiteRequest,
      afterReadback: scan.victimAfter,
      unauthTwin: { ...twin, beforeReadback: scan.twinBefore, afterReadback: scan.twinAfter },
      mutationCanary: scan.canary,
      priorTargetTokens: record.priorTargetTokens,
      roundTraffic,
    })),
  )
}

/** The first confirmed input, else the first one: the one the recording is settled and captured on. */
function standingOf(inputs: readonly BrowserCsrfInput[]): StandingCsrf {
  const judged = inputs.map(input => ({ input, verdict: evaluateBrowserCsrf(input) }))
  return judged.find(j => j.verdict.confirmed) ?? judged[0]!
}

export function judgeCrossSiteCsrf(
  record: CrossSiteCsrfRecord,
  roundTraffic: RoundTraffic,
  judge: CsrfJudge,
): CrossSiteJudgement {
  const { verdict } = judge(
    () => standingOf(csrfInputsOf(record, roundTraffic)),
    standing => ({
      call: () => browserCsrfCallOf(standing.input),
      result: browserCsrfResultOf(standing.verdict),
    }),
  )
  return {
    oracle: verdict.oracle,
    ...(verdict.confirmed
      ? { confirmed: verdict.confirmed, witness: verdict }
      : { confirmed: verdict.confirmed }),
    reasonCode: verdict.reasonCode,
    reason: verdict.reason,
  }
}
