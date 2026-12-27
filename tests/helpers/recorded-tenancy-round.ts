/**
 * A recorded tenancy round as Tier 1 judges it today, for the cases the retired `tenancy_canary` kernel confirmed or
 * rejected (`AKS-M4-READ-IDOR: a`, `AUTH-KERNEL-SIMPLIFICATION-H2-WRITES: a`):
 *  - an anonymous read is the kernel's `evaluateAnonymousPrivateRead` (CWE-306);
 *  - every other round goes through the production projector (`buildAuthzEffectInput`) and the unchanged effect core, so
 *    each recorded clean twin still guards the core that replaced the kernel. A served foreign effect nobody was
 *    refused is an open policy, argued by Tier 2.
 */
import {
  settleAuthzEffect,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
  type TenancyCanaryVerdict,
} from '../../src/server/kernel/index.ts'
import { evaluateAnonymousPrivateRead } from '../../src/server/kernel/oracles/missing-authentication-unauth-read.ts'
import { binaryExportPresence } from '../../src/server/kernel/support/response-leaves.ts'
import { rejectVerdict } from '../../src/server/kernel/support/tenancy-verdict.ts'
import { isAnonExchange } from '../../src/server/kernel/support/tenant-identity.ts'
import { EFFECT_POLICY_OPEN } from '../../src/server/core/ports/reject-reason-codes.ts'
import { buildAuthzEffectInput } from '../../src/server/verify/coding-prove/projector/authz-effect-input.ts'
import { exchangeIsPostRedirectGet } from '../../src/server/kernel/support/typed-outcome.ts'
import { isHttp2xx } from '../../src/server/verify/coding-prove/prove-request-targets.ts'
import { sealRecordedRound } from './recorded-role-round.ts'

/** Every exchange of the round once, by id, in the order its arms were recorded (a prior-run grant is no hop of it). */
function hopsOf(input: TenancyCanaryInput): TenancyCanaryExchange[] {
  const byId = new Map<string, TenancyCanaryExchange>()
  for (const e of [
    input.victimSetupExchange,
    input.attackerBaselineExchange,
    input.beforeReadExchange,
    input.probeExchange,
    input.afterReadExchange,
    ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []),
    ...(input.transcript ?? []),
  ])
    if (e && !byId.has(e.exchangeId)) byId.set(e.exchangeId, e)
  return [...byId.values()]
}

/** The authenticated round on the effect core: `confirmed`, `effect_policy_open`, or the core's own refusal. */
function judgeOnEffectCore(input: TenancyCanaryInput): TenancyCanaryVerdict {
  const { mode, probeExchange: probe } = input
  const rejected = (code: string, reason: string) =>
    rejectVerdict(mode === 'derived_copy' ? 'unknown' : mode, code, reason)
  const round = sealRecordedRound({
    exchanges: hopsOf(input).map(e => ({ ...e, actorRole: e.actorRole ?? null })),
    probeId: probe.exchangeId,
    canaries: input.hostMintLedger.map(m => m.canary).filter(c => c.length > 0),
  })
  if (typeof round === 'string') return rejected('unsealed_round', round)
  const build = buildAuthzEffectInput(round, {
    kind: 'unattested',
    persona: probe.actorPersona ?? '',
  })
  // As the standing settlement reads it (a hand-built round may record the decoded body alone).
  const canary = input.victimCanary ?? ''
  const exported = binaryExportPresence(probe.responseBinary, canary)
  const isShown =
    mode !== 'read' ||
    [probe.responseBody ?? '', JSON.stringify(probe.responseJson ?? '')].some(b =>
      b.includes(canary),
    ) ||
    exported === 'present'
  const unshown =
    probe.responseBinary && exported !== 'absent'
      ? 'canary_absence_unobservable'
      : 'canary_absent_from_probe_data'
  const open = (reason: string) =>
    isShown ? rejected(EFFECT_POLICY_OPEN, reason) : rejected(unshown, reason)
  if (build.kind !== 'input') {
    // The standing settlement (`prove-tenancy-standing.ts`): a probe the target never served leaves no policy open.
    const isServed =
      isHttp2xx(probe.status) ||
      (mode !== 'read' && exchangeIsPostRedirectGet({ ...probe, requestBody: null }))
    return isServed ? open(build.reason) : rejected('probe_not_ok_or_empty_data', build.reason)
  }
  const settled = settleAuthzEffect(build.input)
  if (settled.kind === 'effect_policy_open') return open(settled.reason)
  const { verdict } = settled
  return verdict.confirmed
    ? { ...rejected('confirmed', verdict.reason), confirmed: true, rejectedBy: null }
    : rejected(verdict.rejectedBy ?? 'unnamed_refusal', verdict.reason)
}

/** The round claims an anonymous read, the one tenancy claim the kernel still judges by itself. */
export const isAnonymousReadRound = (input: TenancyCanaryInput): boolean =>
  input?.mode === 'read' && !!input.probeExchange && isAnonExchange(input.probeExchange)

export function judgeRecordedTenancy(input: TenancyCanaryInput): TenancyCanaryVerdict {
  return isAnonymousReadRound(input)
    ? evaluateAnonymousPrivateRead(input)
    : judgeOnEffectCore(input)
}
