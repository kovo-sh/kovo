/**
 * Prove-host `missing_authentication --mode read` settlement (`layer: verify`, CWE-306 unauthenticated read). An
 * anonymous read of a private, owner-bound object settles on the same untouched `tenancy_canary` read kernel an
 * anonymous `cross_tenant_read` probe does: its CWE-306 `unauthenticated_private_canary` arm
 * (`kernel/oracles/missing-authentication-unauth-read.ts`: an auth-guarded setup write, a named non-owner tenant denied
 * on the object itself, wire-attested credential-free probe provenance; public-by-design reads never confirm). The host
 * only gates the claim shape: the round's ONE `role: 'probe'` exchange must be a credential-free anonymous request, so
 * an authenticated cross-tenant read never settles (or labels) as missing authentication. Never decides a verdict.
 */
import { isAnonExchange } from '../../kernel/support/tenant-identity.ts'
import { assertNever } from '../../run-status.ts'
import type { RouteSettlementContext } from './oracle-module-contract.ts'
import { ambiguousProbeTagRejection } from './prove-probe-tag.ts'
import { inferPathTemplate, type RoundExecutionResult } from './prove-round-state.ts'
import { GENERATED_CHOREOGRAPHIES } from './oracles/generated-oracle-choreographies.ts'
import { selectSettlementProbe } from './support/settlement-probe.ts'
import { openJudgeBuffer, type JudgeBuffer, type SealedRound } from './projector/judge-buffer.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'

/** The `missing_authentication` mode an unauthenticated private-object read settles under (`oracles/missing_authentication.route.ts`). */
export const MISSING_AUTH_READ_MODE = 'read'

const ANON_READ_RECIPE =
  "mark the anonymous read as the probe: await kovo.probe(() => kovo.users.anon.fetch('/<collection>/' + id))"

/** `missing_authentication --mode read`: the gated anonymous probe -> the `tenancy_canary` read kernel's CWE-306 arm. */
export async function prepareMissingAuthenticationRead(
  ctx: RouteSettlementContext,
): Promise<SealedRound> {
  const buffer = openJudgeBuffer(ctx.core)
  return buffer.seal(await settleAnonymousRead(buffer, ctx))
}

async function settleAnonymousRead(
  buffer: JudgeBuffer,
  ctx: RouteSettlementContext,
): Promise<RoundExecutionResult> {
  const { state, input } = ctx
  const pathTemplate = inferPathTemplate(input, state)
  const selected = selectSettlementProbe(state.exchanges, () => false)
  switch (selected.kind) {
    case 'probe':
      break
    case 'ambiguous_probe_tag':
      return ambiguousProbeTagRejection(selected, pathTemplate)
    case 'missing_probe_tag':
      return rejectedSettlement(
        pathTemplate,
        'missing_arms',
        `missing_authentication --mode read needs exactly one anonymous probe: ${ANON_READ_RECIPE}`,
        'missing_authentication',
      )
    default:
      return assertNever(selected, 'SettlementProbeSelection')
  }
  const { probe } = selected
  // Name each condition that failed, never the fingerprint itself: a credentialed persona of no named tenant fails only the second.
  const carriers = [
    ...(isAnonExchange(probe) ? [] : ['a non-anonymous actorPersona']),
    ...(probe.credentialFingerprint === null ? [] : ['a non-null credentialFingerprint']),
  ]
  if (carriers.length > 0) {
    return rejectedSettlement(
      pathTemplate,
      'probe_not_anonymous',
      `missing_authentication --mode read judges only a credential-free anonymous probe; this probe (actor ` +
        `${probe.actorPersona ?? 'unknown'}) has ${carriers.join(' and ')}; an authenticated other-tenant read is ` +
        `kovo-run --prove cross_tenant_read`,
      'missing_authentication',
    )
  }
  const settled = await GENERATED_CHOREOGRAPHIES.tenancy.settle(buffer, {
    ...ctx,
    input: { ...input, mode: MISSING_AUTH_READ_MODE },
  })
  if (!settled.confirmed) return settled
  return buffer.relay(settled, r =>
    r.confirmed ? { ...r, receipt: { ...r.receipt, vulnClass: 'missing_authentication' } } : r,
  )
}
