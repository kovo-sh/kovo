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
import { settleTenancy } from './prove-tenancy-settlement.ts'
import { selectSettlementProbe } from './support/settlement-probe.ts'
import {
  newSettlementPlan,
  sealRelay,
  sealRound,
  type SealedRound,
  type SettlementPlan,
} from './projector/sealed-settlement.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'

/** The `missing_authentication` mode an unauthenticated private-object read settles under (`oracle-spec-authz-rows.ts`). */
export const MISSING_AUTH_READ_MODE = 'read'

const ANON_READ_RECIPE =
  "mark the anonymous read as the probe: await kovo.prove({ probe: () => kovo.users.anon.fetch('/<collection>/' + id) })"

/** `missing_authentication --mode read`: the gated anonymous probe -> the `tenancy_canary` read kernel's CWE-306 arm. */
export async function prepareMissingAuthenticationRead(
  ctx: RouteSettlementContext,
): Promise<SealedRound> {
  const plan = newSettlementPlan(ctx.core)
  return sealRound(plan, await settleAnonymousRead(plan, ctx))
}

async function settleAnonymousRead(
  plan: SettlementPlan,
  ctx: RouteSettlementContext,
): Promise<RoundExecutionResult> {
  const { core, state, input, usedPlaintexts } = ctx
  const pathTemplate = inferPathTemplate(input, state.exchanges)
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
  if (!isAnonExchange(probe) || probe.credentialFingerprint !== null) {
    return rejectedSettlement(
      pathTemplate,
      'probe_not_anonymous',
      `missing_authentication --mode read judges only a credential-free anonymous probe (probe actor ` +
        `${probe.actorPersona ?? 'unknown'}); an authenticated other-tenant read is kovo-run --prove cross_tenant_read`,
      'missing_authentication',
    )
  }
  const settled = await settleTenancy(
    plan,
    core,
    state,
    { ...input, mode: MISSING_AUTH_READ_MODE },
    {
      kind: 'enabled',
      usedPlaintexts,
    },
  )
  if (!settled.confirmed) return settled
  return sealRelay(plan, settled, r => ({
    ...r,
    receipt: { ...r.receipt, vulnClass: 'missing_authentication' },
  }))
}
