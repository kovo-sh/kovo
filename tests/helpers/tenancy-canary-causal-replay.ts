/**
 * P2-2C P-2b: replays one tenancy-pinned parity corpus capsule through the P-2a `tenancy_canary` causal effect.
 *
 * The capsule's exact v1 oracle input (`corpusTenancyInput`, the faithful `kernel-parity-pin` `tenancyVerdict` port),
 * with each unstamped legacy exchange given its sequential prove-host stamp (`stampHostOrderBySeq`), is sealed ONCE
 * through the oracle fact adapter (`buildOracleFactGraph`) and `projectFactEvidence`; its slots are then mapped onto the
 * effect's typed arms. The mapping decides nothing: every arm the v1 input lacks (no anonymous control, no write
 * readback, a mode the effect does not model, an arm the seal refuses) is a typed `unmapped` outcome, never a guess.
 */
import {
  evaluateTenancyCanaryEffect,
  type TenancyCanaryEffect,
  type TenancyCanaryMint,
} from '../../src/server/kernel/causal/effects/tenancy-canary-effect.ts'
import { sealLiveEvidenceView } from '../../src/server/kernel/evidence-view/seal.ts'
import { oracleFactId } from '../../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { buildOracleFactGraph } from '../../src/server/kernel/oracles/tenancy-visibility.ts'
import type { HostCanaryPurpose } from '../../src/server/kernel/support/formatted-canary-custody.ts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../../src/server/kernel/support/tenancy-types.ts'
import { UNATTESTED_TENANT_HIERARCHY } from '../../src/server/kernel/support/tenant-boundary-relation.ts'
import {
  projectFactEvidence,
  type CustodyArm,
} from '../../src/server/kernel/support/typed-outcome.ts'
import {
  corpusTenancyInput,
  stampHostOrderBySeq,
  type PinnedCorpusCase,
} from './ep-corpus-tenancy-input.ts'

/** Why a capsule never reached the effect (the v1 input has no arm the effect requires). */
export type TenancyReplayUnmapped =
  | { readonly kind: 'mode_outside_effect'; readonly mode: TenancyCanaryInput['mode'] }
  | { readonly kind: 'projection_refused' }
  | { readonly kind: 'arm_unsealed'; readonly slot: string }
  | { readonly kind: 'no_anchor' }
  | { readonly kind: 'no_anon_control' }
  /** The anonymous-labelled control carries a broker credential fingerprint the sealed fact never records. */
  | { readonly kind: 'anon_credentialed' }
  /** A recorded header plane repeats a name: the projection's case-folded facts have no single reading of it. */
  | { readonly kind: 'header_plane_repeated' }
  | { readonly kind: 'no_readback' }
  | { readonly kind: 'no_seed_mint' }
  | { readonly kind: 'seed_mint_ambiguous' }
  | { readonly kind: 'no_mutation_mint' }

export type TenancyCausalReplay =
  | { readonly kind: 'confirmed'; readonly entropyBits: number }
  | { readonly kind: 'rejected'; readonly rejectCode: string; readonly reason: string }
  | { readonly kind: 'unmapped'; readonly unmapped: TenancyReplayUnmapped }

const mintOf = (
  ledger: readonly HostCanaryMintRecord[],
  canary: string | undefined,
  purpose: HostCanaryPurpose,
): TenancyCanaryMint | null => {
  // Prefer the exact-purpose record; else the first record of that canary (a wrong purpose rejects in the effect).
  const hit =
    ledger.find(m => m.canary === canary && m.purpose === purpose) ??
    ledger.find(m => m.canary === canary)
  return hit === undefined
    ? null
    : {
        canary: hit.canary,
        ownerPersona: hit.ownerPersona,
        ownerTenant: hit.ownerTenant,
        purpose: hit.purpose,
        draw: hit.draw ?? null,
      }
}

/** Whether any exchange of the capsule carries a prove-host order stamp. */
const hostStamped = (i: TenancyCanaryInput): boolean =>
  [
    i.victimSetupExchange,
    i.beforeReadExchange,
    i.probeExchange,
    i.afterReadExchange,
    ...(i.anonExchanges ?? []),
    ...(i.controlExchanges ?? []),
    ...(i.transcript ?? []),
    ...i.priorRunGrants,
  ].some(ex => ex !== undefined && (ex.sentOrder !== undefined || ex.doneOrder !== undefined))

const unmapped = (u: TenancyReplayUnmapped): TenancyCausalReplay => ({
  kind: 'unmapped',
  unmapped: u,
})

/** The causal `tenancy_canary` verdict of one pinned corpus capsule (see the module doc). */
export const replayTenancyCanaryCausal = (c: PinnedCorpusCase): TenancyCausalReplay =>
  replayTenancyCanaryInput(corpusTenancyInput(c))

/** The causal `tenancy_canary` verdict of one v1 oracle input (a corpus capsule's, or a clean-twin mutant of it). */
export function replayTenancyCanaryInput(raw: TenancyCanaryInput): TenancyCausalReplay {
  // Lossless: seq stamps stand in for host order only in a wholly unstamped capsule; in a host-stamped one an unstamped
  // arm stays unplaced (its send time is unknown) and fails closed in the effect's `host_order_unstamped` seal.
  const input = hostStamped(raw) ? raw : stampHostOrderBySeq(raw)
  if (input.mode !== 'read' && input.mode !== 'write' && input.mode !== 'delete')
    return unmapped({ kind: 'mode_outside_effect', mode: input.mode })
  const anchorEx = input.victimSetupExchange ?? input.beforeReadExchange
  if (anchorEx === undefined) return unmapped({ kind: 'no_anchor' })
  const anonEx = input.anonExchanges?.[0]
  if (anonEx === undefined) return unmapped({ kind: 'no_anon_control' })
  if ((anonEx.credentialFingerprint ?? '').trim() !== '')
    return unmapped({ kind: 'anon_credentialed' })
  const readbackEx = input.mode === 'read' ? undefined : input.afterReadExchange
  if (input.mode !== 'read' && readbackEx === undefined) return unmapped({ kind: 'no_readback' })
  const beforeEx =
    input.mode === 'write' &&
    input.beforeReadExchange !== undefined &&
    input.beforeReadExchange.exchangeId !== anchorEx.exchangeId
      ? input.beforeReadExchange
      : undefined

  const all: TenancyCanaryExchange[] = [
    anchorEx,
    input.probeExchange,
    anonEx,
    ...(readbackEx ? [readbackEx] : []),
    ...(beforeEx ? [beforeEx] : []),
    ...(input.anonExchanges ?? []).slice(1),
    ...(input.controlExchanges ?? []),
    ...(input.transcript ?? []),
    ...input.priorRunGrants,
  ]
  const graph = buildOracleFactGraph(all)
  if (graph.integrity.repeatedHeaderExchangeIds.length > 0)
    return unmapped({ kind: 'header_plane_repeated' })
  const p = projectFactEvidence(graph.exchanges, sealLiveEvidenceView)
  if (p === null) return unmapped({ kind: 'projection_refused' })
  const armOf = (ex: TenancyCanaryExchange): CustodyArm | null => {
    const fact = graph.exchangesById.get(oracleFactId(ex))
    return fact === undefined ? null : p.arm(fact)
  }

  const anchor = armOf(anchorEx)
  const probe = armOf(input.probeExchange)
  const anonControl = armOf(anonEx)
  const readback = readbackEx ? armOf(readbackEx) : null
  const before = beforeEx ? armOf(beforeEx) : null
  if (anchor === null) return unmapped({ kind: 'arm_unsealed', slot: 'anchor' })
  if (probe === null) return unmapped({ kind: 'arm_unsealed', slot: 'probe' })
  if (anonControl === null) return unmapped({ kind: 'arm_unsealed', slot: 'anon' })
  if (beforeEx && before === null) return unmapped({ kind: 'arm_unsealed', slot: 'before' })

  const cited = new Set(
    [anchorEx, input.probeExchange, anonEx, readbackEx, beforeEx].flatMap(ex =>
      ex ? [oracleFactId(ex)] : [],
    ),
  )
  const windowEx = [
    ...(input.anonExchanges ?? []).slice(1),
    ...(input.controlExchanges ?? []),
    ...(input.transcript ?? []),
  ].filter(ex => !cited.has(oracleFactId(ex)))
  const window: CustodyArm[] = []
  for (const ex of windowEx) {
    const arm = armOf(ex)
    if (arm === null) return unmapped({ kind: 'arm_unsealed', slot: 'window' })
    if (!window.includes(arm)) window.push(arm)
  }
  const priorRunGrants: CustodyArm[] = []
  for (const ex of input.priorRunGrants) {
    const arm = armOf(ex)
    if (arm === null) return unmapped({ kind: 'arm_unsealed', slot: 'priorRunGrant' })
    priorRunGrants.push(arm)
  }

  const seed = mintOf(input.hostMintLedger, input.victimCanary, 'victim_seed')
  if (seed === null) return unmapped({ kind: 'no_seed_mint' })
  // The effect takes ONE seed mint: a ledger crediting the same canary to another owner has no unique seed (never a pick).
  if (
    input.hostMintLedger.some(
      r =>
        r.canary === seed.canary &&
        (r.ownerPersona !== seed.ownerPersona || r.ownerTenant !== seed.ownerTenant),
    )
  )
    return unmapped({ kind: 'seed_mint_ambiguous' })
  let mode: TenancyCanaryEffect['mode']
  if (input.mode === 'read') mode = { kind: 'read', address: { kind: 'direct' } }
  else if (input.mode === 'delete') {
    if (readback === null) return unmapped({ kind: 'arm_unsealed', slot: 'readback' })
    mode = { kind: 'delete', readback }
  } else {
    const mutation = mintOf(input.hostMintLedger, input.mutationCanary, 'attacker_mutation')
    if (mutation === null) return unmapped({ kind: 'no_mutation_mint' })
    if (readback === null) return unmapped({ kind: 'arm_unsealed', slot: 'readback' })
    mode = { kind: 'write', mutation, before, readback }
  }
  const effect: TenancyCanaryEffect = {
    mode,
    seed,
    anchor,
    probe,
    anonControl,
    window,
    priorRunGrants,
    peerClaim: { sameTenantPeer: input.peerIsolation === true ? 'claimed' : 'not_claimed' },
    tenantHierarchy: input.tenantHierarchy ?? UNATTESTED_TENANT_HIERARCHY,
  }
  const r = evaluateTenancyCanaryEffect(p, probe, effect)
  if (r.ok) return { kind: 'confirmed', entropyBits: r.entropyBits }
  const u = r.unsat as { readonly code?: string; readonly reason?: string }
  return { kind: 'rejected', rejectCode: r.rejectCode, reason: u.code ?? u.reason ?? 'unknown' }
}
