/**
 * KIS hydrate (snapshot -> native kernel input): the exact inverse of capture (`kernel-input-snapshot.ts`) for the
 * kernel-relevant shape of the exchange families (flow canary, tenancy canary, intra-tenant RBAC), and of the families
 * whose capsule carries its kernel input verbatim (`causal_authz`, `header_contract`). The window stamps and
 * premises capture and hydrate share live here, so the two directions never drift.
 */
import type {
  HeaderContractInput,
  FlowCanaryFact,
  FlowCanaryInput,
  FlowCanaryMint,
  HostCanaryMintRecord,
  IntraTenantRbacExchange,
  IntraTenantRbacInput,
  TenancyCanaryExchange,
  TenancyCanaryInput,
  TenancyCanaryMode,
} from '../../kernel/index.ts'
import { mintRecordDrawOf } from '../../kernel/support/formatted-canary-custody.ts'
import type { HostUniverseStamp } from '../../kernel/support/tenancy-third-party-reach.ts'
import type { WithRunGrantCustody } from '../../kernel/causal/run-grant-custody-input.ts'
import { freezeJarLineage } from '../../core/ports/kernel-host-ports.ts'
import type { RunGrantIsolationCustody } from '../coding-prove/prove-prior-run-custody.ts'
import { decodeCustodyPlane } from './kernel-input-custody-codec.ts'
import { kisHydratedArmIdentityOf } from './kis-arm-identity.ts'
import type {
  KernelInputSnapshotV1,
  KisCanary,
  KisCausalSnapshotV3,
  KisClaims,
  KisFact,
  KisHeaderContractSnapshotV1,
  KisOracle,
  KisOwnFkWitnessClaim,
  KisWindowStamps,
  OracleExchange,
} from './kernel-input-snapshot.ts'
import { kisLosslessPathOf } from './kis-capsule-arms.ts'
import { resolveExchangeClaims, type ResolvedFactId } from './kis-exchange-claims-codec.ts'
import { queryRecordOfPairs } from './kis-query-plane.ts'
import type { KisCausalProofInput } from './kis-causal-capsule.ts'
import { remintedWitness, resealWireExchange } from './kis-extended-capsules.ts'
import { encodeKisMintDraw } from './kis-mint-custody-codec.ts'
import { hydrateKisTenantHierarchy } from './kis-tenant-hierarchy-codec.ts'

/** Tenancy window stamps of one fact (absent stays absent; a sealed `jarLineage` re-frozen). */
export const windowStamps = ({
  factLogSeq: s,
  evidenceInvalid: t,
  attestedAuthHeaders: h,
  jarLineage: j,
  stateUniverse: u,
  absentAnonControls: a,
}: KisWindowStamps & Pick<KisFact, 'exchangeId'>) => ({
  ...(s !== undefined ? { factLogSeq: s } : {}),
  ...(t !== undefined ? { evidenceInvalid: t } : {}),
  ...(h !== undefined ? { attestedAuthHeaders: h } : {}),
  ...(j !== undefined ? { jarLineage: freezeJarLineage(j) } : {}),
  ...(u !== undefined ? { stateUniverse: u } : {}),
  ...(a !== undefined ? { absentAnonControls: a } : {}),
})

export function headerMapToLines(
  h: Readonly<Record<string, string>> | undefined,
): string | undefined {
  if (h === undefined) return undefined
  return Object.entries(h)
    .map(([k, v]) => (k.startsWith('x-kis-raw-') ? v : `${k}: ${v}`))
    .join('\r\n')
}

export const windowPremises = ({
  peerIsolation: p,
  originQuiesceProof: q,
}: Pick<KisClaims, 'peerIsolation' | 'originQuiesceProof'>) => ({
  ...(p !== undefined ? { peerIsolation: p } : {}),
  ...(q !== undefined ? { originQuiesceProof: q } : {}),
})
/**
 * Whether a tenancy mode's `claims.anchor` is its owner-setup exchange (the read / secondary-FK seed, and the
 * `derived_copy` owner seed its oracle binds O_b from); every other mode anchors on its before-readback. Capture and
 * hydrate share it, so a `derived_copy` snapshot never drops its seed and replays as `missing_victim_setup_exchange`.
 */
export const anchorsVictimSetup = (mode: TenancyCanaryInput['mode'] | undefined): boolean =>
  mode === 'read' || mode === 'secondary_fk_write' || mode === 'derived_copy'

/** The capsule canaries of a kernel host mint ledger (tenancy and RBAC share this one codec). */
export function kisCanariesOfLedger(
  ledger: readonly HostCanaryMintRecord[] | undefined,
): KisCanary[] {
  return (Array.isArray(ledger) ? ledger : []).map((m: HostCanaryMintRecord) => ({
    value: m.canary,
    purpose: m.purpose,
    ownerPersona: m.ownerPersona,
    ownerTenant: m.ownerTenant,
    mintedInExchangeId: m.mintedInExchangeId ?? null,
    mintedSeq: m.mintedSeq ?? null,
    ...encodeKisMintDraw(mintRecordDrawOf(m)),
  }))
}
/** The kernel host mint ledger a capsule's canaries re-seal (parse already refused every unsatisfied draw / row slot). */
function ledgerOfKisCanaries(canaries: readonly KisCanary[]): HostCanaryMintRecord[] {
  return canaries.map(m => ({
    canary: m.value,
    ownerPersona: m.ownerPersona,
    ownerTenant: m.ownerTenant ?? '',
    purpose: m.purpose as HostCanaryMintRecord['purpose'],
    ...(m.mintedInExchangeId !== null ? { mintedInExchangeId: m.mintedInExchangeId } : {}),
    ...(m.mintedSeq !== null ? { mintedSeq: m.mintedSeq } : {}),
    ...(m.draw ? { draw: m.draw } : {}), // CFVC: the decoded host draw (parse refused every unsatisfied draw)
  }))
}

const factIndex = (s: KernelInputSnapshotV1): Map<string, KisFact> =>
  new Map(s.facts.map(f => [f.exchangeId, f]))
/** Placeholder for a claimed-but-absent probe: the kernel then rejects on its own missing-evidence path (never guessed). */
const absentFact = (exchangeId: string): KisFact => ({
  exchangeId,
  seq: null,
  origin: '',
  method: '',
  path: '',
  status: 0,
  actorPersona: null,
  actorTenant: null,
})
/** One fact as a kernel hop. A legacy fact recorded no universe: it hydrates `unattested`, which isolates nothing. */
export function toOracleExchange(
  f: KisFact,
): TenancyCanaryExchange & IntraTenantRbacExchange & HostUniverseStamp {
  return {
    exchangeId: f.exchangeId,
    ...(f.seq !== null ? { seq: f.seq } : {}),
    origin: f.origin,
    method: f.method,
    path: kisLosslessPathOf(f),
    ...(f.queryPairs
      ? { query: queryRecordOfPairs(f.queryPairs) }
      : f.query
        ? { query: f.query }
        : {}),
    ...(f.requestHeaders ? { requestHeaders: f.requestHeaders } : {}),
    ...(f.requestBody !== undefined ? { requestBody: f.requestBody } : {}),
    status: f.status,
    ...(f.responseHeaders ? { responseHeaders: f.responseHeaders } : {}),
    ...(f.responseBody !== undefined ? { responseBody: f.responseBody } : {}),
    ...(f.responseJson !== undefined ? { responseJson: f.responseJson } : {}),
    ...(f.responseBinary ? { responseBinary: f.responseBinary } : {}),
    actorPersona: f.actorPersona,
    actorTenant: f.actorTenant,
    actorRole: f.actorRole ?? null,
    ...(f.credentialFingerprint !== undefined
      ? { credentialFingerprint: f.credentialFingerprint }
      : {}),
    ...(f.wireAuthCustody !== undefined ? { wireAuthCustody: f.wireAuthCustody } : {}),
    // systemic-7f3a7c1298: read and capture make every identity explicit; an in-memory fact with none is post-W1, and
    // a fact a KIS read armed with the minted pre-W1 marker keeps it (a recorded marker still reads malformed).
    ...kisHydratedArmIdentityOf(f),
    ...(f.isShareOrGrantMutation !== undefined
      ? { isShareOrGrantMutation: f.isShareOrGrantMutation }
      : {}),
    ...(typeof f.sentOrder === 'number' ? { sentOrder: f.sentOrder } : {}),
    ...(typeof f.doneOrder === 'number' ? { doneOrder: f.doneOrder } : {}),
    ...windowStamps(f),
    stateUniverse: f.stateUniverse ?? { kind: 'unattested' },
  }
}

/**
 * Shared tenancy / RBAC hydrate: claim id -> fresh oracle exchange, plus the control / anon / transcript lists. A list id
 * with no fact throws (the capsule reader already refuses one at rest): the replay never judges a shortened list.
 */
function exchangeResolver(s: KernelInputSnapshotV1) {
  const byId = factIndex(s),
    read = resolveExchangeClaims(s.facts, s.claims)
  if (read.kind === 'dangling')
    throw new TypeError(`KIS hydrate: claim cites unrecorded exchange ${read.exchangeId}`)
  const c = read.claims
  const ex = (id: string | null | undefined) =>
    id && byId.has(id) ? toOracleExchange(byId.get(id)!) : undefined
  const list = (ids: readonly ResolvedFactId[]) => ids.map(id => toOracleExchange(byId.get(id)!))
  return {
    ex,
    probe: ex(c.probe) ?? toOracleExchange(absentFact(c.probe)),
    lists: {
      controlExchanges: list(c.controls),
      anonExchanges: list(c.anonControls),
      ...(c.transcript !== null ? { transcript: list(c.transcript) } : {}),
      priorRunGrants: list(c.priorRunGrants ?? []),
    },
  }
}

export function hydrateFlowCanaryInput(s: KernelInputSnapshotV1): FlowCanaryInput {
  const factLog: FlowCanaryFact[] = s.facts.map(f => ({
    exchangeId: f.exchangeId,
    seq: f.seq ?? -1,
    origin: f.origin,
    principalId: f.actorPersona ?? '',
    tenantId: f.actorTenant,
    ...(f.isAnonymous !== undefined ? { isAnonymous: f.isAnonymous } : {}),
    status: f.status,
    requestTarget: f.path ? `${f.method} ${f.path}` : f.method,
    ...(f.requestHeaders !== undefined
      ? { requestHeaderBytes: headerMapToLines(f.requestHeaders)! }
      : {}),
    requestBytes:
      typeof f.requestBody === 'string' ? f.requestBody : JSON.stringify(f.requestBody ?? ''),
    responseBytes: f.responseBody ?? '',
    ...(f.shareGrant !== undefined ? { shareGrant: f.shareGrant } : {}),
  }))
  const mintLedger = new Map<string, FlowCanaryMint>(
    s.canaries.map(c => [
      c.value,
      {
        value: c.value,
        purpose: c.purpose,
        ownerPrincipalId: c.ownerPersona,
        ...(c.ownerTenant !== null ? { ownerTenantId: c.ownerTenant } : {}),
        seq: c.mintedSeq ?? -1,
      },
    ]),
  )
  return {
    canary: s.claims.victimCanary ?? '',
    mintLedger,
    factLog,
    seedExchangeId: s.claims.anchor ?? '',
    probeExchangeId: s.claims.probe,
    anonControlExchangeId: s.claims.anonControls[0] ?? '',
    ...(Array.isArray(s.claims.probeIdentifiers)
      ? { probeIdentifiers: s.claims.probeIdentifiers }
      : {}),
  }
}

/**
 * PGI W1.11-C1: the capsule's recorded run-grant custody pair (`decodeCustodyPlane`); a legacy capsule hydrates the explicit
 * fail-closed unattested pair, and so does a malformed plane (the capsule reader already refuses one at rest).
 */
function hydrateRunGrantCustody(s: KernelInputSnapshotV1): RunGrantIsolationCustody {
  const read = decodeCustodyPlane({
    runGrantCustody: s.runGrantCustody,
    claims: s.claims,
    facts: s.facts,
  })
  if (read.kind !== 'malformed')
    return Object.freeze({ vault: read.vault, identity: read.identity })
  const persona = s.facts.find(f => f.exchangeId === s.claims.probe)?.actorPersona ?? ''
  const unattested = 'unattested' as const
  return Object.freeze({
    vault: { kind: unattested, reason: read.reason },
    identity: { kind: unattested, persona },
  })
}

export function hydrateTenancyCanaryInput(
  s: KernelInputSnapshotV1,
): WithRunGrantCustody<TenancyCanaryInput> {
  const c = s.claims,
    mode = (c.mode ?? 'read') as TenancyCanaryMode,
    { ex, probe, lists } = exchangeResolver(s)
  const anchor = ex(c.anchor),
    readLike = anchorsVictimSetup(mode)
  return {
    mode,
    victimCanary: c.victimCanary ?? '',
    ...(c.mutationCanary !== undefined ? { mutationCanary: c.mutationCanary } : {}),
    ...(c.secondaryFkField !== undefined ? { secondaryFkField: c.secondaryFkField } : {}),
    hostMintLedger: ledgerOfKisCanaries(s.canaries),
    ...(anchor
      ? readLike
        ? { victimSetupExchange: anchor }
        : { beforeReadExchange: anchor }
      : {}),
    ...(readLike && ex(c.before) ? { beforeReadExchange: ex(c.before)! } : {}),
    ...(ex(c.attackerBaseline) ? { attackerBaselineExchange: ex(c.attackerBaseline)! } : {}),
    probeExchange: probe,
    ...(ex(c.after) ? { afterReadExchange: ex(c.after)! } : {}),
    ...hydrateOwnFkWitness(c.secondaryFkAttachWitness, ex),
    ...lists,
    ...windowPremises(c),
    ...(s.bindingLedger ? { bindingLedger: s.bindingLedger } : {}), // OB-W1D: re-sealed ledger
    runGrantCustody: hydrateRunGrantCustody(s),
    tenantHierarchy: hydrateKisTenantHierarchy(c),
  }
}

/** The witness's fact-id claim (each arm's fact is captured beside it). */
export function ownFkWitnessClaimOf(
  w: NonNullable<TenancyCanaryInput['secondaryFkAttachWitness']>,
): KisOwnFkWitnessClaim {
  const [a1, a2] = w.ownWrites
  return {
    ownFkId: w.ownFkId,
    ownWrites: [
      { exchange: a1.exchange.exchangeId, canary: a1.canary },
      { exchange: a2.exchange.exchangeId, canary: a2.canary },
    ],
    controlAfterRead: w.controlAfterRead.exchangeId,
  }
}
/** The captured witness re-bound to its facts (an arm whose fact is missing drops the witness: the kernel fails closed). */
function hydrateOwnFkWitness(
  w: KisOwnFkWitnessClaim | undefined,
  ex: (id: string) => OracleExchange | undefined,
): Pick<TenancyCanaryInput, 'secondaryFkAttachWitness'> {
  if (w === undefined) return {}
  const [x1, x2, xc] = [
    ex(w.ownWrites[0].exchange),
    ex(w.ownWrites[1].exchange),
    ex(w.controlAfterRead),
  ]
  if (!x1 || !x2 || !xc) return {}
  return {
    secondaryFkAttachWitness: {
      kind: 'own_fk_differential',
      ownFkId: w.ownFkId,
      ownWrites: [
        { exchange: x1, canary: w.ownWrites[0].canary },
        { exchange: x2, canary: w.ownWrites[1].canary },
      ],
      controlAfterRead: xc,
    },
  }
}

export function hydrateIntraTenantRbacInput(s: KernelInputSnapshotV1): IntraTenantRbacInput {
  const c = s.claims,
    { ex, probe, lists } = exchangeResolver(s)
  const opt = <K extends string>(k: K, v: IntraTenantRbacExchange | undefined) =>
    v ? ({ [k]: v } as Record<K, IntraTenantRbacExchange>) : {}
  return {
    probeExchange: probe,
    ...(s.policyPremise ? { premise: s.policyPremise } : {}),
    ...opt('privilegedControlExchange', ex(c.privilegedControl)),
    ...opt('beforeReadExchange', ex(c.before)),
    ...opt('afterReadExchange', ex(c.after)),
    ...opt('capabilityUnlockBeforeExchange', ex(c.capabilityUnlockBefore)),
    ...opt('capabilityUnlockAfterExchange', ex(c.capabilityUnlockAfter)),
    ...lists,
    ...(c.targetTenant ? { targetTenant: c.targetTenant } : {}),
    ...(c.readbackMarker !== undefined ? { readbackMarker: c.readbackMarker } : {}),
    ...(c.readbackField !== undefined ? { readbackField: c.readbackField } : {}),
    ...(s.canaries.length > 0 ? { hostMintLedger: ledgerOfKisCanaries(s.canaries) } : {}),
  }
}

/** Which replayable kernel family an exchange-fact oracle belongs to (`null`: no offline hydrator). */
export type KisKernelFamily = 'flow_canary' | 'tenancy_canary' | 'access_control'
export function kernelFamilyOf(oracle: KisOracle): KisKernelFamily | null {
  if (oracle === 'flow_canary') return 'flow_canary'
  if (oracle === 'tenancy_canary' || oracle === 'matrix_sweep') return 'tenancy_canary'
  if (oracle === 'access_control' || oracle === 'intra_tenant_rbac_bfla') return 'access_control'
  return null
}

/** The captured `causal_authz` kernel request, verbatim (the kernel re-seals its ledger on every evaluation). */
export const hydrateCausalProofInput = (s: KisCausalSnapshotV3): KisCausalProofInput => s.causal

/** The captured `header_contract` kernel input with every host witness re-branded and every exchange re-sealed. */
export function hydrateHeaderContractInput(s: KisHeaderContractSnapshotV1): HeaderContractInput {
  const h = s.headerContract
  if (h.mode === 'open_redirect') {
    return {
      mode: h.mode,
      canaryOrigin: h.canaryOrigin,
      variantProbe: resealWireExchange(h.variantProbe),
      benignControl: resealWireExchange(h.benignControl),
      transcript: h.transcript.map(resealWireExchange),
      browserNavWitness: h.browserNavWitness
        ? { ...h.browserNavWitness, hostWitness: remintedWitness(h.browserNavWitness.hostWitness) }
        : null,
    }
  }
  const w = h.browserExecWitness
  return {
    mode: h.mode,
    canaryOrigin: h.canaryOrigin,
    victimRead: resealWireExchange(h.victimRead),
    anonControl: resealWireExchange(h.anonControl),
    browserExecWitness: w ? { ...w, hostWitness: remintedWitness(w.hostWitness) } : null,
  }
}
