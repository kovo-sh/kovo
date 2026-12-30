/**
 * C3-P1 Kernel-Input Snapshots (KIS): a versioned, secret-free capsule of exactly what a pure confirmation-kernel
 * oracle saw (facts, personas, role claims, host-minted canaries, policy premise) plus its verdict.
 *
 * Capture is lossless for the kernel-relevant shape (`hydrate*` is the inverse of `capture*`) so a rejected attempt
 * can be re-evaluated offline at `$0` against the UNCHANGED kernel (`scripts/kovo-why.ts`). Persisted capsules are
 * sanitized first (`kis-sanitize.ts`: equality-preserving credential fingerprints, canary-shielded `redact()`).
 *
 * Diagnostic data only: snapshots never feed a finding, receipt, or verdict.
 */
import type { BrowserCrossOriginReadWitness, BrowserNavCarrier } from '../../kernel/index.ts'
import type { HostVerifiedExchangeWitness } from '../../kernel/support/host-exchange-witness.ts'
import type { WitnessedWireExchange } from '../../kernel/wire-leaves.ts'
import type {
  IntraTenantRbacExchange,
  TenancyCanaryExchange,
  TenancyCanaryInput,
  TenancyCanaryVerdict,
} from '../../kernel/index.ts'
import type { KernelInputSnapshotInsert, KernelInputSnapshotRow } from '../../store.ts'
import type { NonceReflection } from '../../core/coverage/nonce-reflection.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { JarLineage, WireAuthCustodyPlane } from '../../core/ports/kernel-host-ports.ts'
import type { HostArmIdentity } from '../../core/ports/arm-identity-port.ts'
import {
  KIS_ARM_IDENTITY_SCHEMA_VERSION,
  kisArmIdentitySchemaOf,
  kisCapturedArmIdentityOf,
} from './kis-arm-identity.ts'
import { credKey } from '../../kernel/support/request-credentials.ts'
import { sanitizeKernelInputSnapshotWith, sanitizeKisArmsWith } from './kis-sanitize.ts'
import { DIRECT_TEXT_WORK, type KisTextWork } from './kis-text-work.ts'
import {
  capturedCustodyOf,
  decodeCustodyPlane,
  type KisRunGrantCustody,
} from './kernel-input-custody-codec.ts'
import type { CapsuleCustody } from '../coding-prove/prove-prior-run-custody.ts'
import {
  decodeKisPlantedRow,
  KIS_PLANTED_ROW_CUSTODY_TAG,
  type KisPlantedRowFields,
} from './kis-planted-row-codec.ts'
import { captureLosslessQueryPlane, queryFieldsOf } from './kis-query-plane.ts'
import { decodeKisMintCustody, type KisMintCustodyFields } from './kis-mint-custody-codec.ts'
import { KIS_SNAPSHOT_JSON_CEILING } from '../../run-safety-budgets.ts'
import { resealHostBindingLedger } from '../coding-prove/binding-ledger-canonical.ts'
import type { SealedHostBindingLedger } from '../../kernel/support/binding-ledger-types.ts'
import type { HostUniverseStamp } from '../../kernel/support/tenancy-third-party-reach.ts'
import { isKisBindingLedger, isRec } from './kis-capsule-arms.ts'
import { factsAndClaimListsDecode, resolveExchangeClaims } from './kis-exchange-claims-codec.ts'
import {
  decodeKisDeclaredProbeRoute,
  encodeKisDeclaredProbeRoute,
  type KisDeclaredProbeRoute,
} from './kis-declared-route-codec.ts'
import {
  decodeKisTenantHierarchy,
  encodeKisTenantHierarchy,
  type KisTenantHierarchy,
} from './kis-tenant-hierarchy-codec.ts'
import {
  capsuleFactById,
  capsuleFactViewOf,
  capsuleRunWideClaimOf,
  headerContractRemintable,
  isKisScenarioFamily,
  scenarioCapsuleParses,
  withCapsuleArmIdentities,
  type KisScenarioSnapshotV1,
} from './kis-extended-capsules.ts'
import {
  externalizeKisExchanges,
  KIS_CAS_CODEC,
  KisExchangeIntegrityError,
  resolveKisExchange,
  type KisExchangeIntegrityReason,
  type KisExchangeResolver,
} from './kis-v3-store-codec.ts'
import {
  isKisCausalCapsule,
  KIS_CAUSAL_ORACLE,
  KIS_CAUSAL_SCHEMA_VERSION,
  type KisCausalProofInput,
} from './kis-causal-capsule.ts'
import { authzCoreParses, type KisAuthzCoreCapsule } from './kis-authz-core-shape.ts'
import { parseHostGapCapsule, type KisHostGapSnapshotV1 } from './kis-host-gap-capsule.ts'
import { upcastKisCausalCapsule } from './kis-causal-capsule-upcast.ts'
import { recordKernelCall, replayKernelRecord, replayRecordWith } from './kis-kernel-record.ts'
import {
  anchorsVictimSetup,
  kisCanariesOfLedger,
  ownFkWitnessClaimOf,
  windowPremises,
  windowStamps,
} from './kernel-input-snapshot-hydrator.ts'

export { recordKernelCall, replayKernelRecord } from './kis-kernel-record.ts'
export {
  headerMapToLines,
  hydrateCausalProofInput,
  hydrateFlowCanaryInput,
  hydrateHeaderContractInput,
  hydrateTenancyCanaryInput,
  kernelFamilyOf,
  kisCanariesOfLedger,
  type KisKernelFamily,
} from './kernel-input-snapshot-hydrator.ts'
export {
  captureCausalProofSnapshot,
  captureHeaderContractSnapshot,
} from './kis-extended-capsules.ts'

export const KIS_SCHEMA_VERSION = 1 as const
export { KIS_ARM_IDENTITY_SCHEMA_VERSION } from './kis-arm-identity.ts'
export {
  captureAuthzEffectSnapshot,
  captureWireRbacSnapshot,
  hydrateAuthzEffectInput,
  hydrateWireRbacInput,
} from './kis-authz-core-capsule.ts'
/**
 * `KernelCallRecorder` tagged-JSON codec id, stamped as `codec` on persisted rows only (Map / Set / byte values survive
 * persistence); legacy rows carry no stamp and decode as plain JSON.
 */
export const KIS_RECORD_CODEC = 'kis-tagged/v1' as const

export type KisOracle =
  | 'flow_canary'
  | 'tenancy_canary'
  | 'access_control'
  | 'matrix_sweep'
  | 'header_contract'
  | (string & {})
export type KisOutcome = 'confirmed' | 'rejected'

/** One exchange as the kernel saw it (union of the flow/tenancy/RBAC exchange shapes). */
export interface KisFact extends KisWindowStamps {
  readonly exchangeId: string
  readonly seq: number | null
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly query?: Readonly<Record<string, string>>
  /**
   * The recorded query as ordered wire pairs, exactly when a name repeats (`?tag=a&tag=b`): a single-value `query`
   * record cannot carry it, so it is absent then. Every reader takes `kisQueryPairsOf` / `kisLosslessPathOf`.
   */
  readonly queryPairs?: readonly (readonly [name: string, value: string])[]
  readonly requestHeaders?: NonNullable<HeaderBag>
  readonly requestBody?: unknown
  readonly status: number
  readonly responseHeaders?: NonNullable<HeaderBag>
  readonly responseBody?: string
  readonly responseJson?: unknown
  /** Host binary custody of the response (tenancy export-leaf credit replays from it). */
  readonly responseBinary?: { readonly bodyBase64: string; readonly truncated: boolean }
  readonly actorPersona: string | null
  readonly actorTenant: string | null
  readonly actorRole?: string | null
  readonly isAnonymous?: boolean
  /** Set on a derived fact whose capsule names no actor: its absent persona is never an anonymous serve. */
  readonly anonServeEligibility?: 'actorless_capsule'
  /**
   * Host credential-identity fingerprint (`IntraTenantRbacExchange.credentialFingerprint`): the kernel's principal key
   * when the recorded credential headers are scrubbed, so replay must keep it (persisted as a stable `kis-fp:` digest).
   */
  readonly credentialFingerprint?: string | null
  /** Broker wire-auth custody plane (run-scoped HMACs + names only): the RBAC principal key replay must keep. */
  readonly wireAuthCustody?: WireAuthCustodyPlane | null
  /**
   * COUNCIL-ARM-IDENTITY W1 (E2): the broker's sealed egress arm identity (`kis-arm-identity.ts`). Every capture and every
   * read records it explicitly; absent only on a not-yet-read persisted fact (version-gated on read).
   */
  readonly armIdentity?: Readonly<HostArmIdentity>
  readonly isShareOrGrantMutation?: boolean
  readonly shareGrant?: { readonly target: string | null }
  /** BH83: prove-host event-order stamps; replay keeps the kernel's window / chronology vetoes. */
  readonly sentOrder?: number | null
  readonly doneOrder?: number | null
  /**
   * The run-wide span of an earlier exchange in a capsule whose own facts keep round ticks (`kis-authz-core-capsule.ts`).
   * It orders only against another `runSpan`; such a fact has no `sentOrder` / `doneOrder`, so no reader mixes the axes.
   */
  readonly runSpan?: { readonly sentOrder: number; readonly doneOrder: number }
}
export interface KisPersona {
  readonly handle: string
  readonly tenantRef: string | null
  readonly role: string | null
}
export interface KisCanary extends KisMintCustodyFields {
  readonly value: string
  readonly purpose: string
  readonly ownerPersona: string
  readonly ownerTenant: string | null
  readonly mintedInExchangeId: string | null
  readonly mintedSeq: number | null
  /** SWEEP2 host `DbPlant` row handle (the seed's last-resort id); absent on snapshots without a planted row. */
  readonly plantedRow?: { readonly table: string; readonly pk: string }
  /** C106 slot tag (`kis-planted-row-codec.ts`): `custody`; absent on row-less and legacy SWEEP2 (`legacy_pk_only`) rows. */
  readonly plantedRowSlot?: typeof KIS_PLANTED_ROW_CUSTODY_TAG
  /** OB-W1B sealed owner-FK walk (`kis-planted-row-codec.ts`): `owned` exactly on `custody` slots. */
  readonly plantedRowOwnerFk?: KisPlantedRowFields['plantedRowOwnerFk']
  /** DJ-WIRE-ANCHOR F3 host-observed pk address carrier (`kis-planted-row-codec.ts`): only beside a `custody` tag. */
  readonly plantedRowCarrier?: KisPlantedRowFields['plantedRowCarrier']
}
/** Which recorded facts play which role in the kernel input (exchange ids into `facts`), plus the tenancy window premises. */
export interface KisClaims extends Pick<
  TenancyCanaryInput,
  'peerIsolation' | 'originQuiesceProof'
> {
  readonly mode?: string
  readonly probe: string
  /** Flow seed / tenancy owner-setup (read) or before-readback (write/delete) anchor. */
  readonly anchor?: string | null
  readonly before?: string | null
  readonly after?: string | null
  readonly attackerBaseline?: string | null
  readonly privilegedControl?: string | null
  readonly capabilityUnlockBefore?: string | null
  readonly capabilityUnlockAfter?: string | null
  readonly anonControls: readonly string[]
  readonly controls: readonly string[]
  /** `null` = the kernel input carried no transcript (fail-closed signal preserved). */
  readonly transcript: readonly string[] | null
  /** R305-GRANT-01 run-wide sibling exchanges (kernel `priorRunGrants`); absent on pre-capture legacy snapshots. */
  readonly priorRunGrants?: readonly string[]
  readonly victimCanary?: string
  /** `flow_canary`: host-attested prober identities; absent = unattested (every owner share grant vetoes), `[]` = none. */
  readonly probeIdentifiers?: readonly string[]
  readonly mutationCanary?: string
  readonly secondaryFkField?: string
  /** pmr-ffcab819c9df: the `own_fk_differential` witness as fact ids (absent: no witness was captured). */
  readonly secondaryFkAttachWitness?: KisOwnFkWitnessClaim
  readonly targetTenant?: string | null
  readonly readbackMarker?: string
  readonly readbackField?: string
  /** DJ-GFT S3: the sealed tenant hierarchy (`kis-tenant-hierarchy-codec.ts`); absent = unattested / legacy. */
  readonly tenantHierarchy?: KisTenantHierarchy
  /** The sealed declared route of the probe (`kis-declared-route-codec.ts`); absent = unattested / legacy. */
  readonly declaredProbeRoute?: KisDeclaredProbeRoute
}
/** One own-FK write of a captured witness: its fact id and host-minted own canary. */
interface KisOwnFkWriteClaim {
  readonly exchange: string
  readonly canary: string
}
/** The captured `own_fk_differential` witness (`TenancyCanaryInput.secondaryFkAttachWitness`) over fact ids. */
export interface KisOwnFkWitnessClaim {
  readonly ownFkId: string
  readonly ownWrites: readonly [KisOwnFkWriteClaim, KisOwnFkWriteClaim]
  readonly controlAfterRead: string
}
export interface KisKernelResult {
  readonly confirmed: boolean
  readonly reasonCode: string | null
  readonly rejectedBy: string | null
  readonly reason: string
  readonly missingFact?: string | null
}
/** A recorded role premise as plain persisted data: read by reviews of old runs, never by a kernel. */
export type KisPolicyPremise = { readonly kind: string } & Readonly<Record<string, unknown>>
export interface KisSnapshotEnvelope<V extends number = typeof KIS_SCHEMA_VERSION> {
  readonly schemaVersion: V
  readonly oracle: KisOracle
  readonly opId: string | null
  readonly outcome: KisOutcome
  readonly reasonCode: string | null
  readonly failedStage: string | null
  readonly facts: readonly KisFact[]
  readonly personas: readonly KisPersona[]
  readonly claims: KisClaims
  readonly canaries: readonly KisCanary[]
  /** The role premise a retired `access_control` round recorded; no live capture writes one. */
  readonly policyPremise: KisPolicyPremise | null
  readonly verdict: KisKernelResult
  /** The host binding ledger of a capsule recorded while a settlement sealed one: read (Tier 2), never written. */
  readonly bindingLedger?: SealedHostBindingLedger
  /** PGI E5: the probe's run-grant custody (`pre_run_vault` atoms + prober identity) and every persona's identities; absent on legacy capsules. */
  readonly runGrantCustody?: KisRunGrantCustody
  /** COUNCIL-ARM-IDENTITY W1: the post-W1 arm-identity stamp every capture family writes; absent = a pre-W1 capsule. */
  readonly armIdentitySchemaVersion?: typeof KIS_ARM_IDENTITY_SCHEMA_VERSION
}
/** Exchange-fact families (flow / tenancy / RBAC): the kernel input is hydrated from `facts` + `claims`. */
export interface KisExchangeSnapshotV1 extends KisSnapshotEnvelope {
  readonly headerContract?: never
  readonly causal?: never
  /** The AuthZ core input judged over `facts` (`authz_effect` / `wire_rbac`; absent on every other oracle). */
  readonly authzCore?: KisAuthzCoreCapsule
}
/** Plain host witness of a persisted wire exchange (the symbol brand + seal never survive JSON; hydrate re-mints both). */
export interface KisWireWitness {
  readonly signedExchangeId: string
  readonly verifiedBy: HostVerifiedExchangeWitness['verifiedBy']
  readonly contentDigest?: string
}
export type KisWireExchange = Omit<WitnessedWireExchange, 'hostWitness'> & {
  readonly hostWitness: KisWireWitness
  /** The arm's sealed egress identity (`kis-arm-identity.ts`; version-gated on read). */
  readonly armIdentity?: Readonly<HostArmIdentity>
}
export type KisCorsBrowserWitness = Omit<BrowserCrossOriginReadWitness, 'hostWitness'> & {
  readonly hostWitness: KisWireWitness
}
/** Distributive over the `kind` union, so a `live_nav` transcript round-trips with its arms verbatim. */
export type KisNavBrowserWitness = BrowserNavCarrier extends infer W
  ? W extends BrowserNavCarrier
    ? Omit<W, 'hostWitness'> & { readonly hostWitness: KisWireWitness }
    : never
  : never
/** The `header_contract` kernel input as plain data (`HeaderContractInput` with every host witness unbranded). */
export type KisHeaderContractInput =
  | {
      readonly mode: 'cors_credentialed_read'
      readonly canaryOrigin: string
      readonly victimRead: KisWireExchange
      readonly anonControl: KisWireExchange
      readonly browserExecWitness: KisCorsBrowserWitness | null
    }
  | {
      readonly mode: 'open_redirect'
      readonly canaryOrigin: string
      readonly variantProbe: KisWireExchange
      readonly benignControl: KisWireExchange
      readonly transcript: readonly KisWireExchange[]
      /** Isolated Chromium navigation witness (absent on capsules persisted before the browser carrier existed). */
      readonly browserNavWitness?: KisNavBrowserWitness | null
    }
/**
 * `header_contract` (`open_redirect` / `cors_credentialed_read`; persisted `oracle: 'header_contract'`, discriminated by
 * `headerContract`): the kernel sees host-sealed wire exchanges (multi-value headers, binary custody, host order stamps),
 * so the capsule carries the sanitized kernel input itself (`claims.probe` = variant / owner read id, `claims.controls`
 * = benign control, `claims.anonControls` = anonymous control, `claims.transcript` = the open-redirect round).
 */
export interface KisHeaderContractSnapshotV1 extends KisSnapshotEnvelope {
  readonly headerContract: KisHeaderContractInput
  readonly causal?: never
}
/**
 * C95-S1E `causal_authz` (`schemaVersion: 3`, discriminated by `causal`): the exact `kernel.evaluateCausalProof` request of
 * any `CausalProofRequest` family (`kis-causal-capsule.ts`; claim ids via `causalCapsuleClaimsOf`; `claims.transcript` = ledger).
 */
export interface KisCausalSnapshotV3 extends KisSnapshotEnvelope<typeof KIS_CAUSAL_SCHEMA_VERSION> {
  readonly causal: KisCausalProofInput
  readonly nonceReflection?: NonceReflection
  readonly headerContract?: never
}
/**
 * Every persisted capsule family (`schemaVersion: 1`, plus the `schemaVersion: 3` causal capsule), and the host-rejected
 * or codec-less round with no kernel input (`custody`: `NonCodecCustody`, `kis-host-gap-capsule.ts`).
 */
export type KernelInputSnapshotV1 =
  | KisScenarioSnapshotV1
  | KisHostGapSnapshotV1
  | NoScenario<KisExchangeSnapshotV1 | KisHeaderContractSnapshotV1 | KisCausalSnapshotV3>
/**
 * The oracle identity a capsule's gates, refutation, confirmation and lead speak for: a causal capsule's causal family
 * (every causal family persists under the one `causal_authz` tag), else the persisted oracle. The one reader: an
 * oracle-scoped check keyed on the raw `oracle` tag silently skips every causal capsule of that family.
 */
export const kisOracleIdentityOf = (s: KernelInputSnapshotV1): string =>
  s.causal !== undefined ? s.causal.family : s.oracle
/** C103-W0-D: every non-scenario family carries no `scenario` capsule (`kis-extended-capsules.ts`). */
type NoScenario<T> = T extends unknown
  ? T & { readonly scenario?: never; readonly custody?: never }
  : never
export interface KisCaptureMeta extends Partial<CapsuleCustody> {
  readonly opId?: string | null
  readonly failedStage?: string | null
  readonly personas?: readonly KisPersona[]
  readonly nonceReflection?: NonceReflection | undefined
}

// Capture (native kernel input -> snapshot)
export type OracleExchange = TenancyCanaryExchange | IntraTenantRbacExchange
/** Tenancy window stamps (fact-log seq for the `priorRunGrants` handle veto, stale tag, custody header names, absent-object controls); absent stays absent. */
// DJ-RCP S3: + the hop's sealed `jarLineage` (absent on legacy snapshots stays absent -> `legacy_absent`, never bridged).
export type KisWindowStamps = Pick<
  TenancyCanaryExchange,
  'factLogSeq' | 'evidenceInvalid' | 'sessionDoubt' | 'attestedAuthHeaders' | 'absentAnonControls'
> & { readonly jarLineage?: JarLineage } & Partial<HostUniverseStamp> // P46: absent only at rest; hydrate states `unattested`
/** The sealed fact of one kernel exchange view (every capture's one projection). */
export function kisFactOf(ex: OracleExchange): KisFact {
  return {
    exchangeId: ex.exchangeId,
    seq: typeof ex.seq === 'number' ? ex.seq : null,
    origin: ex.origin,
    method: ex.method,
    path: ex.path,
    ...queryFieldsOf(captureLosslessQueryPlane(ex.path, ex.query)),
    ...(ex.requestHeaders ? { requestHeaders: { ...ex.requestHeaders } } : {}),
    ...(ex.requestBody !== undefined ? { requestBody: ex.requestBody } : {}),
    status: ex.status,
    ...(ex.responseHeaders ? { responseHeaders: { ...ex.responseHeaders } } : {}),
    ...(ex.responseBody !== undefined ? { responseBody: ex.responseBody } : {}),
    ...(ex.responseJson !== undefined ? { responseJson: ex.responseJson } : {}),
    ...('responseBinary' in ex && ex.responseBinary
      ? { responseBinary: { ...ex.responseBinary } }
      : {}),
    actorPersona: ex.actorPersona,
    actorTenant: ex.actorTenant,
    ...('actorRole' in ex && ex.actorRole !== undefined ? { actorRole: ex.actorRole } : {}),
    ...('credentialFingerprint' in ex && ex.credentialFingerprint !== undefined
      ? { credentialFingerprint: ex.credentialFingerprint }
      : {}),
    ...('wireAuthCustody' in ex && ex.wireAuthCustody !== undefined
      ? { wireAuthCustody: ex.wireAuthCustody }
      : {}),
    ...kisCapturedArmIdentityOf(ex),
    ...('isShareOrGrantMutation' in ex && ex.isShareOrGrantMutation !== undefined
      ? { isShareOrGrantMutation: ex.isShareOrGrantMutation }
      : {}),
    ...(typeof ex.sentOrder === 'number' ? { sentOrder: ex.sentOrder } : {}),
    ...(typeof ex.doneOrder === 'number' ? { doneOrder: ex.doneOrder } : {}),
    ...windowStamps(ex),
  }
}
/** What two recordings of one hop always share: a masked and a raw view differ in headers and bodies, never here. */
const requestIdentityOf = (ex: OracleExchange): string =>
  JSON.stringify([ex.origin, ex.method, ex.path.split('?', 1)[0], ex.status, ex.actorPersona])

/**
 * First-seen wins (stable fact order = kernel input order). Claims cite facts by exchange id, so two different exchanges
 * under one id have no capsule: dropping either would replay evidence the live kernel did not judge. The capture throws,
 * which the live tap reports as `persist_failed`.
 */
function collectFacts(groups: ReadonlyArray<ReadonlyArray<OracleExchange | undefined>>): KisFact[] {
  const out = new Map<string, { readonly identity: string; readonly fact: KisFact }>()
  for (const ex of groups.flat()) {
    if (!ex) continue
    const identity = requestIdentityOf(ex)
    const first = out.get(ex.exchangeId)
    if (first === undefined) out.set(ex.exchangeId, { identity, fact: kisFactOf(ex) })
    else if (first.identity !== identity) throw new KisExchangeIdCollisionError(ex.exchangeId)
  }
  return [...out.values()].map(({ fact }) => fact)
}
/** Two different exchanges of one kernel input share an exchange id. */
class KisExchangeIdCollisionError extends TypeError {
  constructor(exchangeId: string) {
    super(`KIS capture: two different exchanges share the exchange id ${exchangeId}`)
    this.name = 'KisExchangeIdCollisionError'
  }
}
function personasFromFacts(
  facts: readonly KisFact[],
  extra: readonly KisPersona[] = [],
): KisPersona[] {
  const out = new Map<string, KisPersona>(extra.map(p => [p.handle, p]))
  for (const f of facts) {
    if (!f.actorPersona || out.has(f.actorPersona)) continue
    out.set(f.actorPersona, {
      handle: f.actorPersona,
      tenantRef: f.actorTenant,
      role: f.actorRole ?? null,
    })
  }
  return [...out.values()]
}
const idOf = (ex: { exchangeId: string } | undefined | null): string | null =>
  ex?.exchangeId ?? null
const outcomeOf = (confirmed: boolean): KisOutcome => (confirmed ? 'confirmed' : 'rejected')

/** Shared tenancy / RBAC capture shape: control-list claim ids + the `rejectedBy`-keyed verdict. */
interface ExchangeFamilyInput {
  readonly controlExchanges?: readonly OracleExchange[]
  readonly anonExchanges?: readonly OracleExchange[]
  readonly transcript?: readonly OracleExchange[]
  readonly priorRunGrants?: readonly OracleExchange[]
}
interface ExchangeFamilyVerdict {
  readonly confirmed: boolean
  readonly rejectedBy: string | null
  readonly reason: string
  readonly operationKey: string | null
}
const exchangeFamilyFacts = (
  input: ExchangeFamilyInput,
  anchors: ReadonlyArray<OracleExchange | undefined>,
): KisFact[] =>
  collectFacts([
    anchors,
    input.controlExchanges ?? [],
    input.anonExchanges ?? [],
    input.transcript ?? [],
    input.priorRunGrants ?? [],
  ])
type FamilyClaimLists = Pick<
  KisClaims,
  'anonControls' | 'controls' | 'transcript' | 'priorRunGrants'
>
const exchangeFamilyClaimLists = (input: ExchangeFamilyInput): FamilyClaimLists => ({
  anonControls: (input.anonExchanges ?? []).map(e => e.exchangeId),
  controls: (input.controlExchanges ?? []).map(e => e.exchangeId),
  transcript: Array.isArray(input.transcript) ? input.transcript.map(e => e.exchangeId) : null,
  priorRunGrants: (input.priorRunGrants ?? []).map(e => e.exchangeId),
})
function exchangeFamilySnapshot(
  oracle: KisOracle,
  verdict: ExchangeFamilyVerdict,
  meta: KisCaptureMeta,
  facts: KisFact[],
  rest: Pick<KernelInputSnapshotV1, 'canaries' | 'policyPremise' | 'claims'>,
): KernelInputSnapshotV1 {
  return {
    schemaVersion: KIS_SCHEMA_VERSION,
    armIdentitySchemaVersion: KIS_ARM_IDENTITY_SCHEMA_VERSION,
    oracle,
    opId: meta.opId ?? verdict.operationKey,
    outcome: outcomeOf(verdict.confirmed),
    reasonCode: verdict.rejectedBy,
    failedStage: meta.failedStage ?? null,
    facts,
    personas: personasFromFacts(facts, meta.personas),
    ...rest,
    ...capturedCustodyOf(meta),
    verdict: {
      confirmed: verdict.confirmed,
      reasonCode: verdict.rejectedBy,
      rejectedBy: verdict.rejectedBy,
      reason: verdict.reason,
    },
  }
}

export function captureTenancyCanarySnapshot(
  input: TenancyCanaryInput,
  verdict: TenancyCanaryVerdict,
  meta: KisCaptureMeta & { oracle?: 'tenancy_canary' | 'matrix_sweep' } = {},
): KernelInputSnapshotV1 {
  const seedAnchored = anchorsVictimSetup(input.mode)
  const anchor = seedAnchored ? input.victimSetupExchange : input.beforeReadExchange
  const w = input.secondaryFkAttachWitness
  const facts = exchangeFamilyFacts(input, [
    anchor,
    input.probeExchange,
    input.victimSetupExchange,
    input.beforeReadExchange,
    input.afterReadExchange,
    input.attackerBaselineExchange,
    ...(w ? [w.ownWrites[0].exchange, w.ownWrites[1].exchange, w.controlAfterRead] : []),
  ])
  return exchangeFamilySnapshot(meta.oracle ?? 'tenancy_canary', verdict, meta, facts, {
    canaries: kisCanariesOfLedger(input.hostMintLedger),
    policyPremise: null,
    claims: {
      mode: input.mode,
      probe: input.probeExchange.exchangeId,
      anchor: idOf(anchor),
      before: seedAnchored ? idOf(input.beforeReadExchange) : null,
      after: idOf(input.afterReadExchange),
      attackerBaseline: idOf(input.attackerBaselineExchange),
      ...exchangeFamilyClaimLists(input),
      victimCanary: input.victimCanary,
      ...(input.mutationCanary !== undefined ? { mutationCanary: input.mutationCanary } : {}),
      ...(input.secondaryFkField !== undefined ? { secondaryFkField: input.secondaryFkField } : {}),
      ...(w ? { secondaryFkAttachWitness: ownFkWitnessClaimOf(w) } : {}),
      ...windowPremises(input),
      ...encodeKisTenantHierarchy(input.tenantHierarchy),
      ...encodeKisDeclaredProbeRoute(input.declaredProbeRoute, input.probeExchange.path),
    },
  })
}

/** Persisted layout a capsule was read from: v1 plain JSON / v2 `kis-tagged/v1` (both upcast on read) / v3 `kis-cas/v3`. */
export type KisStorageFormat = 'v1_plain' | 'v2_tagged' | 'v3_content_addressed'
export type KisReadFailure =
  | 'malformed_json'
  | 'unknown_codec'
  | 'malformed_record'
  | 'invalid_capsule'
  | KisExchangeIntegrityReason
export type KisReadResult =
  | {
      readonly ok: true
      readonly snapshot: KernelInputSnapshotV1
      readonly storage: KisStorageFormat
    }
  | { readonly ok: false; readonly reason: KisReadFailure }

/**
 * c111 W0-B: THE single reader of persisted capsule JSON. Legacy v1 (plain) and v2 (`kis-tagged/v1`) rows upcast
 * deterministically to the same in-memory capsule a v3 (`kis-cas/v3`) row hydrates to; every v3 exchange reference
 * resolves through the run-scoped `exchanges` resolver and is SHA-256 verified (missing / mismatched -> refused whole).
 * Structural validation is fail closed: unknown codecs and schema versions are refused, never coerced.
 */
export function readKernelInputSnapshot(
  json: string,
  exchanges: KisExchangeResolver,
): KisReadResult {
  let v: unknown
  try {
    v = JSON.parse(json)
  } catch (err) {
    if (err instanceof SyntaxError) return { ok: false, reason: 'malformed_json' }
    throw err
  }
  let storage: KisStorageFormat = 'v1_plain'
  if (isRec(v) && v.codec !== undefined) {
    // Only codec-stamped capsules are tag-decoded: legacy v1 rows stay byte-for-byte plain JSON.
    if (v.codec !== KIS_RECORD_CODEC && v.codec !== KIS_CAS_CODEC)
      return { ok: false, reason: 'unknown_codec' }
    storage = v.codec === KIS_CAS_CODEC ? 'v3_content_addressed' : 'v2_tagged'
    const v3 = storage === 'v3_content_addressed'
    try {
      v = v3
        ? replayRecordWith(v, sha256 => resolveKisExchange(exchanges, sha256))
        : replayKernelRecord(v)
    } catch (err) {
      if (err instanceof KisExchangeIntegrityError) return { ok: false, reason: err.reason }
      if (err instanceof TypeError) return { ok: false, reason: 'malformed_record' }
      throw err
    }
    delete (v as Record<string, unknown>).codec
  }
  const parsed = validatedCapsule(v),
    recorded = parsed?.bindingLedger
  if (!parsed || (recorded !== undefined && !isKisBindingLedger(recorded)))
    return { ok: false, reason: 'invalid_capsule' }
  // systemic-7f3a7c1298: every kernel-input arm (facts, causal ledger, header-contract arms, scenario arms) reads an
  // explicit identity: a stamped capsule's stripped one `fact_log_unbound`, only an unstamped one `legacy_pre_w1`.
  const schema = kisArmIdentitySchemaOf(parsed)
  // A non-codec capsule holds no kernel input: it round-trips losslessly, never re-armed.
  const armed = parsed.custody !== undefined ? parsed : withCapsuleArmIdentities(parsed, schema)
  // The Tier 2 fact view of a causal / header-contract / scenario capsule is derived from its one persisted kernel input
  // (`parsed`: each arm decodes once under `schema`, so an armed pre-W1 marker is never re-decoded as a recorded one).
  const view = capsuleFactViewOf(parsed, schema)
  const snapshot =
    view === null
      ? armed
      : { ...armed, facts: view, claims: { ...armed.claims, ...capsuleRunWideClaimOf(parsed) } }
  // OB-W1C: the recorded binding ledger re-sealed into the live seal's canonical host order (the identical value).
  if (recorded === undefined) return { ok: true, snapshot, storage }
  return {
    ok: true,
    snapshot: { ...snapshot, bindingLedger: resealHostBindingLedger(recorded) },
    storage,
  }
}

/** Self-contained (`kis-tagged/v1`) JSON value of a hydrated capsule, readable with no `kis_exchanges` backing. */
export const inlineKernelInputSnapshot = (s: KernelInputSnapshotV1): unknown =>
  recordKernelCall({ ...s, codec: KIS_RECORD_CODEC })

/** The strict envelope codecs every capsule shares, whichever custody it carries. */
const envelopeDecodes = (s: {
  readonly facts: readonly unknown[]
  readonly canaries: readonly unknown[]
  readonly claims: object
}): boolean =>
  factsAndClaimListsDecode(s.facts, { ...s.claims }) &&
  s.canaries.every(c => decodeKisPlantedRow(c).ok && decodeKisMintCustody(c).ok) &&
  decodeKisTenantHierarchy(s.claims).kind !== 'malformed' &&
  decodeKisDeclaredProbeRoute(s.claims).kind !== 'malformed'

function validatedCapsule(raw: unknown): KernelInputSnapshotV1 | null {
  const v = isRec(raw) && raw.oracle === KIS_CAUSAL_ORACLE ? upcastKisCausalCapsule(raw) : raw
  if (!isRec(v) || typeof v.oracle !== 'string' || !Array.isArray(v.facts)) return null
  // The custody tag is closed: a non-codec round decodes through its own codec (no kernel body to gate), any other is refused.
  if (v.custody !== undefined) {
    const gap = v.oracle === KIS_CAUSAL_ORACLE ? null : parseHostGapCapsule(v)
    return gap !== null && envelopeDecodes(gap) ? gap : null
  }
  // Exactly one version per family: `3` is the causal capsule (a v2 one upcast losslessly), `1` every other.
  const causal = v.oracle === KIS_CAUSAL_ORACLE
  if (v.schemaVersion !== (causal ? KIS_CAUSAL_SCHEMA_VERSION : KIS_SCHEMA_VERSION)) return null
  if (causal !== isKisCausalCapsule(v.causal) || (!causal && v.causal !== undefined)) return null
  if (
    v.armIdentitySchemaVersion !== undefined &&
    v.armIdentitySchemaVersion !== KIS_ARM_IDENTITY_SCHEMA_VERSION
  )
    return null
  if (
    !isRec(v.claims) ||
    typeof v.claims.probe !== 'string' ||
    !Array.isArray(v.canaries) ||
    !isRec(v.verdict)
  )
    return null
  // Planted-row slots and mint custody (`purpose` + `draw`) decode losslessly or the capsule is refused.
  // DJ-GFT S3: a recorded tenant hierarchy decodes strictly (canonical sorted pairs) or the capsule is refused.
  if (!envelopeDecodes({ facts: v.facts, canaries: v.canaries, claims: v.claims })) return null
  // P2-2B-3: the legacy `browser_exec` capsule family is retired (its rows replay as causal capsules only).
  if (v.browserExec !== undefined) return null
  // Likewise a `header_contract` capsule carries exactly its kernel input, in one of the two kernel modes.
  const headerContract = v.oracle === 'header_contract'
  if (
    headerContract !== isRec(v.headerContract) ||
    (!headerContract && v.headerContract !== undefined)
  )
    return null
  if (isRec(v.headerContract)) {
    const mode = v.headerContract.mode
    if (mode !== 'open_redirect' && mode !== 'cors_credentialed_read') return null
    // Host witnesses are re-minted on hydrate: a capsule carrying one that cannot be is refused, never replayed unbranded.
    if (!headerContractRemintable(v.headerContract)) return null
  }
  // P2-2B-5: the legacy `oob_custody` capsule family is retired (OOB rounds replay as causal capsules only).
  if (v.oobCustody !== undefined) return null
  if (!scenarioCapsuleParses(v) || !authzCoreParses(v)) return null
  // PGI E5: a recorded run-grant custody plane decodes whole (canonically re-encoded) or the capsule is refused.
  const custody = decodeCustodyPlane(v)
  if (custody.kind === 'malformed') return null
  const capsule = (custody.kind === 'recorded'
    ? { ...v, runGrantCustody: custody.plane }
    : v) as unknown as KernelInputSnapshotV1
  // Only an exchange-fact capsule's `facts` are its kernel input: every other family (a round-less legacy
  // `query_differential` row too) cites ids its persisted facts never held.
  if (causal || headerContract || isKisScenarioFamily(v.oracle)) return capsule
  return resolveExchangeClaims(capsule.facts, capsule.claims).kind === 'resolved' ? capsule : null
}

/** The store allocates the per-run `attemptIndex` atomically at insert time (never a process-memory counter). */
/**
 * A run store's structured refusal of one capsule insert: its persisted bytes (post-CAS `snapshot_json` plus every
 * externalized body new to the run) would cross the run's storage ceiling, so nothing of it is written.
 */
export interface KisRunStorageRefusal {
  readonly refused: 'run_storage_ceiling_clipped'
  readonly incomingBytes: number
}
export interface KisStoreLike {
  insertKernelInputSnapshot(
    row: KernelInputSnapshotInsert,
  ): KernelInputSnapshotRow | KisRunStorageRefusal
}
export type SaveKernelInputSnapshotResult =
  | { readonly saved: true; readonly row: KernelInputSnapshotRow }
  | {
      readonly saved: false
      readonly reason: 'snapshot_over_cap' | 'run_storage_ceiling_clipped'
      readonly bytes: number
    }

/** A credential the kernel ALREADY treats as masked (`credKey` -> no principal key): its own predicate, never drift. */
const kernelMaskedCredential = (v: string): boolean =>
  credKey({ requestHeaders: { authorization: v } } as unknown as Parameters<typeof credKey>[0]) ===
  ''
/** Secret-free, equality-preserving copy of a capsule (`kis-sanitize.ts`, bound to that masked predicate). Idempotent. */
export function sanitizeKernelInputSnapshot(
  s: KernelInputSnapshotV1,
  texts: KisTextWork = DIRECT_TEXT_WORK,
): KernelInputSnapshotV1 {
  return sanitizeKernelInputSnapshotWith(kernelMaskedCredential, s, texts)
}
/** The decisive probe's fact as the sanitized capsule carries it, no other exchange redacted; `null`: none recorded. */
export const sanitizedProbeFactOf = (
  s: KernelInputSnapshotV1,
  texts: KisTextWork,
): KisFact | null =>
  s.claims.probe === null
    ? null
    : capsuleFactById(s, kisArmIdentitySchemaOf(s), s.claims.probe, isWanted =>
        sanitizeKisArmsWith(kernelMaskedCredential, s, texts, isWanted),
      )

/** One capsule as its store row, or the bytes that put it over the per-capsule ceiling. */
type PreparedKernelInputSnapshot =
  | { readonly kind: 'prepared'; readonly insert: KernelInputSnapshotInsert }
  | { readonly kind: 'over_cap'; readonly bytes: number }

/**
 * Sanitize + encode one capsule for its store. An over-cap capsule is refused whole with a structured `snapshot_over_cap` reason:
 * never truncated, never body-elided (a persisted capsule is the verbatim kernel input, so replay never judges a
 * rewritten fact the live kernel did not see).
 */
export function prepareKernelInputSnapshot(
  snapshot: KernelInputSnapshotV1,
  at: { readonly runId: string },
  texts: KisTextWork,
): PreparedKernelInputSnapshot {
  const clean = sanitizeKernelInputSnapshot(snapshot, texts)
  // c111 W0-B: every capsule persists as `kis-cas/v3` (large bodies once per run in `kis_exchanges`), so the per-capsule
  // ceiling bounds the persisted post-CAS `snapshot_json` bytes; the run store admits the capsule's full persisted bytes
  // (JSON + bodies new to the run) against the run's storage ceiling BEFORE writing (`KisRunStorageRefusal`).
  const { tree, exchanges } = externalizeKisExchanges(recordKernelCall(clean), texts.digested)
  const snapshotJson = JSON.stringify({
    ...(tree as Record<string, unknown>),
    codec: KIS_CAS_CODEC,
  })
  const bytes = Buffer.byteLength(snapshotJson, 'utf8')
  if (bytes > KIS_SNAPSHOT_JSON_CEILING) return { kind: 'over_cap', bytes }
  const insert = {
    runId: at.runId,
    oracle: clean.oracle,
    opId: clean.opId,
    outcome: clean.outcome,
    reasonCode: clean.reasonCode,
    snapshotJson,
    exchanges,
  }
  return { kind: 'prepared', insert }
}

/** {@link prepareKernelInputSnapshot} + insert, on the calling thread (a live run saves through `kis-save-thread.ts`). */
export function saveKernelInputSnapshot(
  store: KisStoreLike,
  snapshot: KernelInputSnapshotV1,
  at: { readonly runId: string },
  texts: KisTextWork = DIRECT_TEXT_WORK,
): SaveKernelInputSnapshotResult {
  const prepared = prepareKernelInputSnapshot(snapshot, at, texts)
  if (prepared.kind === 'over_cap')
    return { saved: false, reason: 'snapshot_over_cap', bytes: prepared.bytes }
  const row = store.insertKernelInputSnapshot(prepared.insert)
  if ('refused' in row) return { saved: false, reason: row.refused, bytes: row.incomingBytes }
  return { saved: true, row }
}
