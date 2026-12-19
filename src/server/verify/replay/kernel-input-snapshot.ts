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
import type { BrowserExecInput } from '../../kernel/oracles/browser-exec.ts'
import type { OobCustodyInput } from '../../kernel/oracles/oob-custody.ts'
import type { BrowserCrossOriginReadWitness, BrowserNavCarrier, HeaderContractInput, HeaderContractVerdict } from '../../kernel/index.ts'
import type { HostVerifiedExchangeWitness } from '../../kernel/support/host-exchange-witness.ts'
import type { WireHeadersLike, WitnessedWireExchange } from '../../kernel/wire-leaves.ts'
import type {
  FlowCanaryFact, FlowCanaryInput, FlowCanaryMint, HostCanaryMintRecord, IntraTenantRbacExchange,
  IntraTenantRbacInput, IntraTenantRbacVerdict, IntraTenantRolePremise, TenancyCanaryExchange, TenancyCanaryInput,
  TenancyCanaryMode, TenancyCanaryVerdict,
} from '../../kernel/index.ts'
import type { KernelInputSnapshotInsert, KernelInputSnapshotRow } from '../../store.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { WireAuthCustodyPlane } from '../../core/ports/kernel-host-ports.ts'
import { credKey } from '../../kernel/support/request-credentials.ts'
import { sanitizeKernelInputSnapshotWith } from './kis-sanitize.ts'
import { decodeCustodyPlane, encodeCustodyPlane, type KisRunGrantCustody } from './kernel-input-custody-codec.ts'
import type { RunGrantIsolationCustody } from '../coding-prove/prove-prior-run-custody.ts'
import {
  decodeKisPlantedRow, encodeKisPlantedRow, KIS_PLANTED_ROW_CUSTODY_TAG, kernelPlantedRowOf, liveMintPlantedRowSlot,
  type KisPlantedRowFields,
} from './kis-planted-row-codec.ts'
import {
  hydrateOobCustodyMacCustody, isKisOobCustodyCapsule, oobCapsuleCanaryValues, sealOobCustodyMacCustody, type KisOobCustodyInput,
} from './kis-oob-custody-capsule.ts'
import { mintRecordDrawOf } from '../../kernel/support/formatted-canary-custody.ts'
import { decodeKisMintCustody, encodeKisMintDraw, type KisMintCustodyFields } from './kis-mint-custody-codec.ts'
import { KIS_SNAPSHOT_JSON_CEILING } from '../../run-safety-budgets.ts'
import { sealHostBindingLedger, type SealedHostBindingLedger } from '../coding-prove/prove-binding-ledger.ts'
import { isKisBindingLedger } from './kis-binding-ledger-capsule.ts'
import type { CausalProofFacadeResult } from '../../kernel/index.ts'
import {
  headerContractRemintable, kisWireExchange, kisWireWitness, remintedWitness, resealWireExchange, scenarioCapsuleParses,
  type KisScenarioSnapshotV1,
} from './kis-extended-capsules.ts'
import {
  externalizeKisExchanges, KIS_BLOB_TAG, KIS_CAS_CODEC, KIS_EXCHANGE_TAG, KIS_SUBTREE_TAG, KisExchangeIntegrityError, kisBlobBytes,
  parseKisSubtree, resolveKisExchange, type KisExchangeIntegrityReason, type KisExchangeResolver,
} from './kis-v3-store-codec.ts'
import {
  causalCapsuleCanaryValues, causalCapsuleClaimsOf, causalKisVerdictOf, isKisCausalCapsule, KIS_CAUSAL_ORACLE, KIS_CAUSAL_SCHEMA_VERSION,
  type KisCausalProofInput, upcastKisCausalCapsule,
} from './kis-causal-capsule.ts'

export const KIS_SCHEMA_VERSION = 1 as const
/**
 * `KernelCallRecorder` tagged-JSON codec id, stamped as `codec` on persisted rows only (Map / Set / byte values survive
 * persistence); legacy rows carry no stamp and decode as plain JSON.
 */
export const KIS_RECORD_CODEC = 'kis-tagged/v1' as const

export type KisOracle =
  | 'flow_canary' | 'tenancy_canary' | 'access_control' | 'matrix_sweep' | 'browser_exec' | 'header_contract' | (string & {})
export type KisOutcome = 'confirmed' | 'rejected'

/** One exchange as the kernel saw it (union of the flow/tenancy/RBAC exchange shapes). */
export interface KisFact extends KisWindowStamps {
  readonly exchangeId: string
  readonly seq: number | null
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly query?: Readonly<Record<string, string>>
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
  /**
   * Host credential-identity fingerprint (`IntraTenantRbacExchange.credentialFingerprint`): the kernel's principal key
   * when the recorded credential headers are scrubbed, so replay must keep it (persisted as a stable `kis-fp:` digest).
   */
  readonly credentialFingerprint?: string | null
  /** Broker wire-auth custody plane (run-scoped HMACs + names only): the RBAC principal key replay must keep. */
  readonly wireAuthCustody?: WireAuthCustodyPlane | null
  readonly isShareOrGrantMutation?: boolean
  readonly shareGrant?: { readonly target: string | null }
  /** BH83: prove-host event-order stamps; replay keeps the kernel's window / chronology vetoes. */
  readonly sentOrder?: number | null
  readonly doneOrder?: number | null
}
export interface KisPersona { readonly handle: string; readonly tenantRef: string | null; readonly role: string | null }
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
}
/** The kernel planted row of a parsed capsule canary (parse already refused every undecodable slot). */
const kernelRowOfCanary = (c: KisCanary) => {
  const d = decodeKisPlantedRow(c)
  return d.ok ? kernelPlantedRowOf(d.slot) : {}
}
/** Which recorded facts play which role in the kernel input (exchange ids into `facts`), plus the tenancy window premises. */
export interface KisClaims extends Pick<TenancyCanaryInput, 'peerIsolation' | 'originQuiesceProof'> {
  readonly mode?: string
  readonly probe: string
  /** Flow seed / tenancy victim-setup (read) or before-readback (write/delete) anchor. */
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
  /** `flow_canary`: host-attested prober identities (replay parity for the seed share-grant exemption). */
  readonly probeIdentifiers?: readonly string[]
  readonly mutationCanary?: string
  readonly secondaryFkField?: string
  readonly targetTenant?: string | null
  readonly readbackMarker?: string
  readonly readbackField?: string
}
export interface KisKernelResult {
  readonly confirmed: boolean
  readonly reasonCode: string | null
  readonly rejectedBy: string | null
  readonly reason: string
  readonly missingFact?: string | null
}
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
  readonly policyPremise: IntraTenantRolePremise | null
  readonly verdict: KisKernelResult
  /** OB-W1C: the settlement's sealed host binding ledger (tenancy live settlements); absent on other / legacy capsules. */
  readonly bindingLedger?: SealedHostBindingLedger
  /** PGI E5: the probe's run-grant custody (`pre_run_vault` atoms + prober identity); absent on legacy capsules. */
  readonly runGrantCustody?: KisRunGrantCustody
}
/** Exchange-fact families (flow / tenancy / RBAC): the kernel input is hydrated from `facts` + `claims`. */
export interface KisExchangeSnapshotV1 extends KisSnapshotEnvelope {
  readonly browserExec?: never; readonly headerContract?: never; readonly oobCustody?: never; readonly causal?: never
}
/**
 * `browser_exec` (`xss_stored` / `xss_reflected` / `xss_dom`; persisted `oracle: 'browser_exec'`, discriminated by
 * `browserExec`): the kernel sees host-attested navigations, not HTTP facts, so the capsule carries the sanitized
 * kernel input itself (`claims.probe` = probe navigation id,
 * `claims.anchor` = the planting write exchange id or `null`, `claims.controls` = the clean-twin navigation id).
 */
export interface KisBrowserExecSnapshotV1 extends KisSnapshotEnvelope {
  readonly browserExec: BrowserExecInput
  readonly headerContract?: never; readonly oobCustody?: never; readonly causal?: never
}
/** Plain host witness of a persisted wire exchange (the symbol brand + seal never survive JSON; hydrate re-mints both). */
export interface KisWireWitness {
  readonly signedExchangeId: string
  readonly verifiedBy: HostVerifiedExchangeWitness['verifiedBy']
  readonly contentDigest?: string
}
export type KisWireExchange = Omit<WitnessedWireExchange, 'hostWitness'> & { readonly hostWitness: KisWireWitness }
export type KisCorsBrowserWitness = Omit<BrowserCrossOriginReadWitness, 'hostWitness'> & { readonly hostWitness: KisWireWitness }
/** Distributive over the `kind` union, so a `live_nav` transcript round-trips with its arms verbatim. */
export type KisNavBrowserWitness = BrowserNavCarrier extends infer W
  ? W extends BrowserNavCarrier ? Omit<W, 'hostWitness'> & { readonly hostWitness: KisWireWitness } : never : never
/** The `header_contract` kernel input as plain data (`HeaderContractInput` with every host witness unbranded). */
export type KisHeaderContractInput =
  | {
      readonly mode: 'cors_credentialed_read'; readonly canaryOrigin: string
      readonly victimRead: KisWireExchange; readonly anonControl: KisWireExchange
      readonly browserExecWitness: KisCorsBrowserWitness | null
    }
  | {
      readonly mode: 'open_redirect'; readonly canaryOrigin: string
      readonly variantProbe: KisWireExchange; readonly benignControl: KisWireExchange
      readonly transcript: readonly KisWireExchange[]
      /** Isolated Chromium navigation witness (absent on capsules persisted before the browser carrier existed). */
      readonly browserNavWitness?: KisNavBrowserWitness | null
    }
/**
 * `header_contract` (`open_redirect` / `cors_credentialed_read`; persisted `oracle: 'header_contract'`, discriminated by
 * `headerContract`): the kernel sees host-sealed wire exchanges (multi-value headers, binary custody, host order stamps),
 * so the capsule carries the sanitized kernel input itself (`claims.probe` = variant / victim read id, `claims.controls`
 * = benign control, `claims.anonControls` = anonymous control, `claims.transcript` = the open-redirect round).
 */
export interface KisHeaderContractSnapshotV1 extends KisSnapshotEnvelope {
  readonly headerContract: KisHeaderContractInput
  readonly browserExec?: never; readonly oobCustody?: never; readonly causal?: never
}
/**
 * C94 M6 `oob_custody` (`ssrf` / `xxe` / `blind_oob`; persisted `oracle: 'oob_custody'`, discriminated by `oobCustody`):
 * the exact kernel input with `hmacKey` replaced by per-token MAC verdicts (`kis-oob-custody-capsule.ts`; no key at rest).
 */
export interface KisOobCustodySnapshotV1 extends KisSnapshotEnvelope {
  readonly oobCustody: KisOobCustodyInput
  readonly browserExec?: never; readonly headerContract?: never; readonly causal?: never
}
/**
 * C95-S1E `causal_authz` (`schemaVersion: 3`, discriminated by `causal`): the exact `kernel.evaluateCausalProof` request of
 * any `CausalProofRequest` family (`kis-causal-capsule.ts`; claim ids via `causalCapsuleClaimsOf`; `claims.transcript` = ledger).
 */
export interface KisCausalSnapshotV3 extends KisSnapshotEnvelope<typeof KIS_CAUSAL_SCHEMA_VERSION> {
  readonly causal: KisCausalProofInput
  readonly browserExec?: never; readonly headerContract?: never; readonly oobCustody?: never
}
/** Every persisted capsule family (`schemaVersion: 1`, plus the `schemaVersion: 3` causal capsule). */
export type KernelInputSnapshotV1 = KisScenarioSnapshotV1 | NoScenario<
  KisExchangeSnapshotV1 | KisBrowserExecSnapshotV1 | KisHeaderContractSnapshotV1 | KisOobCustodySnapshotV1 | KisCausalSnapshotV3>
/** C103-W0-D: every non-scenario family carries no `scenario` capsule (`kis-extended-capsules.ts`). */
type NoScenario<T> = T extends unknown ? T & { readonly scenario?: never } : never
export interface KisCaptureMeta {
  readonly opId?: string | null; readonly failedStage?: string | null; readonly personas?: readonly KisPersona[]
  readonly bindingLedger?: SealedHostBindingLedger; readonly runGrantCustody?: RunGrantIsolationCustody
}

// ------------------------------------------------------------------------------------------------
// Capture (native kernel input -> snapshot)
// ------------------------------------------------------------------------------------------------

type OracleExchange = TenancyCanaryExchange | IntraTenantRbacExchange
/** Tenancy window stamps (fact-log seq for the `priorRunGrants` handle veto, stale tag, custody header names); absent stays absent. */
type KisWindowStamps = Pick<TenancyCanaryExchange, 'factLogSeq' | 'evidenceInvalid' | 'attestedAuthHeaders'>
const windowStamps = ({ factLogSeq: s, evidenceInvalid: t, attestedAuthHeaders: h }: KisWindowStamps & Pick<KisFact, 'exchangeId'>) => ({
  ...(s !== undefined ? { factLogSeq: s } : {}), ...(t !== undefined ? { evidenceInvalid: t } : {}),
  ...(h !== undefined ? { attestedAuthHeaders: h } : {}) })
const isRec = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)
export function headerMapToLines(h: Readonly<Record<string, string>> | undefined): string | undefined {
  if (h === undefined) return undefined
  return Object.entries(h).map(([k, v]) => (k.startsWith('x-kis-raw-') ? v : `${k}: ${v}`)).join('\r\n')
}
function oracleExchangeToFact(ex: OracleExchange): KisFact {
  return {
    exchangeId: ex.exchangeId, seq: typeof ex.seq === 'number' ? ex.seq : null, origin: ex.origin, method: ex.method, path: ex.path,
    ...(ex.query ? { query: { ...ex.query } } : {}), ...(ex.requestHeaders ? { requestHeaders: { ...ex.requestHeaders } } : {}),
    ...(ex.requestBody !== undefined ? { requestBody: ex.requestBody } : {}), status: ex.status,
    ...(ex.responseHeaders ? { responseHeaders: { ...ex.responseHeaders } } : {}),
    ...(ex.responseBody !== undefined ? { responseBody: ex.responseBody } : {}),
    ...(ex.responseJson !== undefined ? { responseJson: ex.responseJson } : {}),
    ...('responseBinary' in ex && ex.responseBinary ? { responseBinary: { ...ex.responseBinary } } : {}),
    actorPersona: ex.actorPersona, actorTenant: ex.actorTenant,
    ...('actorRole' in ex && ex.actorRole !== undefined ? { actorRole: ex.actorRole } : {}),
    ...('credentialFingerprint' in ex && ex.credentialFingerprint !== undefined
      ? { credentialFingerprint: ex.credentialFingerprint } : {}),
    ...('wireAuthCustody' in ex && ex.wireAuthCustody !== undefined ? { wireAuthCustody: ex.wireAuthCustody } : {}),
    ...('isShareOrGrantMutation' in ex && ex.isShareOrGrantMutation !== undefined ? { isShareOrGrantMutation: ex.isShareOrGrantMutation } : {}),
    ...(typeof ex.sentOrder === 'number' ? { sentOrder: ex.sentOrder } : {}),
    ...(typeof ex.doneOrder === 'number' ? { doneOrder: ex.doneOrder } : {}), ...windowStamps(ex),
  }
}
/** First-seen wins (stable fact order = kernel input order). */
function collectFacts(groups: ReadonlyArray<ReadonlyArray<OracleExchange | undefined>>): KisFact[] {
  const out = new Map<string, KisFact>()
  for (const g of groups) for (const ex of g) if (ex && !out.has(ex.exchangeId)) out.set(ex.exchangeId, oracleExchangeToFact(ex))
  return [...out.values()]
}
function personasFromFacts(facts: readonly KisFact[], extra: readonly KisPersona[] = []): KisPersona[] {
  const out = new Map<string, KisPersona>(extra.map(p => [p.handle, p]))
  for (const f of facts) {
    if (!f.actorPersona || out.has(f.actorPersona)) continue
    out.set(f.actorPersona, { handle: f.actorPersona, tenantRef: f.actorTenant, role: f.actorRole ?? null })
  }
  return [...out.values()]
}
const idOf = (ex: { exchangeId: string } | undefined | null): string | null => ex?.exchangeId ?? null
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
const exchangeFamilyFacts = (input: ExchangeFamilyInput, anchors: ReadonlyArray<OracleExchange | undefined>): KisFact[] =>
  collectFacts([anchors, input.controlExchanges ?? [], input.anonExchanges ?? [], input.transcript ?? [], input.priorRunGrants ?? []])
type FamilyClaimLists = Pick<KisClaims, 'anonControls' | 'controls' | 'transcript' | 'priorRunGrants'>
const exchangeFamilyClaimLists = (input: ExchangeFamilyInput): FamilyClaimLists => ({
  anonControls: (input.anonExchanges ?? []).map(e => e.exchangeId), controls: (input.controlExchanges ?? []).map(e => e.exchangeId),
  transcript: Array.isArray(input.transcript) ? input.transcript.map(e => e.exchangeId) : null,
  priorRunGrants: (input.priorRunGrants ?? []).map(e => e.exchangeId),
})
function exchangeFamilySnapshot(
  oracle: KisOracle, verdict: ExchangeFamilyVerdict, meta: KisCaptureMeta, facts: KisFact[],
  rest: Pick<KernelInputSnapshotV1, 'canaries' | 'policyPremise' | 'claims'>,
): KernelInputSnapshotV1 {
  return {
    schemaVersion: KIS_SCHEMA_VERSION, oracle, opId: meta.opId ?? verdict.operationKey, outcome: outcomeOf(verdict.confirmed),
    reasonCode: verdict.rejectedBy, failedStage: meta.failedStage ?? null, facts, personas: personasFromFacts(facts, meta.personas),
    ...rest, ...(meta.bindingLedger ? { bindingLedger: meta.bindingLedger } : {}),
    ...(meta.runGrantCustody ? { runGrantCustody: encodeCustodyPlane(meta.runGrantCustody) } : {}),
    verdict: { confirmed: verdict.confirmed, reasonCode: verdict.rejectedBy, rejectedBy: verdict.rejectedBy, reason: verdict.reason },
  }
}

const windowPremises = ({ peerIsolation: p, originQuiesceProof: q }: Pick<KisClaims, 'peerIsolation' | 'originQuiesceProof'>) =>
  ({ ...(p !== undefined ? { peerIsolation: p } : {}), ...(q !== undefined ? { originQuiesceProof: q } : {}) })
/**
 * Whether a tenancy mode's `claims.anchor` is its victim-setup exchange (the read / secondary-FK seed, and the
 * `derived_copy` victim seed its oracle binds O_b from); every other mode anchors on its before-readback. Capture and
 * hydrate share it, so a `derived_copy` snapshot never drops its seed and replays as `missing_victim_setup_exchange`.
 */
const anchorsVictimSetup = (mode: TenancyCanaryInput['mode'] | undefined): boolean =>
  mode === 'read' || mode === 'secondary_fk_write' || mode === 'derived_copy'
export function captureTenancyCanarySnapshot(
  input: TenancyCanaryInput, verdict: TenancyCanaryVerdict, meta: KisCaptureMeta & { oracle?: 'tenancy_canary' | 'matrix_sweep' } = {},
): KernelInputSnapshotV1 {
  const seedAnchored = anchorsVictimSetup(input.mode)
  const anchor = seedAnchored ? input.victimSetupExchange : input.beforeReadExchange
  const facts = exchangeFamilyFacts(input, [anchor, input.probeExchange, input.victimSetupExchange, input.beforeReadExchange,
    input.afterReadExchange, input.attackerBaselineExchange])
  const canaries: KisCanary[] = (Array.isArray(input.hostMintLedger) ? input.hostMintLedger : []).map((m: HostCanaryMintRecord) => ({
    value: m.canary, purpose: m.purpose, ownerPersona: m.ownerPersona, ownerTenant: m.ownerTenant,
    mintedInExchangeId: m.mintedInExchangeId ?? null, mintedSeq: m.mintedSeq ?? null,
    ...encodeKisPlantedRow(liveMintPlantedRowSlot(m)), ...encodeKisMintDraw(mintRecordDrawOf(m)),
  }))
  return exchangeFamilySnapshot(meta.oracle ?? 'tenancy_canary', verdict, meta, facts, {
    canaries, policyPremise: null,
    claims: {
      mode: input.mode, probe: input.probeExchange.exchangeId, anchor: idOf(anchor),
      before: seedAnchored ? idOf(input.beforeReadExchange) : null,
      after: idOf(input.afterReadExchange), attackerBaseline: idOf(input.attackerBaselineExchange),
      ...exchangeFamilyClaimLists(input), victimCanary: input.victimCanary,
      ...(input.mutationCanary !== undefined ? { mutationCanary: input.mutationCanary } : {}),
      ...(input.secondaryFkField !== undefined ? { secondaryFkField: input.secondaryFkField } : {}),
      ...windowPremises(input),
    },
  })
}

export function captureIntraTenantRbacSnapshot(
  input: IntraTenantRbacInput, verdict: IntraTenantRbacVerdict, meta: KisCaptureMeta = {},
): KernelInputSnapshotV1 {
  const facts = exchangeFamilyFacts(input, [input.probeExchange, input.privilegedControlExchange, input.beforeReadExchange,
    input.afterReadExchange, input.capabilityUnlockBeforeExchange, input.capabilityUnlockAfterExchange])
  return exchangeFamilySnapshot('access_control', verdict, meta, facts, {
    canaries: [], policyPremise: input.premise ?? null,
    claims: {
      probe: input.probeExchange.exchangeId, privilegedControl: idOf(input.privilegedControlExchange),
      before: idOf(input.beforeReadExchange), after: idOf(input.afterReadExchange),
      capabilityUnlockBefore: idOf(input.capabilityUnlockBeforeExchange), capabilityUnlockAfter: idOf(input.capabilityUnlockAfterExchange),
      ...exchangeFamilyClaimLists(input), targetTenant: input.targetTenant ?? null,
      ...(input.readbackMarker !== undefined ? { readbackMarker: input.readbackMarker } : {}),
      ...(input.readbackField !== undefined ? { readbackField: input.readbackField } : {}),
    },
  })
}

/** A relayed non-authz kernel verdict (`dispatchNonAuthzCustody` outcome or the family's own evaluator). */
export interface KisNonAuthzVerdict { readonly confirmed: boolean; readonly reasonCode: string; readonly reason: string }

/** One `browser_exec` kernel evaluation (the exact dispatched input, host mint attestation included) + its verdict. */
export function captureBrowserExecSnapshot(
  input: BrowserExecInput, verdict: KisNonAuthzVerdict, meta: KisCaptureMeta = {},
): KisBrowserExecSnapshotV1 {
  const reasonCode = verdict.confirmed ? null : verdict.reasonCode
  const navigationPersonas = [input.probe.persona, input.cleanTwin?.persona ?? null, input.write?.persona ?? null]
  const personas = new Map((meta.personas ?? []).map(p => [p.handle, p]))
  for (const h of navigationPersonas) if (h && !personas.has(h)) personas.set(h, { handle: h, tenantRef: null, role: null })
  return {
    schemaVersion: KIS_SCHEMA_VERSION, oracle: 'browser_exec', opId: meta.opId ?? null, outcome: outcomeOf(verdict.confirmed),
    reasonCode, failedStage: meta.failedStage ?? null, facts: [], personas: [...personas.values()],
    claims: {
      probe: input.probe.navigationId, anchor: input.write?.exchangeId ?? null,
      controls: input.cleanTwin ? [input.cleanTwin.navigationId] : [], anonControls: [], transcript: null,
    },
    canaries: [], policyPremise: null,
    verdict: { confirmed: verdict.confirmed, reasonCode, rejectedBy: reasonCode, reason: verdict.reason },
    browserExec: input,
  }
}

/** One `oob_custody` kernel evaluation: the exact input sealed key-safe (MAC verdicts, never `hmacKey`) + its verdict. */
export function captureOobCustodySnapshot(
  input: OobCustodyInput, verdict: KisNonAuthzVerdict, meta: KisCaptureMeta = {},
): KisOobCustodySnapshotV1 {
  const reasonCode = verdict.confirmed ? null : verdict.reasonCode
  const oobCustody = sealOobCustodyMacCustody(input)
  const canaries = oobCapsuleCanaryValues(oobCustody).map((value): KisCanary => ({
    value, purpose: 'oob_custody_token', ownerPersona: 'host', ownerTenant: null, mintedInExchangeId: null, mintedSeq: null,
  }))
  return {
    schemaVersion: KIS_SCHEMA_VERSION, oracle: 'oob_custody', opId: meta.opId ?? null, outcome: outcomeOf(verdict.confirmed),
    reasonCode, failedStage: meta.failedStage ?? null, facts: [], personas: [...(meta.personas ?? [])],
    claims: {
      probe: input.probe?.exchangeId ?? '', controls: input.inertControl ? [input.inertControl.exchangeId] : [],
      anonControls: [], transcript: null,
    },
    canaries, policyPremise: null,
    verdict: { confirmed: verdict.confirmed, reasonCode, rejectedBy: reasonCode, reason: verdict.reason },
    oobCustody,
  }
}

/** One `kernel.evaluateCausalProof` evaluation (the exact settled request) + its verdict, as a `schemaVersion: 3` capsule. */
export function captureCausalProofSnapshot(
  request: KisCausalProofInput, result: CausalProofFacadeResult, meta: KisCaptureMeta = {},
): KisCausalSnapshotV3 {
  const v = causalKisVerdictOf(result)
  const personas = new Map((meta.personas ?? []).map(p => [p.handle, p]))
  for (const { actorPersona: h } of request.ledger) {
    if (h && !personas.has(h)) personas.set(h, { handle: h, tenantRef: null, role: null })
  }
  const canaries = causalCapsuleCanaryValues(request).map((value): KisCanary => ({
    value, purpose: 'causal_delta_mint', ownerPersona: 'host', ownerTenant: null, mintedInExchangeId: null, mintedSeq: null,
  }))
  return {
    schemaVersion: KIS_CAUSAL_SCHEMA_VERSION, oracle: KIS_CAUSAL_ORACLE, opId: meta.opId ?? null, outcome: outcomeOf(v.confirmed),
    reasonCode: v.reasonCode, failedStage: meta.failedStage ?? null, facts: [], personas: [...personas.values()],
    claims: { ...causalCapsuleClaimsOf(request), transcript: request.ledger.map(e => e.exchangeId) },
    canaries, policyPremise: null,
    verdict: { confirmed: v.confirmed, reasonCode: v.reasonCode, rejectedBy: v.reasonCode, reason: v.reason },
    causal: request,
  }
}

/** One `header_contract` kernel evaluation (the exact evaluated input, browser witness included) + its verdict. */
export function captureHeaderContractSnapshot(
  input: HeaderContractInput, verdict: HeaderContractVerdict, meta: KisCaptureMeta = {},
): KisHeaderContractSnapshotV1 {
  const cors = input.mode === 'cors_credentialed_read'
  const headerContract: KisHeaderContractInput = cors
    ? {
        mode: input.mode, canaryOrigin: input.canaryOrigin, victimRead: kisWireExchange(input.victimRead),
        anonControl: kisWireExchange(input.anonControl),
        browserExecWitness: input.browserExecWitness
          ? { ...input.browserExecWitness, hostWitness: kisWireWitness(input.browserExecWitness.hostWitness) } : null,
      }
    : {
        mode: input.mode, canaryOrigin: input.canaryOrigin, variantProbe: kisWireExchange(input.variantProbe),
        benignControl: kisWireExchange(input.benignControl), transcript: input.transcript.map(kisWireExchange),
        browserNavWitness: input.browserNavWitness
          ? { ...input.browserNavWitness, hostWitness: kisWireWitness(input.browserNavWitness.hostWitness) } : null,
      }
  const arms = headerContract.mode === 'cors_credentialed_read'
    ? [headerContract.victimRead, headerContract.anonControl] : [headerContract.variantProbe, ...headerContract.transcript]
  const personas = new Map((meta.personas ?? []).map(p => [p.handle, p]))
  for (const { principal: h } of arms) {
    if (h && h !== 'anonymous' && !personas.has(h)) personas.set(h, { handle: h, tenantRef: null, role: null })
  }
  const id = (e: KisWireExchange) => e.hostWitness.signedExchangeId
  return {
    schemaVersion: KIS_SCHEMA_VERSION, oracle: 'header_contract', opId: meta.opId ?? null, outcome: outcomeOf(verdict.confirmed),
    reasonCode: verdict.rejectedBy, failedStage: meta.failedStage ?? null, facts: [], personas: [...personas.values()],
    claims: headerContract.mode === 'cors_credentialed_read'
      ? {
          mode: headerContract.mode, probe: id(headerContract.victimRead), controls: [], anonControls: [id(headerContract.anonControl)],
          transcript: null,
        }
      : {
          mode: headerContract.mode, probe: id(headerContract.variantProbe), controls: [id(headerContract.benignControl)], anonControls: [],
          transcript: headerContract.transcript.map(id),
        },
    canaries: [], policyPremise: null,
    verdict: { confirmed: verdict.confirmed, reasonCode: verdict.rejectedBy, rejectedBy: verdict.rejectedBy, reason: verdict.reason },
    headerContract,
  }
}

// ------------------------------------------------------------------------------------------------
// Hydrate (snapshot -> native kernel input); exact inverse of capture for the kernel-relevant shape
// ------------------------------------------------------------------------------------------------

export type KisKernelFamily = 'flow_canary' | 'tenancy_canary' | 'access_control' | 'browser_exec' | 'header_contract'
/** Closed oracle-registry names (prove oracle / its vuln classes) of the capsule families that carry their kernel input. */
const CAPSULE_FAMILY_OF: Readonly<Record<string, 'browser_exec' | 'header_contract'>> = {
  browser_exec: 'browser_exec', xss_stored: 'browser_exec', xss_reflected: 'browser_exec', xss_dom: 'browser_exec',
  header_contract: 'header_contract', open_redirect: 'header_contract', cors_credentialed_read: 'header_contract',
}
export function kernelFamilyOf(oracle: KisOracle): KisKernelFamily | null {
  if (oracle === 'flow_canary') return 'flow_canary'
  if (oracle === 'tenancy_canary' || oracle === 'matrix_sweep') return 'tenancy_canary'
  if (oracle === 'access_control' || oracle === 'intra_tenant_rbac_bfla') return 'access_control'
  return Object.hasOwn(CAPSULE_FAMILY_OF, oracle) ? CAPSULE_FAMILY_OF[oracle]! : null
}

/** The captured `browser_exec` kernel input, verbatim (capture stored the exact dispatched input). */
export const hydrateBrowserExecInput = (s: KisBrowserExecSnapshotV1): BrowserExecInput => s.browserExec

/** The captured `oob_custody` kernel input under the public replay key (signed tokens re-signed per binding). */
export const hydrateOobCustodyInput = (s: KisOobCustodySnapshotV1): OobCustodyInput => hydrateOobCustodyMacCustody(s.oobCustody)

/** The captured `causal_authz` kernel request, verbatim (the kernel re-seals its ledger on every evaluation). */
export const hydrateCausalProofInput = (s: KisCausalSnapshotV3): KisCausalProofInput => s.causal

/** The captured `header_contract` kernel input with every host witness re-branded and every exchange re-sealed. */
export function hydrateHeaderContractInput(s: KisHeaderContractSnapshotV1): HeaderContractInput {
  const h = s.headerContract
  if (h.mode === 'open_redirect') {
    return {
      mode: h.mode, canaryOrigin: h.canaryOrigin, variantProbe: resealWireExchange(h.variantProbe),
      benignControl: resealWireExchange(h.benignControl), transcript: h.transcript.map(resealWireExchange),
      browserNavWitness: h.browserNavWitness
        ? { ...h.browserNavWitness, hostWitness: remintedWitness(h.browserNavWitness.hostWitness) } : null,
    }
  }
  const w = h.browserExecWitness
  return {
    mode: h.mode, canaryOrigin: h.canaryOrigin, victimRead: resealWireExchange(h.victimRead),
    anonControl: resealWireExchange(h.anonControl), browserExecWitness: w ? { ...w, hostWitness: remintedWitness(w.hostWitness) } : null,
  }
}

const factIndex = (s: KernelInputSnapshotV1): Map<string, KisFact> => new Map(s.facts.map(f => [f.exchangeId, f]))
/** Placeholder for a claimed-but-absent probe: the kernel then rejects on its own missing-evidence path (never guessed). */
const absentFact = (exchangeId: string): KisFact =>
  ({ exchangeId, seq: null, origin: '', method: '', path: '', status: 0, actorPersona: null, actorTenant: null })
function toOracleExchange(f: KisFact): TenancyCanaryExchange & IntraTenantRbacExchange {
  return {
    exchangeId: f.exchangeId, ...(f.seq !== null ? { seq: f.seq } : {}), origin: f.origin, method: f.method, path: f.path,
    ...(f.query ? { query: f.query } : {}), ...(f.requestHeaders ? { requestHeaders: f.requestHeaders } : {}),
    ...(f.requestBody !== undefined ? { requestBody: f.requestBody } : {}), status: f.status,
    ...(f.responseHeaders ? { responseHeaders: f.responseHeaders } : {}),
    ...(f.responseBody !== undefined ? { responseBody: f.responseBody } : {}),
    ...(f.responseJson !== undefined ? { responseJson: f.responseJson } : {}),
    ...(f.responseBinary ? { responseBinary: f.responseBinary } : {}),
    actorPersona: f.actorPersona, actorTenant: f.actorTenant, actorRole: f.actorRole ?? null,
    ...(f.credentialFingerprint !== undefined ? { credentialFingerprint: f.credentialFingerprint } : {}),
    ...(f.wireAuthCustody !== undefined ? { wireAuthCustody: f.wireAuthCustody } : {}),
    ...(f.isShareOrGrantMutation !== undefined ? { isShareOrGrantMutation: f.isShareOrGrantMutation } : {}),
    ...(typeof f.sentOrder === 'number' ? { sentOrder: f.sentOrder } : {}),
    ...(typeof f.doneOrder === 'number' ? { doneOrder: f.doneOrder } : {}), ...windowStamps(f),
  }
}

/** Shared tenancy / RBAC hydrate: claim id -> fresh oracle exchange, plus the control / anon / transcript lists. */
function exchangeResolver(s: KernelInputSnapshotV1) {
  const byId = factIndex(s), c = s.claims
  const ex = (id: string | null | undefined) => (id && byId.has(id) ? toOracleExchange(byId.get(id)!) : undefined)
  const list = (ids: readonly string[]) => ids.flatMap(id => (byId.has(id) ? [toOracleExchange(byId.get(id)!)] : []))
  return {
    ex, probe: ex(c.probe) ?? toOracleExchange(absentFact(c.probe)),
    lists: {
      controlExchanges: list(c.controls), anonExchanges: list(c.anonControls),
      ...(c.transcript !== null ? { transcript: list(c.transcript) } : {}),
      priorRunGrants: list(c.priorRunGrants ?? []),
    },
  }
}

export function hydrateFlowCanaryInput(s: KernelInputSnapshotV1): FlowCanaryInput {
  const factLog: FlowCanaryFact[] = s.facts.map(f => ({
    exchangeId: f.exchangeId, seq: f.seq ?? -1, origin: f.origin, principalId: f.actorPersona ?? '', tenantId: f.actorTenant,
    ...(f.isAnonymous !== undefined ? { isAnonymous: f.isAnonymous } : {}), status: f.status,
    requestTarget: f.path ? `${f.method} ${f.path}` : f.method,
    ...(f.requestHeaders !== undefined ? { requestHeaderBytes: headerMapToLines(f.requestHeaders)! } : {}),
    requestBytes: typeof f.requestBody === 'string' ? f.requestBody : JSON.stringify(f.requestBody ?? ''),
    responseBytes: f.responseBody ?? '', ...(f.shareGrant !== undefined ? { shareGrant: f.shareGrant } : {}),
  }))
  const mintLedger = new Map<string, FlowCanaryMint>(s.canaries.map(c => [c.value, {
    value: c.value, purpose: c.purpose, ownerPrincipalId: c.ownerPersona,
    ...(c.ownerTenant !== null ? { ownerTenantId: c.ownerTenant } : {}), seq: c.mintedSeq ?? -1,
  }]))
  return {
    canary: s.claims.victimCanary ?? '', mintLedger, factLog, seedExchangeId: s.claims.anchor ?? '',
    probeExchangeId: s.claims.probe, anonControlExchangeId: s.claims.anonControls[0] ?? '',
    ...(Array.isArray(s.claims.probeIdentifiers) ? { probeIdentifiers: s.claims.probeIdentifiers } : {}),
  }
}

export function hydrateTenancyCanaryInput(s: KernelInputSnapshotV1): TenancyCanaryInput {
  const c = s.claims, mode = (c.mode ?? 'read') as TenancyCanaryMode, { ex, probe, lists } = exchangeResolver(s)
  const anchor = ex(c.anchor), readLike = anchorsVictimSetup(mode)
  return {
    mode, victimCanary: c.victimCanary ?? '', ...(c.mutationCanary !== undefined ? { mutationCanary: c.mutationCanary } : {}),
    ...(c.secondaryFkField !== undefined ? { secondaryFkField: c.secondaryFkField } : {}),
    hostMintLedger: s.canaries.map(m => ({
      canary: m.value, ownerPersona: m.ownerPersona, ownerTenant: m.ownerTenant ?? '', purpose: m.purpose as HostCanaryMintRecord['purpose'],
      ...(m.mintedInExchangeId !== null ? { mintedInExchangeId: m.mintedInExchangeId } : {}),
      ...(m.mintedSeq !== null ? { mintedSeq: m.mintedSeq } : {}), ...kernelRowOfCanary(m),
      ...(m.draw ? { draw: m.draw } : {}), // CFVC: the decoded host draw (parse refused every unsatisfied draw)
    })),
    ...(anchor ? (readLike ? { victimSetupExchange: anchor } : { beforeReadExchange: anchor }) : {}),
    ...(readLike && ex(c.before) ? { beforeReadExchange: ex(c.before)! } : {}),
    ...(ex(c.attackerBaseline) ? { attackerBaselineExchange: ex(c.attackerBaseline)! } : {}),
    probeExchange: probe,
    ...(ex(c.after) ? { afterReadExchange: ex(c.after)! } : {}),
    ...lists, ...windowPremises(c), ...(s.bindingLedger ? { bindingLedger: s.bindingLedger } : {}), // OB-W1D: re-sealed ledger
  }
}

export function hydrateIntraTenantRbacInput(s: KernelInputSnapshotV1): IntraTenantRbacInput {
  const c = s.claims, { ex, probe, lists } = exchangeResolver(s)
  const opt = <K extends string>(k: K, v: IntraTenantRbacExchange | undefined) => (v ? { [k]: v } as Record<K, IntraTenantRbacExchange> : {})
  return {
    probeExchange: probe,
    ...(s.policyPremise ? { premise: s.policyPremise } : {}),
    ...opt('privilegedControlExchange', ex(c.privilegedControl)), ...opt('beforeReadExchange', ex(c.before)),
    ...opt('afterReadExchange', ex(c.after)), ...opt('capabilityUnlockBeforeExchange', ex(c.capabilityUnlockBefore)),
    ...opt('capabilityUnlockAfterExchange', ex(c.capabilityUnlockAfter)),
    ...lists,
    ...(c.targetTenant ? { targetTenant: c.targetTenant } : {}),
    ...(c.readbackMarker !== undefined ? { readbackMarker: c.readbackMarker } : {}),
    ...(c.readbackField !== undefined ? { readbackField: c.readbackField } : {}),
  }
}

// ------------------------------------------------------------------------------------------------
// KernelCallRecorder: ONE generic Map/Set-aware codec for every kernel family's persisted capsule
// ------------------------------------------------------------------------------------------------

const KIS_TAG = '$kis'
const tagged = (tag: string, body: Record<string, unknown>): Record<string, unknown> => ({ [KIS_TAG]: tag, ...body })

/**
 * Encode a kernel-call value as plain JSON: `Map` / `Set` / byte arrays become `$kis`-tagged records (nested at any depth),
 * a plain object that itself carries a `$kis` key is escaped, `undefined` fields drop (JSON semantics). Cycles throw.
 */
export function recordKernelCall(value: unknown): unknown {
  const open = new Set<object>()
  const enc = (v: unknown): unknown => {
    if (v === null || typeof v !== 'object') return v
    if (open.has(v)) throw new TypeError('kis: cyclic kernel record')
    open.add(v)
    try {
      if (v instanceof Map) return tagged('map', { entries: [...v].map(([k, x]) => [enc(k), enc(x)]) })
      if (v instanceof Set) return tagged('set', { values: [...v].map(enc) })
      if (v instanceof Uint8Array) return tagged('bytes', { latin1: Buffer.from(v.buffer, v.byteOffset, v.byteLength).toString('latin1') })
      const toJSON = (v as { toJSON?: unknown }).toJSON
      if (typeof toJSON === 'function') return enc(toJSON.call(v))
      if (Array.isArray(v)) return v.map(x => (x === undefined ? null : enc(x)))
      const out: Record<string, unknown> = {}
      for (const [k, x] of Object.entries(v)) if (x !== undefined && typeof x !== 'function') out[k] = enc(x)
      return KIS_TAG in out ? tagged('object', { value: out }) : out
    } finally {
      open.delete(v)
    }
  }
  return enc(value)
}

/** A `kis-tagged/v1` (v2) record never carries a content-addressed reference: one there is malformed. */
const inlineOnlyExchange = (): never => { throw new TypeError(`kis: ${KIS_TAG}:${KIS_EXCHANGE_TAG} reference outside ${KIS_CAS_CODEC}`) }

/** Exact inverse of `recordKernelCall`; a malformed `$kis` tag throws `TypeError` (fail closed, never guessed). */
export const replayKernelRecord = (value: unknown): unknown => replayRecordWith(value, inlineOnlyExchange)

/** `replayKernelRecord` with `kis-cas/v3` exchange / subtree references hydrated by `deref` (digest-verified by caller). */
function replayRecordWith(value: unknown, deref: (sha256: unknown) => string): unknown {
  const replay = (x: unknown): unknown => replayRecordWith(x, deref)
  const fields = (o: Record<string, unknown>) => Object.fromEntries(Object.entries(o).map(([k, x]) => [k, replay(x)]))
  if (value === null || typeof value !== 'object') return value
  if (Array.isArray(value)) return value.map(replay)
  const rec = value as Record<string, unknown>
  if (!(KIS_TAG in rec)) return fields(rec)
  const tag = rec[KIS_TAG]
  if (tag === 'map' && Array.isArray(rec.entries) && rec.entries.every(e => Array.isArray(e) && e.length === 2)) {
    return new Map((rec.entries as Array<[unknown, unknown]>).map(([k, x]) => [replay(k), replay(x)]))
  }
  if (tag === 'set' && Array.isArray(rec.values)) return new Set(rec.values.map(replay))
  if (tag === 'bytes' && typeof rec.latin1 === 'string') return Uint8Array.from(Buffer.from(rec.latin1, 'latin1'))
  if (tag === 'object' && isRec(rec.value)) return fields(rec.value)
  if (tag === KIS_EXCHANGE_TAG && Object.keys(rec).length === 2) return deref(rec.sha256)
  if (tag === KIS_SUBTREE_TAG && Object.keys(rec).length === 2) return replay(parseKisSubtree(deref(rec.sha256)))
  if (tag === KIS_BLOB_TAG && Object.keys(rec).length === 2) return kisBlobBytes(deref(rec.sha256))
  throw new TypeError(`kis: malformed ${KIS_TAG} record (${String(tag)})`)
}

/** Persisted layout a capsule was read from: v1 plain JSON / v2 `kis-tagged/v1` (both upcast on read) / v3 `kis-cas/v3`. */
export type KisStorageFormat = 'v1_plain' | 'v2_tagged' | 'v3_content_addressed'
export type KisReadFailure = 'malformed_json' | 'unknown_codec' | 'malformed_record' | 'invalid_capsule' | KisExchangeIntegrityReason
export type KisReadResult =
  | { readonly ok: true; readonly snapshot: KernelInputSnapshotV1; readonly storage: KisStorageFormat }
  | { readonly ok: false; readonly reason: KisReadFailure }

/**
 * c111 W0-B: THE single reader of persisted capsule JSON. Legacy v1 (plain) and v2 (`kis-tagged/v1`) rows upcast
 * deterministically to the same in-memory capsule a v3 (`kis-cas/v3`) row hydrates to; every v3 exchange reference
 * resolves through the run-scoped `exchanges` resolver and is SHA-256 verified (missing / mismatched -> refused whole).
 * Structural validation is fail closed: unknown codecs and schema versions are refused, never coerced.
 */
export function readKernelInputSnapshot(json: string, exchanges: KisExchangeResolver): KisReadResult {
  let v: unknown
  try { v = JSON.parse(json) } catch (err) { if (err instanceof SyntaxError) return { ok: false, reason: 'malformed_json' }; throw err }
  let storage: KisStorageFormat = 'v1_plain'
  if (isRec(v) && v.codec !== undefined) {
    // Only codec-stamped capsules are tag-decoded: legacy v1 rows stay byte-for-byte plain JSON.
    if (v.codec !== KIS_RECORD_CODEC && v.codec !== KIS_CAS_CODEC) return { ok: false, reason: 'unknown_codec' }
    storage = v.codec === KIS_CAS_CODEC ? 'v3_content_addressed' : 'v2_tagged'
    const v3 = storage === 'v3_content_addressed'
    try { v = v3 ? replayRecordWith(v, sha256 => resolveKisExchange(exchanges, sha256)) : replayKernelRecord(v) } catch (err) {
      if (err instanceof KisExchangeIntegrityError) return { ok: false, reason: err.reason }
      if (err instanceof TypeError) return { ok: false, reason: 'malformed_record' }
      throw err
    }
    delete (v as Record<string, unknown>).codec
  }
  const snapshot = validatedCapsule(v), recorded = snapshot?.bindingLedger
  if (!snapshot || (recorded !== undefined && !isKisBindingLedger(recorded))) return { ok: false, reason: 'invalid_capsule' }
  // OB-W1C: the recorded binding ledger re-sealed into the live seal's canonical host order (the identical value).
  if (recorded === undefined) return { ok: true, snapshot, storage }
  return { ok: true, snapshot: { ...snapshot, bindingLedger: sealHostBindingLedger({ kind: 'replay', recorded }) }, storage }
}

/** Self-contained (`kis-tagged/v1`) JSON value of a hydrated capsule, readable with no `kis_exchanges` backing. */
export const inlineKernelInputSnapshot = (s: KernelInputSnapshotV1): unknown => recordKernelCall({ ...s, codec: KIS_RECORD_CODEC })

function validatedCapsule(raw: unknown): KernelInputSnapshotV1 | null {
  const v = isRec(raw) && raw.oracle === KIS_CAUSAL_ORACLE ? upcastKisCausalCapsule(raw) : raw
  if (!isRec(v) || typeof v.oracle !== 'string' || !Array.isArray(v.facts)) return null
  // Exactly one version per family: `3` is the causal capsule (a v2 one upcast losslessly), `1` every other.
  const causal = v.oracle === KIS_CAUSAL_ORACLE
  if (v.schemaVersion !== (causal ? KIS_CAUSAL_SCHEMA_VERSION : KIS_SCHEMA_VERSION)) return null
  if (causal !== isKisCausalCapsule(v.causal) || (!causal && v.causal !== undefined)) return null
  if (!isRec(v.claims) || typeof v.claims.probe !== 'string' || !Array.isArray(v.canaries) || !isRec(v.verdict)) return null
  // Planted-row slots and mint custody (`purpose` + `draw`) decode losslessly or the capsule is refused.
  if (!v.canaries.every(c => decodeKisPlantedRow(c).ok && decodeKisMintCustody(c).ok)) return null
  // A `browser_exec` capsule must carry its kernel input (and only it may): the family is never guessed from shape.
  const browserExec = v.oracle === 'browser_exec'
  if (browserExec !== isRec(v.browserExec) || (!browserExec && v.browserExec !== undefined)) return null
  // Likewise a `header_contract` capsule carries exactly its kernel input, in one of the two kernel modes.
  const headerContract = v.oracle === 'header_contract'
  if (headerContract !== isRec(v.headerContract) || (!headerContract && v.headerContract !== undefined)) return null
  if (isRec(v.headerContract)) {
    const mode = v.headerContract.mode
    if (mode !== 'open_redirect' && mode !== 'cors_credentialed_read') return null
    // Host witnesses are re-minted on hydrate: a capsule carrying one that cannot be is refused, never replayed unbranded.
    if (!headerContractRemintable(v.headerContract)) return null
  }
  // An `oob_custody` capsule carries its key-safe input (MAC verdicts, never key bytes) and only it may.
  const oobCustody = v.oracle === 'oob_custody'
  if (oobCustody !== isKisOobCustodyCapsule(v.oobCustody) || (!oobCustody && v.oobCustody !== undefined)) return null
  if (!scenarioCapsuleParses(v)) return null
  // PGI E5: a recorded run-grant custody plane decodes whole (canonically re-encoded) or the capsule is refused.
  const custody = decodeCustodyPlane(v)
  if (custody.kind === 'malformed') return null
  return (custody.kind === 'recorded' ? { ...v, runGrantCustody: custody.plane } : v) as unknown as KernelInputSnapshotV1
}

/** The store allocates the per-run `attemptIndex` atomically at insert time (never a process-memory counter). */
export interface KisStoreLike { insertKernelInputSnapshot(row: KernelInputSnapshotInsert): KernelInputSnapshotRow }
export type SaveKernelInputSnapshotResult =
  | { readonly saved: true; readonly row: KernelInputSnapshotRow }
  | { readonly saved: false; readonly reason: 'snapshot_over_cap'; readonly bytes: number }

/** A credential the kernel ALREADY treats as masked (`credKey` -> no principal key): its own predicate, never drift. */
const kernelMaskedCredential = (v: string): boolean =>
  credKey({ requestHeaders: { authorization: v } } as unknown as Parameters<typeof credKey>[0]) === ''
/** Secret-free, equality-preserving copy of a capsule (`kis-sanitize.ts`, bound to that masked predicate). Idempotent. */
export function sanitizeKernelInputSnapshot(s: KernelInputSnapshotV1): KernelInputSnapshotV1 {
  return sanitizeKernelInputSnapshotWith(kernelMaskedCredential, s)
}

/**
 * Sanitize + persist one capsule. An over-cap capsule is refused whole with a structured `snapshot_over_cap` reason:
 * never truncated, never body-elided (a persisted capsule is the verbatim kernel input, so replay never judges a
 * rewritten fact the live kernel did not see).
 */
export function saveKernelInputSnapshot(
  store: KisStoreLike, snapshot: KernelInputSnapshotV1, at: { readonly runId: string },
): SaveKernelInputSnapshotResult {
  const clean = sanitizeKernelInputSnapshot(snapshot)
  // c111 W0-B: every capsule persists as `kis-cas/v3` (large bodies once per run in `kis_exchanges`, each counted against
  // the run's storage ceiling), so the per-capsule ceiling bounds the persisted post-CAS `snapshot_json` bytes.
  const { tree, exchanges } = externalizeKisExchanges(recordKernelCall(clean))
  const snapshotJson = JSON.stringify({ ...(tree as Record<string, unknown>), codec: KIS_CAS_CODEC })
  const bytes = Buffer.byteLength(snapshotJson, 'utf8')
  if (bytes > KIS_SNAPSHOT_JSON_CEILING) return { saved: false, reason: 'snapshot_over_cap', bytes }
  const row = store.insertKernelInputSnapshot({
    runId: at.runId, oracle: clean.oracle, opId: clean.opId, outcome: clean.outcome,
    reasonCode: clean.reasonCode, snapshotJson, exchanges,
  })
  return { saved: true, row }
}
