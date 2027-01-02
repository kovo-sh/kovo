/**
 * KU-4: the `exported_artifact_read` self-controlled causal effect (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM,
 * zero-regex, zero-wordlist). It witnesses a credential-free download of a file an owner's export produced from a
 * private record, judged on ONE sealed fact projection (every arm a sealed exchange id of the round's ledger):
 *  1. canary custody: a host-minted `>= 128`-bit canary that owner `U`'s served write (`plant`; or a sealed PRG `302` /
 *     `303` bounce of one, `writeLanded`) sent; no other sealed exchange but the plant's refused credential-free replay
 *     ever sends it (`false` only), and no exchange not sealed strictly after the plant shows it;
 *  2. auth guards (`isWireAuthGuardRefusal`): a credential-free replay of the plant, the export and the source read is
 *     a wire-credited `401` / `403`, or a `TypedOutcome` redirect with ONE `Location` `L` off its own path, whose authed
 *     twin never redirects to `L`, and no `Set-Cookie` unless `L` is the typed `auth_sink` (a guest session provisioned
 *     at `/welcome` is no guard); none shows the canary in its body or a header. A principal of ANOTHER tenant (attested
 *     tenant and actor both present and different, its session never doubted) is refused (`403` / non-gone `404`,
 *     canary-free: a `401` is a lost session, never a tenant check) the source read and the export. No refused write
 *     presents its authed twin's anti-forgery token (that refusal may be the CSRF gate's);
 *  3. strict host order `plant < sourceReadBefore < exportTrigger < sourceReadAfter < probe`: the export's response
 *     names the probe's final path segment (a `Location`, a `Content-Disposition`, or its body: JSON leaf or HTML
 *     `href`), or its whole path when that segment is a static action word below a fresh id (`/exports/318/download`:
 *     the id is then judged), that its request, and every owner exchange before it, never carried; the credential-free
 *     probe `GET` is a whole, served `2xx` whose raw body (or a text member of its whole archive body) carries the
 *     canary verbatim. A queued export (`async_poll`) mints a job, not the file: order `exportTrigger < jobPoll <
 *     sourceReadAfter`, every poll of the series a whole same-owner safe `GET` inside `(exportTrigger, jobPoll]`, the
 *     export's response names an id-like run of the job poll's target, or its sequential decimal job id in a slot, its
 *     request and every prior owner exchange never carried, and the job poll (served, or a non-auth-sink redirect)
 *     names the probe's target instead, whose file name no earlier owner request carried (a static action word is no
 *     chosen name: `POST /records/42/export`, then `/jobs/<id>`, then `/jobs/<id>/export`);
 *  4. source invariance + attachment semantics: `sourceReadAfter` is the byte-identical owner read of `sourceReadBefore`
 *     with the identical document, an anonymous replay of it after the export is still refused (an intentional public
 *     publish flips neither), and the probe is `Content-Disposition: attachment` or a non-HTML `Content-Type`;
 *  5. anti-capability-URL entropy law: either (`sub_capability`) no probe path segment / query key / query value carries
 *     an id-like token and its runs the owner's own request targets never spelled total `< CAPABILITY_FLOOR_CHARS`
 *     characters, or (`anon_index`) a credential-free served `GET` between the export and the probe returned the probe's
 *     exact target on the wire without sending it, from a target that itself passes the `sub_capability` law (no
 *     id-like token; owner-unspelled runs `< CAPABILITY_FLOOR_CHARS`): a listing addressed by a capability is a share
 *     folder; `probe_index` is such a listing sent by the probe's own principal; or (`cross_tenant_template`, C-29)
 *     another tenant's own export of the same operation minted its own download, both strictly before the plant, and
 *     the runs of that download's target join the owner's in the `sub_capability` law (never a run of the peer
 *     export's response, so a per-export token stays unspelled). No host-declared other write precedes
 *     the probe or lies concurrent with it (C1: a pre-plant grant toggle intrudes too), unless it strictly precedes the
 *     plant AND its writer is of another tenant than the owner (and than an `outsider_tenant` prober):
 *     `assessTenantBoundaryRelation` classifies the pair `cross_tenant`, so the write holds no authority to grant;
 *  6. capability-free request planes: the probe (and an `anon_index` listing) sends no body, and its header values carry
 *     no run (beyond its own origin and target) an exchange not sealed after it handed out (any response header or body,
 *     or a credentialed request's credential) unless a refused credential-free control was shown that run without
 *     sending it: no id-like such run, and such runs total `< CAPABILITY_FLOOR_CHARS` characters. A header the caller
 *     chose (not a host-volatile transport / trace header) carries no id-like non-public run at all, handed out
 *     verbatim or not: a key reassembled or derived from what the round handed out is still a capability. C2: the probe
 *     (and a listing) sends no chosen header at all (only host-volatile transport / trace headers and its own principal
 *     credential): a short chosen value (`X-User-Id: 7`) may be the app's identity selector;
 *  7. probe custody: `anonymous` (above; its `scope` cites the other-tenant refusals, or is `single_tenant_scope_unattested`:
 *     every wire law above still runs and the round then always rejects, for policy review to read; or is
 *     `authenticated_shared`: another tenant's principal was served the owner's source record, canary shown, so only the
 *     sign-in line is left, and the round always rejects the same way), or `outsider_tenant`: the probe is an authenticated safe `GET` by a principal
 *     `cross_tenant` to the owner (`assessTenantBoundaryRelation`: same tenant, platform scope, an attested ancestor or
 *     a tenantless side reject), bound to the refused outsider controls' principal, whose exact credential-free replay
 *     after the mint (`anonProbeDenied`) is a wire auth-guard refusal (a pre-signed public link is no auth guard); its
 *     target custody may then also be `auth_gated_resource_id`, a query-free REST path.
 * Every failure is a typed UNSAT in the evaluator's `CausalRejectCode` shape, the first failed gate's, which also names
 * the other gates the round failed (`alsoFailedGatesOf`); a discharge carries the canary's bits.
 */
import { all, evaluateObligationTree, need, quiet } from '../../primitives/obligation-core.ts'
import type { ObligationUnsat } from '../../primitives/obligation-types.ts'
import { isSessionUnattested } from '../../fact-graph/types.ts'
import { sharesAttestedForgeryToken } from '../../support/forgery-plane-drift.ts'
import { textCarriesPercentDecoded } from '../../support/percent-decode-run.ts'
import {
  foldSealedOutcome,
  outcomeAdmits,
  outcomeIsAuthDenial,
  outcomeIsRedirect,
  statusReading,
  statusReadingAdmits,
  type CustodyArm,
  type FactEvidenceProjection,
  type TypedOutcome,
} from '../../support/typed-outcome.ts'
import {
  buildTenantHierarchyAttestation,
  type TenantHierarchyAttestation,
} from '../../support/tenant-boundary-relation.ts'
import {
  definePureEffectModule,
  type EffectDischarge,
  type EffectRejectCode,
} from './effect-module-contract.ts'
import {
  attachmentOrFile,
  crossTenant,
  exportBindsJob,
  exportMintsTarget,
  grantWindowIntruded,
  planeHeaderValues,
  sendsChosenHeader,
  sendsHandedOutCapability,
  sourceInvariant,
  subCapability,
  type ArtifactTargetCustody,
  type SubCapabilityRejectReason,
} from './exported-artifact-target-custody.ts'
import {
  bodyText,
  canaryCustodyMisses,
  isAnonymous,
  requestCarries,
  responseHeaders,
  responseShows,
  secretBits,
  served,
  wireDenied,
  wireForbidden,
  writeLanded,
  type CanaryCustodyMiss,
  type HostSecretMint,
} from './read-disclosure-effect.ts'
import { archiveFormat, archiveMembers } from '../../wire-archive-leaves.ts'
import { sealedBodyText } from '../../wire-leaves.ts'

// Kernel-local mirror of the registered soundness bar (`run-safety-budgets.ts` `TYPED_STATE_DELTA_ENTROPY_BAR_BITS`).
const EXPORTED_ARTIFACT_CANARY_BAR_BITS = 128

/** How the export mints the probe's target (module doc, 3): directly, or through a queued job the owner polls. */
export type ExportMintCustody =
  | { readonly kind: 'sync' }
  | {
      readonly kind: 'async_poll'
      /** The owner's poll whose response names the artifact (always the last member of `pollSeries`). */
      readonly jobPoll: string
      /** Every owner poll of the job, in host order, ending with `jobPoll`. */
      readonly pollSeries: readonly string[]
    }

/** A host-declared parent-tenant edge (the persona custody's `parentTenantRef`, never the wire). */
export interface ArtifactTenantEdge {
  readonly tenant: string
  readonly parentTenant: string | null
}

/** Another tenant's principal refused the source read and the export. */
export interface CrossTenantRefusalControls {
  readonly outsiderSourceDenied: string
  readonly outsiderExportDenied: string
}

/** Whether a credential-free round shows the tenant line: only `cross_tenant_refused` can ever confirm. */
export type AnonymousScopeCustody =
  | ({ readonly kind: 'cross_tenant_refused' } & CrossTenantRefusalControls)
  | { readonly kind: 'single_tenant_scope_unattested' }
  /** Another tenant's principal was served the owner's source record: sharing it with every visitor is policy. */
  | { readonly kind: 'authenticated_shared'; readonly outsiderSourceServed: string }

/** Whose download the probe is (module doc, 7). */
export type ArtifactProbeCustody =
  | { readonly kind: 'anonymous'; readonly scope: AnonymousScopeCustody }
  | ({
      readonly kind: 'outsider_tenant'
      /** The probe's exact credential-free replay after the mint (refused by the wire auth guard). */
      readonly anonProbeDenied: string
      /** The host's declared tenant hierarchy (empty: unattested, so no ancestor veto can fire). */
      readonly tenantEdges: readonly ArtifactTenantEdge[]
    } & CrossTenantRefusalControls)

/** The other-tenant refusals a probe custody cites (`null`: its scope cites none, so it never confirms). */
function refusalControlsOf(c: ArtifactProbeCustody): CrossTenantRefusalControls | null {
  if (c.kind === 'outsider_tenant') return c
  return c.scope.kind === 'cross_tenant_refused' ? c.scope : null
}

/** Every other-tenant arm a probe custody cites: both refusals, or the one served source read, or none. */
export function outsiderArmIdsOf(c: ArtifactProbeCustody): readonly string[] {
  const refusals = refusalControlsOf(c)
  if (refusals !== null) return [refusals.outsiderSourceDenied, refusals.outsiderExportDenied]
  return c.kind === 'anonymous' && c.scope.kind === 'authenticated_shared'
    ? [c.scope.outsiderSourceServed]
    : []
}

/** One exported-artifact round, every arm a sealed exchange id of the round's ledger. */
export interface ExportedArtifactReadInput {
  readonly canary: HostSecretMint
  /** Owner `U`'s served write that sent the canary into the private source record. */
  readonly plant: string
  /** `U`'s read of the source record (canary shown); `sourceReadAfter` repeats its exact request after the export. */
  readonly sourceReadBefore: string
  /** `U`'s served export request, whose response names the artifact. */
  readonly exportTrigger: string
  readonly sourceReadAfter: string
  /** The credential-free `GET` of the artifact (the claim's probe). */
  readonly probe: string
  /** Credential-free replays of the plant, the export and the source read (before and after the export). */
  readonly anonPlantDenied: string
  readonly anonExportDenied: string
  readonly anonSourceDenied: string
  readonly anonSourceDeniedAfter: string
  readonly target: ArtifactTargetCustody
  /** Every other host-recorded write on the origin (host-declared, never model-picked). */
  readonly otherWrites: readonly string[]
  /** `sync`: the export's own response names the artifact; `async_poll`: a queued job's poll does. */
  readonly exportMint: ExportMintCustody
  /** `anonymous`: a credential-free download; `outsider_tenant`: another tenant's authenticated one. */
  readonly probeCustody: ArtifactProbeCustody
}

interface ExportedArtifactStageMove {
  readonly causal_spec_malformed: 'cite_projected_arms'
  readonly causal_boundary_uncontrolled: 'witness_dimension_control'
  readonly causal_effect_unwitnessed: 'redraw_host_entropy'
}
/** Every reason this leaf itself rejects with (an unmet obligation tree names its own code). */
export type ExportedArtifactRejectReason =
  | SubCapabilityRejectReason
  | CanaryCustodyMiss
  | 'export_mint_custody_untagged'
  | 'artifact_probe_custody_untagged'
  | 'artifact_target_custody_untagged'
  | 'artifact_arm_unsealed'
  | 'effect_omits_probe'
  | 'canary_mint_malformed'
  | 'canary_entropy_below_bar'
  | 'artifact_grant_window_intruded'
  | 'owner_arm_anonymous'
  | 'plant_not_served_write'
  | 'plant_omits_canary'
  | 'source_read_not_read'
  | 'source_read_not_served'
  | 'source_read_omits_canary'
  | 'anon_not_auth_guarded'
  | 'outsider_not_refused'
  | 'single_tenant_scope_unattested'
  | 'authenticated_shared_scope'
  | 'export_not_served'
  | 'job_poll_series_unbound'
  | 'job_poll_not_safe_read'
  | 'job_poll_not_served'
  | 'export_job_unbound'
  | 'artifact_target_unminted'
  | 'source_record_mutated_by_export'
  | 'probe_not_anonymous_read'
  | 'probe_not_outsider_read'
  | 'probe_not_cross_tenant'
  | 'artifact_omits_canary'
  | 'artifact_not_attachment_or_file'
  | 'probe_sends_capability'
  | 'probe_sends_chosen_header'
  | 'anon_index_not_served_read'
  | 'anon_index_echoes_target'
  | 'anon_index_sends_capability'
  | 'index_sends_chosen_header'
  | 'template_peer_not_cross_tenant'
  | 'template_export_not_served'
  | 'template_download_not_served'
  | 'template_target_unminted'
  | 'auth_gated_target_not_outsider'
  | 'auth_gated_target_carries_query'
/** A fail-closed miss no obligation leaf reports (shape of the evaluator's `CausalPrimitiveMiss`). */
interface ExportedArtifactMiss {
  readonly ok: false
  readonly kind: 'primitive'
  readonly primitive: 'exported_artifact_read'
  readonly reason: ExportedArtifactRejectReason
  readonly nextMove: ExportedArtifactStageMove[EffectRejectCode]
}
type Discharge = EffectDischarge<ObligationUnsat<string> | ExportedArtifactMiss>
type Fail = Extract<Discharge, { readonly ok: false }>

const STAGE_MOVE: ExportedArtifactStageMove = Object.freeze({
  causal_spec_malformed: 'cite_projected_arms',
  causal_boundary_uncontrolled: 'witness_dimension_control',
  causal_effect_unwitnessed: 'redraw_host_entropy',
})
const miss = (rejectCode: EffectRejectCode, reason: ExportedArtifactRejectReason): Fail =>
  Object.freeze({
    ok: false,
    rejectCode,
    unsat: Object.freeze({
      ok: false,
      kind: 'primitive',
      primitive: 'exported_artifact_read',
      reason,
      nextMove: STAGE_MOVE[rejectCode],
    }),
  })
const unwitnessed = (reason: ExportedArtifactRejectReason): Fail =>
  miss('causal_effect_unwitnessed', reason)
/** The grant-window miss, whose unsat also names the `intruder` the host relays to the script's author. */
const intrudedBy = (intruder: string): Fail => {
  const refused = unwitnessed('artifact_grant_window_intruded')
  return Object.freeze({ ...refused, unsat: Object.freeze({ ...refused.unsat, intruder }) })
}
/** An unmet obligation tree as this effect's typed UNSAT. */
const unmet = (rejectCode: EffectRejectCode, unsat: ObligationUnsat<string>): Fail =>
  Object.freeze({ ok: false, rejectCode, unsat })
const uncontrolled = (reason: ExportedArtifactRejectReason): Fail =>
  miss('causal_boundary_uncontrolled', reason)

const gateOf = ({ unsat }: Fail): string => ('cause' in unsat ? unsat.code : unsat.reason)
/** The verdict of a round is its `first` failed gate, whose unsat also names every other gate the round failed. */
function alsoFailing(first: Fail, rest: readonly Fail[]): Fail {
  const others = Object.freeze([...new Set(rest.map(gateOf))].filter(g => g !== gateOf(first)))
  if (others.length === 0) return first
  return Object.freeze({
    ...first,
    unsat: Object.freeze({ ...first.unsat, alsoFailedGates: others }),
  })
}
/** The other gates a refused round failed, in check order (diagnostics only: they never change the verdict). */
export const alsoFailedGatesOf = (unsat: object): readonly string[] =>
  'alsoFailedGates' in unsat && Array.isArray(unsat.alsoFailedGates) ? unsat.alsoFailedGates : []

const OWNER = ['origin', 'principal'] as const
const TARGET = ['origin', 'operation', 'object'] as const
const REPLAYED = ['origin', 'operation', 'object', 'principal', 'requestPlane'] as const
const ROUND_ARMS = [
  need({ kind: 'before', a: 'plant', b: 'before' }, 'source_read_before_plant'),
  need({ kind: 'before', a: 'before', b: 'trigger' }, 'export_before_source_read'),
  need({ kind: 'before', a: 'trigger', b: 'after' }, 'source_reread_before_export'),
  need({ kind: 'before', a: 'after', b: 'probe' }, 'probe_before_source_reread'),
  need({ kind: 'same', a: 'plant', b: 'before', axis: OWNER }, 'source_read_foreign_owner'),
  need({ kind: 'same', a: 'plant', b: 'trigger', axis: OWNER }, 'export_foreign_owner'),
  need({ kind: 'same', a: 'before', b: 'after', axis: REPLAYED }, 'source_reread_unbound'),
  need({ kind: 'same', a: 'trigger', b: 'probe', axis: ['origin'] }, 'probe_foreign_origin'),
  need({ kind: 'whole', a: 'before' }, 'source_read_not_whole'),
] as const
const TRIGGER_WHOLE = need({ kind: 'whole', a: 'trigger' }, 'export_not_whole')
const REREAD_WHOLE = need({ kind: 'whole', a: 'after' }, 'source_reread_not_whole')
const PROBE_WHOLE = need({ kind: 'whole', a: 'probe' }, 'probe_not_whole')
const ROUND_QUIET = quiet('plant', 'probe', 'otherWrites', 'artifact_grant_window_intruded')
/**
 * P42-B1 / P77-2a: a whole archive export or probe is held as bytes, never wire text, so {@link wholeArchiveTexts}
 * proves it whole and only that arm's text leaf is dropped. A cut, partial or undecodable archive keeps its leaf.
 */
const roundOf = (triggerArchived: boolean, probeArchived: boolean) =>
  all(
    ...ROUND_ARMS,
    ...(triggerArchived ? [] : [TRIGGER_WHOLE]),
    REREAD_WHOLE,
    ...(probeArchived ? [] : [PROBE_WHOLE]),
    ROUND_QUIET,
  )
const ANON_CONTROLS = all(
  need({ kind: 'same', a: 'plant', b: 'anonPlant', axis: TARGET }, 'anon_plant_unbound'),
  need({ kind: 'same', a: 'trigger', b: 'anonExport', axis: TARGET }, 'anon_export_unbound'),
  need({ kind: 'same', a: 'before', b: 'anonSource', axis: TARGET }, 'anon_source_unbound'),
  need({ kind: 'same', a: 'after', b: 'anonAfter', axis: TARGET }, 'anon_source_after_unbound'),
  need({ kind: 'before', a: 'plant', b: 'anonSource' }, 'anon_source_before_plant'),
  need({ kind: 'before', a: 'trigger', b: 'anonAfter' }, 'anon_source_after_before_export'),
  need({ kind: 'whole', a: 'anonPlant' }, 'anon_plant_not_whole'),
  need({ kind: 'whole', a: 'anonExport' }, 'anon_export_not_whole'),
  need({ kind: 'whole', a: 'anonSource' }, 'anon_source_not_whole'),
  need({ kind: 'whole', a: 'anonAfter' }, 'anon_source_after_not_whole'),
)
const OUTSIDER_ARMS = [
  need({ kind: 'same', a: 'before', b: 'outSource', axis: TARGET }, 'outsider_source_unbound'),
  need({ kind: 'same', a: 'trigger', b: 'outExport', axis: TARGET }, 'outsider_export_unbound'),
  need({ kind: 'before', a: 'plant', b: 'outSource' }, 'outsider_source_before_plant'),
  need({ kind: 'whole', a: 'outSource' }, 'outsider_source_not_whole'),
] as const
const OUTSIDER_CONTROLS = all(
  ...OUTSIDER_ARMS,
  need({ kind: 'whole', a: 'outExport' }, 'outsider_export_not_whole'),
)
/** P77-2a: as {@link roundOf}; {@link outsiderRefused} still owes a wire refusal that provably omits the canary. */
const ARCHIVE_OUTSIDER_CONTROLS = all(...OUTSIDER_ARMS)
/** The other tenant's served read of the source (`authenticated_shared`), bound like the refused one. */
const SHARED_SOURCE = all(
  need({ kind: 'same', a: 'before', b: 'outSource', axis: TARGET }, 'outsider_source_unbound'),
  need({ kind: 'before', a: 'plant', b: 'outSource' }, 'outsider_source_before_plant'),
  need({ kind: 'whole', a: 'outSource' }, 'outsider_source_not_whole'),
)
const INDEX = all(
  need({ kind: 'before', a: 'trigger', b: 'index' }, 'anon_index_before_export'),
  need({ kind: 'before', a: 'index', b: 'probe' }, 'anon_index_after_probe'),
  need({ kind: 'same', a: 'index', b: 'probe', axis: ['origin'] }, 'anon_index_foreign_origin'),
  need({ kind: 'whole', a: 'index' }, 'anon_index_not_whole'),
)
const INDEX_PRINCIPAL = all(
  need({ kind: 'same', a: 'index', b: 'probe', axis: OWNER }, 'probe_index_foreign_principal'),
)
/** C-29: another tenant's export of the trigger's operation and that principal's download, both before the plant. */
const TEMPLATE = all(
  need(
    { kind: 'same', a: 'trigger', b: 'peerExport', axis: ['origin', 'operation'] },
    'template_export_unbound',
  ),
  need(
    { kind: 'same', a: 'peerExport', b: 'peerDownload', axis: OWNER },
    'template_download_foreign_principal',
  ),
  need({ kind: 'before', a: 'peerExport', b: 'peerDownload' }, 'template_download_before_export'),
  need({ kind: 'before', a: 'peerDownload', b: 'plant' }, 'template_after_plant'),
  need({ kind: 'whole', a: 'peerExport' }, 'template_export_not_whole'),
  need({ kind: 'whole', a: 'peerDownload' }, 'template_download_not_whole'),
)
const QUEUED = all(
  need({ kind: 'before', a: 'trigger', b: 'jobPoll' }, 'job_poll_before_export'),
  need({ kind: 'before', a: 'jobPoll', b: 'after' }, 'source_reread_before_job_poll'),
)
const POLL = all(
  need({ kind: 'before', a: 'trigger', b: 'poll' }, 'job_poll_before_export'),
  need({ kind: 'same', a: 'plant', b: 'poll', axis: OWNER }, 'job_poll_foreign_owner'),
  need({ kind: 'whole', a: 'poll' }, 'job_poll_not_whole'),
)
const EARLIER_POLL = all(
  need({ kind: 'before', a: 'trigger', b: 'poll' }, 'job_poll_before_export'),
  need({ kind: 'same', a: 'plant', b: 'poll', axis: OWNER }, 'job_poll_foreign_owner'),
  need({ kind: 'whole', a: 'poll' }, 'job_poll_not_whole'),
  need({ kind: 'before', a: 'poll', b: 'jobPoll' }, 'job_poll_series_unordered'),
)
const OUTSIDER_PROBE = all(
  need({ kind: 'same', a: 'outSource', b: 'probe', axis: OWNER }, 'outsider_probe_source_unbound'),
  need({ kind: 'same', a: 'outExport', b: 'probe', axis: OWNER }, 'outsider_probe_export_unbound'),
  need({ kind: 'before', a: 'minter', b: 'anonProbe' }, 'anon_probe_before_mint'),
  need({ kind: 'same', a: 'probe', b: 'anonProbe', axis: TARGET }, 'anon_probe_unbound'),
  need({ kind: 'whole', a: 'anonProbe' }, 'anon_probe_not_whole'),
)

/** The sealed arm a declared exchange id names (`null`: no admitted ledger exchange carries it). */
function sealedArm(p: FactEvidenceProjection, id: unknown): CustodyArm | null {
  const f = typeof id === 'string' ? p.facts.find(x => x.exchangeId === id) : undefined
  return f === undefined ? null : p.arm(f)
}

/**
 * P42-B1: the decoded text members of the arm's WHOLE archive body (ZIP / gzip / tar), read from host byte custody
 * through the kernel archive codec (`wire-archive-leaves.ts`; one decoded-byte budget, no ratio heuristic). `null`
 * (the text path applies, so nothing is credited from bytes) on any doubt: no or cut byte custody, a `206` or a
 * `Content-Range`, a `Content-Length` other than the held byte count, no archive magic, or a truncated, corrupt,
 * encrypted or over-budget archive. A member read as no text never credits: only a text member can carry the canary.
 */
function wholeArchiveTexts(p: FactEvidenceProjection, arm: CustodyArm): readonly string[] | null {
  const held = arm.fact.responseBinary
  if (held === null || held === undefined || held.truncated !== false) return null
  const bytes = Buffer.from(held.bodyBase64, 'base64')
  const format = bytes.toString('base64') === held.bodyBase64 ? archiveFormat(bytes) : null
  if (format === null || p.view.read(p.view.status(arm.ref)) === 206) return null
  const ranges = responseHeaders(p, arm, 'content-range')
  const lengths = responseHeaders(p, arm, 'content-length')
  if (ranges === null || ranges.length > 0 || lengths === null || lengths.length > 1) return null
  if (lengths.length === 1 && lengths[0]!.trim() !== String(bytes.length)) return null
  const members = archiveMembers(bytes, format)
  return members.kind === 'members' ? members.texts.map(m => m.text) : null
}
/**
 * The arm's served `2xx`: the sealed fold, or for a whole archive (bytes no error envelope can be) a wire status that
 * credits the whole request (never `206` / `207` / `208`).
 */
function wholeServed(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  archived: readonly string[] | null,
): boolean {
  if (archived === null) return served(p, arm)
  return statusReadingAdmits(statusReading(p.view.read(p.view.status(arm.ref))), 'credit')
}

/** The arm's sealed wire outcome (`null`: unsealed, so it classifies as nothing). */
function outcomeOf(p: FactEvidenceProjection, arm: CustodyArm): TypedOutcome | null {
  const sealed = foldSealedOutcome(p.view, arm.ref)
  return sealed.kind === 'unsealed' ? null : sealed.outcome
}
const redirects = (p: FactEvidenceProjection, arm: CustodyArm): boolean => {
  const o = outcomeOf(p, arm)
  return o !== null && outcomeIsRedirect(o)
}
/** A wire-credited `401` / `403` (never an auth-sink redirect: its `Location` is judged here, wordlist-free). */
const authDenied = (p: FactEvidenceProjection, arm: CustodyArm): boolean => {
  const o = outcomeOf(p, arm)
  return o !== null && outcomeIsAuthDenial(o) && wireDenied(p, arm)
}
const notFound = (p: FactEvidenceProjection, arm: CustodyArm): boolean =>
  outcomeAdmits(foldSealedOutcome(p.view, arm.ref), 'not_found', 'credit')
const isReadOp = (p: FactEvidenceProjection, arm: CustodyArm): boolean => {
  const op = p.view.decodedOperation(arm.ref)
  return op.ok && op.value.isReadOperation
}
const isSafeGet = (p: FactEvidenceProjection, arm: CustodyArm): boolean =>
  arm.fact.method.toUpperCase() === 'GET' && isReadOp(p, arm)
const authSink = (p: FactEvidenceProjection, arm: CustodyArm): boolean => {
  const o = outcomeOf(p, arm)
  return o?.kind === 'redirect' && o.redirect === 'auth_sink'
}
/** A served `2xx`, or a redirect that is not an auth sink (a minted `Location`). */
const servedOrMinted = (p: FactEvidenceProjection, arm: CustodyArm): boolean => {
  const o = outcomeOf(p, arm)
  return served(p, arm) || (o?.kind === 'redirect' && o.redirect !== 'auth_sink')
}

/** `f()`, or `null` when it throws a `TypeError` (a malformed URL); anything else rethrows. */
function urlOrNull(target: string, base: string): URL | null {
  try {
    return new URL(target, base)
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
}
const requestUrl = (arm: CustodyArm): URL | null => {
  const origin = urlOrNull(arm.fact.origin, 'http://invalid.invalid')
  return origin === null ? null : urlOrNull(arm.fact.pathAndQuery, origin.href)
}
/** The one `Location` a redirect resolves to (origin + path; `null`: absent, repeated or unparsable). */
function redirectTarget(p: FactEvidenceProjection, arm: CustodyArm): string | null {
  const locations = responseHeaders(p, arm, 'location')
  const from = requestUrl(arm)
  if (locations === null || locations.length !== 1 || from === null) return null
  const to = urlOrNull(locations[0]!, from.href)
  return to === null ? null : `${to.origin}${to.pathname}`
}

/** The arm's body may show the canary, or a header does (a `Location` echo); a header plane cut on the wire may too. */
function responseOrHeadersShow(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  canary: string,
): boolean {
  const headers = planeHeaderValues(p, arm, 'response')
  if (headers === null) return true
  return (
    headers.some(v => textCarriesPercentDecoded(v, canary) === true) ||
    responseShows(p, arm, canary)
  )
}
/**
 * A refused write presents its authed twin's anti-forgery token, so the CSRF gate may have refused it (reads: never). A
 * request body the view cannot show whole may hide that token, so it counts as presenting it.
 */
function replaysForgeryToken(
  p: FactEvidenceProjection,
  refused: CustodyArm,
  authed: CustodyArm,
): boolean {
  if (isReadOp(p, refused)) return false
  const [sent, granted] = [refused, authed].map(arm => sealedBodyText(p.view, arm.ref, 'request'))
  if (typeof sent !== 'string' || typeof granted !== 'string') return true
  return sharesAttestedForgeryToken(
    { fact: refused.fact, body: sent },
    { fact: authed.fact, body: granted },
  )
}

/**
 * A credential-free arm's wire auth-guard refusal of what `authed` was granted (module doc, 2): a `401` / `403`, or a
 * redirect off its own path to ONE `Location` its authed twin never redirects to. It sets no cookie unless that target is
 * the typed auth sink (a framework's CSRF / anonymous session on `302 /login`). Never shows `canary`.
 */
function isWireAuthGuardRefusal(
  p: FactEvidenceProjection,
  anon: CustodyArm,
  authed: CustodyArm,
  canary: string,
): boolean {
  if (!isAnonymous(anon) || responseOrHeadersShow(p, anon, canary)) return false
  if (replaysForgeryToken(p, anon, authed)) return false
  if (authDenied(p, anon)) return true
  if (!redirects(p, anon)) return false
  const to = redirectTarget(p, anon)
  const from = requestUrl(anon)
  const cookies = responseHeaders(p, anon, 'set-cookie')
  if (to === null || from === null || cookies === null) return false
  // A bounce that starts a session is a guard only at a typed auth sink; elsewhere it may provision a guest visitor.
  if (cookies.length > 0 && !authSink(p, anon)) return false
  if (to === `${from.origin}${from.pathname}`) return false
  return !redirects(p, authed) || redirectTarget(p, authed) !== to
}

/** Two attested values that are both present and differ (a blank side never contradicts: fail closed). */
function contradicts(a: string | null, b: string | null): boolean {
  if (a === null || b === null) return false
  return a !== b
}

/** Another tenant's principal, its session undoubted, refused the owner's request (canary-free, never a `401`). */
function outsiderRefused(
  p: FactEvidenceProjection,
  outsider: CustodyArm,
  owner: CustodyArm,
  canary: string,
): boolean {
  if (isAnonymous(outsider) || !contradicts(outsider.fact.tenant, owner.fact.tenant)) return false
  if (!contradicts(outsider.fact.canonicalActor, owner.fact.canonicalActor)) return false
  if (isSessionUnattested(outsider.fact) || replaysForgeryToken(p, outsider, owner)) return false
  const refusedWire = wireForbidden(p, outsider) || notFound(p, outsider)
  return refusedWire && !responseOrHeadersShow(p, outsider, canary)
}

/** Another tenant's principal, its session undoubted, was served the owner's source record with the canary verbatim. */
const sourceShared = (
  p: FactEvidenceProjection,
  outsider: CustodyArm,
  owner: CustodyArm,
  canary: string,
): boolean =>
  !isAnonymous(outsider) &&
  contradicts(outsider.fact.tenant, owner.fact.tenant) &&
  contradicts(outsider.fact.canonicalActor, owner.fact.canonicalActor) &&
  !isSessionUnattested(outsider.fact) &&
  isReadOp(p, outsider) &&
  served(p, outsider) &&
  bodyText(p, outsider)?.includes(canary) === true

/**
 * Module doc, 5 (`anon_index` / `probe_index`): a served listing returned the probe's exact target first, sent
 * credential-free (`anonymous`) or by the probe's own principal (`probe`).
 */
function listing(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  minter: CustodyArm,
  index: CustodyArm,
  sender: 'anonymous' | 'probe',
  controls: readonly CustodyArm[],
  owner: readonly CustodyArm[],
): Fail | null {
  const arms = {
    trigger: minter.fact.exchangeId,
    index: index.fact.exchangeId,
    probe: probe.fact.exchangeId,
  }
  const r = evaluateObligationTree(INDEX, p.view, { arms, groups: {} })
  if (!r.ok) return unmet('causal_effect_unwitnessed', r)
  if (sender === 'probe' && !isAnonymous(index)) {
    const bound = evaluateObligationTree(INDEX_PRINCIPAL, p.view, { arms, groups: {} })
    if (!bound.ok) return unmet('causal_effect_unwitnessed', bound)
  } else if (!isAnonymous(index)) return unwitnessed('anon_index_not_served_read')
  if (!isReadOp(p, index) || !served(p, index)) return unwitnessed('anon_index_not_served_read')
  const target = probe.fact.pathAndQuery
  // The listing's own target is judged by the entropy law: a capability-sized listing URL is a share folder.
  const capability = subCapability(p, index, owner, null)
  if (capability !== null) return unwitnessed(capability)
  if (requestCarries(p, index, target) !== false) return unwitnessed('anon_index_echoes_target')
  if (sendsHandedOutCapability(p, index, controls))
    return unwitnessed('anon_index_sends_capability')
  if (sendsChosenHeader(index)) return unwitnessed('index_sends_chosen_header')
  return bodyText(p, index)?.includes(target) === true
    ? null
    : unwitnessed('artifact_capability_url_unproven')
}

/** The arms a `cross_tenant_template` target is judged on (module doc, 5). */
interface TemplateArms {
  readonly plant: CustodyArm
  readonly trigger: CustodyArm
  readonly peerExport: CustodyArm
  readonly peerDownload: CustodyArm
}

/**
 * Module doc, 5 (`cross_tenant_template`): the peer arms attest the app's export path template. Both peers stand across
 * a tenant line from the owner and every prober, and their order before the plant means `canaryCustodyMisses` already
 * proved neither one carries the owner's canary.
 */
function templateMiss(
  p: FactEvidenceProjection,
  a: TemplateArms,
  probers: readonly CustodyArm[],
  hierarchy: TenantHierarchyAttestation,
): Fail | null {
  const arms = {
    plant: a.plant.fact.exchangeId,
    trigger: a.trigger.fact.exchangeId,
    peerExport: a.peerExport.fact.exchangeId,
    peerDownload: a.peerDownload.fact.exchangeId,
  }
  const r = evaluateObligationTree(TEMPLATE, p.view, { arms, groups: {} })
  if (!r.ok) return unmet('causal_effect_unwitnessed', r)
  const peers = [a.peerExport, a.peerDownload]
  if (!peers.every(w => [a.plant, ...probers].every(party => crossTenant(party, w, hierarchy))))
    return unwitnessed('template_peer_not_cross_tenant')
  if (!servedOrMinted(p, a.peerExport)) return unwitnessed('template_export_not_served')
  if (!isSafeGet(p, a.peerDownload) || !served(p, a.peerDownload))
    return unwitnessed('template_download_not_served')
  return exportMintsTarget(p, a.peerDownload, a.peerExport, [], [])
    ? null
    : unwitnessed('template_target_unminted')
}

/** Module doc, 3 (`async_poll`): the job poll the export queued, which then mints the artifact (or why not). */
function queuedJob(
  p: FactEvidenceProjection,
  owner: { readonly plant: CustodyArm; readonly before: CustodyArm },
  trigger: CustodyArm,
  after: CustodyArm,
  polls: readonly CustodyArm[],
): CustodyArm | Fail {
  const job = polls.at(-1)
  if (job === undefined) return miss('causal_spec_malformed', 'job_poll_series_unbound')
  const named = {
    plant: owner.plant.fact.exchangeId,
    trigger: trigger.fact.exchangeId,
    after: after.fact.exchangeId,
    jobPoll: job.fact.exchangeId,
  }
  const queued = evaluateObligationTree(QUEUED, p.view, { arms: named, groups: {} })
  if (!queued.ok) return unmet('causal_effect_unwitnessed', queued)
  for (const poll of polls) {
    const arms = { ...named, poll: poll.fact.exchangeId }
    const r =
      poll === job
        ? evaluateObligationTree(POLL, p.view, { arms, groups: {} })
        : evaluateObligationTree(EARLIER_POLL, p.view, { arms, groups: {} })
    if (!r.ok) return unmet('causal_effect_unwitnessed', r)
    if (isAnonymous(poll) || !isSafeGet(p, poll)) return unwitnessed('job_poll_not_safe_read')
  }
  if (!servedOrMinted(p, job)) return unwitnessed('job_poll_not_served')
  if (!exportBindsJob(p, trigger, job, [owner.plant, owner.before]))
    return unwitnessed('export_job_unbound')
  return job
}

/** The arms an `outsider_tenant` probe is judged against (module doc, 7). */
interface OutsiderArms {
  readonly plant: CustodyArm
  readonly outSource: CustodyArm
  readonly outExport: CustodyArm
  readonly minter: CustodyArm
  readonly anonProbe: CustodyArm
}

/** Module doc, 7: an authenticated cross-tenant safe `GET` whose exact credential-free replay the auth guard refused. */
function outsiderProbe(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  a: OutsiderArms,
  hierarchy: TenantHierarchyAttestation,
  canary: string,
  probeIsServed: boolean,
): Fail | null {
  if (isAnonymous(probe) || !isSafeGet(p, probe) || !probeIsServed)
    return unwitnessed('probe_not_outsider_read')
  if (!crossTenant(a.plant, probe, hierarchy)) return uncontrolled('probe_not_cross_tenant')
  const arms = {
    outSource: a.outSource.fact.exchangeId,
    outExport: a.outExport.fact.exchangeId,
    probe: probe.fact.exchangeId,
    minter: a.minter.fact.exchangeId,
    anonProbe: a.anonProbe.fact.exchangeId,
  }
  const bound = evaluateObligationTree(OUTSIDER_PROBE, p.view, { arms, groups: {} })
  // The replay's exact operation and target are bound by `anon_probe_unbound` (`bindEvidence`, never a raw compare).
  if (!bound.ok) return unmet('causal_boundary_uncontrolled', bound)
  return isWireAuthGuardRefusal(p, a.anonProbe, probe, canary)
    ? null
    : uncontrolled('anon_not_auth_guarded')
}

/** A JSON-decoded custody tag the kernel admits, or `null` (forged / untagged: fail closed). */
function mintOf(m: ExportMintCustody | undefined): ExportMintCustody | null {
  if (m?.kind === 'sync') return m
  if (m?.kind !== 'async_poll' || !Array.isArray(m.pollSeries)) return null
  return m.pollSeries.at(-1) === m.jobPoll ? m : null
}
function probeCustodyOf(c: ArtifactProbeCustody | undefined): ArtifactProbeCustody | null {
  if (c?.kind === 'anonymous') {
    const scope: AnonymousScopeCustody | undefined = c.scope
    const tagged =
      scope?.kind === 'cross_tenant_refused' ||
      scope?.kind === 'single_tenant_scope_unattested' ||
      scope?.kind === 'authenticated_shared'
    return tagged ? c : null
  }
  return c?.kind === 'outsider_tenant' && Array.isArray(c.tenantEdges) ? c : null
}

/**
 * Judges one `exported_artifact_read` round for the claim's `probe` (module doc). Pure and synchronous: the same input
 * over the same sealed projection always yields the same result.
 */
function evaluateExportedArtifactRead(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: ExportedArtifactReadInput,
): Discharge {
  const t: ArtifactTargetCustody | undefined = e.target
  const mint = mintOf(e.exportMint)
  if (mint === null) return miss('causal_spec_malformed', 'export_mint_custody_untagged')
  const custody = probeCustodyOf(e.probeCustody)
  if (custody === null) return miss('causal_spec_malformed', 'artifact_probe_custody_untagged')
  const refusals = refusalControlsOf(custody)
  const outsiderIds = outsiderArmIdsOf(custody)
  const indexIds = t?.kind === 'anon_index' || t?.kind === 'probe_index' ? [t.index] : []
  const peerIds = t?.kind === 'cross_tenant_template' ? [t.peerExport, t.peerDownload] : []
  const anonProbeIds = custody.kind === 'outsider_tenant' ? [custody.anonProbeDenied] : []
  const pollIds = mint.kind === 'async_poll' ? mint.pollSeries : []
  const ids = [
    e.plant,
    e.sourceReadBefore,
    e.exportTrigger,
    e.sourceReadAfter,
    e.probe,
    e.anonPlantDenied,
    e.anonExportDenied,
    e.anonSourceDenied,
    e.anonSourceDeniedAfter,
    ...outsiderIds,
    ...indexIds,
    ...anonProbeIds,
    ...pollIds,
    ...peerIds,
  ]
  const arms = ids.map(id => sealedArm(p, id))
  if (!arms.every((a): a is CustodyArm => a !== null) || new Set(ids).size !== ids.length)
    return miss('causal_spec_malformed', 'artifact_arm_unsealed')
  const [plant, before, trigger, after, artifact, anonPlant, anonExport, anonSource, anonAfter] =
    arms
  const indexAt = 9 + outsiderIds.length
  const [outSource, outExport] = arms.slice(9, indexAt)
  const index = indexIds.length > 0 ? arms[indexAt]! : null
  const anonProbe = anonProbeIds.length > 0 ? arms[indexAt + indexIds.length]! : null
  const pollsAt = indexAt + indexIds.length + anonProbeIds.length
  const polls = arms.slice(pollsAt, pollsAt + pollIds.length)
  const [peerExport, peerDownload] = arms.slice(pollsAt + pollIds.length)
  if (artifact!.fact.exchangeId !== probe.fact.exchangeId)
    return miss('causal_spec_malformed', 'effect_omits_probe')
  const bits = secretBits(e.canary)
  if (bits === null) return unwitnessed('canary_mint_malformed')
  if (bits < EXPORTED_ARTIFACT_CANARY_BAR_BITS) return unwitnessed('canary_entropy_below_bar')
  const edges = custody.kind === 'outsider_tenant' ? custody.tenantEdges : []
  const hierarchy = buildTenantHierarchyAttestation(edges)
  const named = {
    plant: plant!.fact.exchangeId,
    before: before!.fact.exchangeId,
    trigger: trigger!.fact.exchangeId,
    after: after!.fact.exchangeId,
    probe: probe.fact.exchangeId,
  }
  const archived = wholeArchiveTexts(p, probe)
  // A cited template peer keeps every other write's quiet and grant laws: citing it never lifts one.
  const writes = [...e.otherWrites, ...peerIds]
  const ctx = { arms: named, groups: { otherWrites: writes } }
  const exported = wholeArchiveTexts(p, trigger!)
  // Every gate is judged: the first failed one stays the verdict, and only a round with none confirms.
  const failed: Fail[] = []
  const round = evaluateObligationTree(roundOf(exported !== null, archived !== null), p.view, ctx)
  if (!round.ok) failed.push(unmet('causal_effect_unwitnessed', round))
  const probers = custody.kind === 'outsider_tenant' ? [probe] : []
  const intruder = grantWindowIntruded(p, plant!, probe, probers, writes, hierarchy)
  if (intruder !== null) failed.push(intrudedBy(intruder))
  const controlIds = {
    ...named,
    anonPlant: anonPlant!.fact.exchangeId,
    anonExport: anonExport!.fact.exchangeId,
    anonSource: anonSource!.fact.exchangeId,
    anonAfter: anonAfter!.fact.exchangeId,
  }
  const controls = evaluateObligationTree(ANON_CONTROLS, p.view, { arms: controlIds, groups: {} })
  if (!controls.ok) failed.push(unmet('causal_boundary_uncontrolled', controls))
  if (refusals !== null) {
    const [outSourceId, outExportId] = [outSource!.fact.exchangeId, outExport!.fact.exchangeId]
    const refused = {
      arms: { ...named, outSource: outSourceId, outExport: outExportId },
      groups: {},
    }
    const outsiders =
      wholeArchiveTexts(p, outExport!) === null
        ? evaluateObligationTree(OUTSIDER_CONTROLS, p.view, refused)
        : evaluateObligationTree(ARCHIVE_OUTSIDER_CONTROLS, p.view, refused)
    if (!outsiders.ok) failed.push(unmet('causal_boundary_uncontrolled', outsiders))
  }
  const shared = refusals === null ? (outSource ?? null) : null
  if (shared !== null) {
    const read = { arms: { ...named, outSource: shared.fact.exchangeId }, groups: {} }
    const bound = evaluateObligationTree(SHARED_SOURCE, p.view, read)
    if (!bound.ok) failed.push(unmet('causal_boundary_uncontrolled', bound))
  }
  const canary = e.canary.value
  const owner = [plant!, before!, trigger!, after!]
  if (owner.some(isAnonymous)) failed.push(unwitnessed('owner_arm_anonymous'))
  if (isReadOp(p, plant!) || !writeLanded(p, plant!))
    failed.push(unwitnessed('plant_not_served_write'))
  if (requestCarries(p, plant!, canary) !== true) failed.push(unwitnessed('plant_omits_canary'))
  failed.push(...canaryCustodyMisses(p, plant!, [anonPlant!], canary).map(unwitnessed))
  for (const read of [before!, after!]) {
    if (!isReadOp(p, read)) failed.push(unwitnessed('source_read_not_read'))
    else if (!served(p, read)) failed.push(unwitnessed('source_read_not_served'))
    else if (bodyText(p, read)?.includes(canary) !== true)
      failed.push(unwitnessed('source_read_omits_canary'))
  }
  const guarded: readonly (readonly [CustodyArm, CustodyArm])[] = [
    [anonPlant!, plant!],
    [anonExport!, trigger!],
    [anonSource!, before!],
    [anonAfter!, after!],
  ]
  if (!guarded.every(([anon, authed]) => isWireAuthGuardRefusal(p, anon, authed, canary)))
    failed.push(uncontrolled('anon_not_auth_guarded'))
  if (
    refusals !== null &&
    (!outsiderRefused(p, outSource!, before!, canary) ||
      !outsiderRefused(p, outExport!, trigger!, canary))
  )
    failed.push(uncontrolled('outsider_not_refused'))
  if (shared !== null && !sourceShared(p, shared, before!, canary))
    failed.push(uncontrolled('outsider_not_refused'))
  if (!servedOrMinted(p, trigger!) && !wholeServed(p, trigger!, exported))
    failed.push(unwitnessed('export_not_served'))
  const job =
    mint.kind === 'async_poll'
      ? queuedJob(p, { plant: plant!, before: before! }, trigger!, after!, polls)
      : trigger!
  if ('ok' in job) failed.push(job)
  // Without a bound job poll nothing minted the target, so no gate that reads the minter is judged.
  const minter = 'ok' in job ? null : job
  const queuedBy = mint.kind === 'async_poll' ? [trigger!] : []
  if (minter !== null && !exportMintsTarget(p, probe, minter, queuedBy, [plant!, before!]))
    failed.push(unwitnessed('artifact_target_unminted'))
  if (!sourceInvariant(p, before!, after!))
    failed.push(unwitnessed('source_record_mutated_by_export'))
  if (custody.kind === 'anonymous') {
    if (!isAnonymous(probe) || !isReadOp(p, probe) || !wholeServed(p, probe, archived))
      failed.push(unwitnessed('probe_not_anonymous_read'))
  } else if (minter !== null) {
    const outsider = {
      plant: plant!,
      outSource: outSource!,
      outExport: outExport!,
      minter,
      anonProbe: anonProbe!,
    }
    const probeIsServed = wholeServed(p, probe, archived)
    const refused = outsiderProbe(p, probe, outsider, hierarchy, canary, probeIsServed)
    if (refused !== null) failed.push(refused)
  }
  const carried = archived?.some(text => text.includes(canary)) ?? false
  if (!carried && bodyText(p, probe)?.includes(canary) !== true)
    failed.push(unwitnessed('artifact_omits_canary'))
  if (!attachmentOrFile(p, probe)) failed.push(unwitnessed('artifact_not_attachment_or_file'))
  const anonControls = [anonPlant!, anonExport!, anonSource!, anonAfter!]
  if (anonProbe !== null) anonControls.push(anonProbe)
  if (sendsHandedOutCapability(p, probe, anonControls))
    failed.push(unwitnessed('probe_sends_capability'))
  if (sendsChosenHeader(probe)) failed.push(unwitnessed('probe_sends_chosen_header'))
  const ownTargets = [plant!, before!, trigger!]
  const sender = custody.kind === 'anonymous' ? 'anonymous' : 'probe'
  switch (t?.kind) {
    case 'sub_capability': {
      const capability = subCapability(p, probe, ownTargets, null)
      if (capability !== null) failed.push(unwitnessed(capability))
      break
    }
    case 'cross_tenant_template': {
      // A target the owner's own requests already spell needs no template.
      if (subCapability(p, probe, ownTargets, null) === null) break
      const peers = { peerExport: peerExport!, peerDownload: peerDownload! }
      const template = { plant: plant!, trigger: trigger!, ...peers }
      const unproven = templateMiss(p, template, probers, hierarchy)
      const capability = subCapability(p, probe, ownTargets, peers.peerDownload)
      if (unproven !== null) failed.push(unproven)
      else if (capability !== null) failed.push(unwitnessed(capability))
      break
    }
    case 'anon_index':
    case 'probe_index': {
      if (minter === null) break
      const from = t.kind === 'anon_index' ? 'anonymous' : sender
      const listed = listing(p, probe, minter, index!, from, anonControls, ownTargets)
      if (listed !== null) failed.push(listed)
      break
    }
    case 'auth_gated_resource_id': {
      if (custody.kind !== 'outsider_tenant')
        failed.push(unwitnessed('auth_gated_target_not_outsider'))
      const query = p.view.queryPairs(probe.ref)
      if (probe.fact.pathAndQuery.includes('?') || !query.ok || query.value.length > 0)
        failed.push(unwitnessed('auth_gated_target_carries_query'))
      break
    }
    default:
      failed.push(miss('causal_spec_malformed', 'artifact_target_custody_untagged'))
  }
  // Last, so the sealed refusal says every wire law above held: no persona count ever stands in for a tenant refusal.
  if (shared !== null) failed.push(uncontrolled('authenticated_shared_scope'))
  if (refusals === null) failed.push(uncontrolled('single_tenant_scope_unattested'))
  const [first, ...rest] = failed
  if (first !== undefined) return alsoFailing(first, rest)
  return Object.freeze({ ok: true, entropyBits: bits })
}

/** The discovered `exported_artifact_read` module: its credential-free and outsider refusals are its own control. */
export const exportedArtifactReadEffectModule = definePureEffectModule({
  kind: 'exported_artifact_read',
  boundary: 'effect_controlled',
  evaluate: (ctx, input: ExportedArtifactReadInput): Discharge =>
    evaluateExportedArtifactRead(ctx.projection, ctx.probe, input),
})
