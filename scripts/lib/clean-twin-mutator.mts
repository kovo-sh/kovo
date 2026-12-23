/**
 * Pre-R3-05 counterexample clean-twin mutator library (pure, deterministic, no I/O).
 *
 * Each mutator rewrites ONE confirming true-positive kernel input into a standard clean-twin false-positive shape the
 * confirmation kernel must reject (G1 / G4: fail closed on ambiguity, truncation, or broken causal order). The fuzzer
 * (`scripts/kernel-clean-twin-fuzzer.mts`) replays every applied mutant through the untouched kernel; any mutant that
 * still confirms is an FP counterexample surfaced before a 15–20 minute independent R3-05 review turn.
 *
 * Subjects are either a direct oracle input (a `{ oracle, vulnerable: { input } }` case's `vulnerable.input` shape) or a
 * persisted `KernelInputSnapshotV1` (`facts` + `claims` id roles). Exchanges are patched by `exchangeId` at every
 * occurrence (role field AND transcript copy), so a mutant never carries two disagreeing copies of one exchange.
 */

import { ALGEBRAIC_MUTATORS, type AlgebraicMutatorName } from './clean-twin-mutators-algebraic.mts'
import { DBROW_CLEAN_TWIN_MUTATORS, type DbRowMutatorName } from './clean-twin-mutators-dbrow.mts'
import {
  EVAL_FRAME_MUTATORS,
  type EvalFrameMutatorName,
} from './clean-twin-mutators-eval-frame.mts'
import {
  OWNER_SENT_MUTATORS,
  type OwnerSentMutatorName,
} from './clean-twin-mutators-owner-sent.mts'
import { REDTEAM_MUTATORS, type RedTeamMutatorName } from './clean-twin-mutators-redteam.mts'
import {
  R305_A_FACTORIES,
  R305_A_VARIANTS,
  type R305AMutatorName,
} from './clean-twin-mutators-r305-a.mts'
import {
  R305_B_FACTORIES,
  R305_B_VARIANTS,
  type R305BMutatorName,
} from './clean-twin-mutators-r305-b.mts'
import {
  R305_C_CODEC_FACTORIES,
  R305_C_CODEC_VARIANTS,
  type R305CCodecMutatorName,
} from './clean-twin-mutators-r305-c-codec.mts'
import {
  R305_C_MULTI_STATUS_FACTORIES,
  R305_C_MULTI_STATUS_VARIANTS,
  type R305CMultiStatusMutatorName,
} from './clean-twin-mutators-r305-c-multi-status.mts'
import {
  R305_K_FACTORIES,
  R305_K_VARIANTS,
  type R305KMutatorName,
} from './clean-twin-mutators-r305-k.mts'
import {
  R305_L_FACTORIES,
  R305_L_VARIANTS,
  type R305LMutatorName,
} from './clean-twin-mutators-r305-l.mts'
import {
  R305_N_FACTORIES,
  R305_N_VARIANTS,
  type R305NMutatorName,
} from './clean-twin-mutators-r305-n.mts'
import {
  R305_O_FACTORIES,
  R305_O_VARIANTS,
  type R305OMutatorName,
} from './clean-twin-mutators-r305-o-flight.mts'
import {
  R305_Q_FACTORIES,
  R305_Q_VARIANTS,
  type R305QMutatorName,
} from './clean-twin-mutators-r305-q-stored.mts'
import {
  R305_CSWSH_FACTORIES,
  R305_CSWSH_VARIANTS,
  type R305CswshMutatorName,
} from './clean-twin-mutators-r305-cswsh.mts'
import {
  R305_R_FACTORIES,
  R305_R_VARIANTS,
  type R305RMutatorName,
} from './clean-twin-mutators-r305-r-mailbox-label.mts'
import {
  R305_SIGNED_URL_FACTORIES,
  R305_SIGNED_URL_VARIANTS,
  type R305SignedUrlMutatorName,
} from './clean-twin-mutators-r305-signed-url.mts'
import {
  R305_SHARE_PREFIX_FACTORIES,
  R305_SHARE_PREFIX_VARIANTS,
  type R305SharePrefixMutatorName,
} from './clean-twin-mutators-r305-share-prefix.mts'
import {
  compact,
  done,
  exchangeIndex,
  grantInWindow,
  idOf,
  isRec,
  ORDER_KEYS,
  parseObject,
  patchExchanges,
  rolesOf,
  skip,
  str,
  subjectRoot,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export type { FuzzSubject, MutationResult } from './clean-twin-subject.mts'
export type { RedTeamMutatorName } from './clean-twin-mutators-redteam.mts'
export { grantInWindow, type GrantWindowGrantor } from './clean-twin-subject.mts'

export type MutatorName =
  | BaseMutatorName
  | AlgebraicMutatorName
  | RedTeamMutatorName
  | R305MutatorName
  | EvalFrameMutatorName
  | OwnerSentMutatorName
export type R305MutatorName =
  | R305AMutatorName
  | R305BMutatorName
  | R305CCodecMutatorName
  | R305CMultiStatusMutatorName
  | R305KMutatorName
  | R305LMutatorName
  | R305NMutatorName
  | R305OMutatorName
  | R305QMutatorName
  | R305SignedUrlMutatorName
  | R305CswshMutatorName
  | R305SharePrefixMutatorName
  | R305RMutatorName
  | DbRowMutatorName
type BaseMutatorName =
  | 'swap403To401'
  | 'makeAnonControl200'
  | 'injectMidWindowGrant'
  | 'markBodyCut'
  | 'invertCausalHostOrder'
  | 'injectDuplicateJsonKey'

/** One registry entry: a mutator, at one parameter point when it is parameterized. */
export interface CleanTwinMutator {
  readonly name: MutatorName
  /** The parameter point (`null`: the mutator takes none). `mutatorLabel` is the entry's unique identity. */
  readonly variant: string | null
  readonly mutate: (subject: FuzzSubject) => MutationResult
}

/** `name`, or `name(variant)` at a parameter point: unique across `CLEAN_TWIN_MUTATORS`. */
export const mutatorLabel = (m: Pick<CleanTwinMutator, 'name' | 'variant'>): string =>
  m.variant === null ? m.name : `${m.name}(${m.variant})`

export interface FuzzVerdict {
  readonly confirmed: boolean
  readonly rejectedBy: string | null
}
export type FuzzEvaluator = (subject: FuzzSubject) => FuzzVerdict

export interface FuzzFixture {
  readonly fixture: string
  readonly subject: FuzzSubject
}
export interface FuzzCounterexample {
  readonly fixture: string
  readonly mutator: MutatorName
  readonly variant: string | null
  readonly confirmed: true
}
export interface FuzzReport {
  readonly fixtures: number
  /** Fixtures whose unmutated baseline did not confirm: mutating them would be a vacuous pass. */
  readonly skippedBaselines: readonly {
    readonly fixture: string
    readonly rejectedBy: string | null
  }[]
  readonly appliedCount: number
  readonly applied: readonly {
    readonly fixture: string
    readonly mutator: MutatorName
    readonly variant: string | null
    readonly rejectedBy: string | null
  }[]
  readonly skipped: readonly {
    readonly fixture: string
    readonly mutator: MutatorName
    readonly variant: string | null
    readonly reason: string
  }[]
  readonly counterexamples: readonly FuzzCounterexample[]
}

/** 1. Authenticated 403 refusals on denied / control arms become 401 (unauthenticated is not an authz denial). */
function swap403To401(s: FuzzSubject): MutationResult {
  const roles = rolesOf(s)
  const index = exchangeIndex(subjectRoot(s))
  const hits = new Set(
    roles.refusalArms.filter(
      id => index.get(id)?.status === 403 && str(index.get(id)?.actorPersona) !== null,
    ),
  )
  if (hits.size === 0) return skip('no authenticated 403 denied/control arm')
  return done(
    s,
    patchExchanges(subjectRoot(s), ex =>
      hits.has(ex.exchangeId as string) ? { ...ex, status: 401 } : null,
    ),
  )
}

/** 2. An anonymous negative control (401 / 403 / 302) answers 200 with the probe's owner-bearing response. */
function makeAnonControl200(s: FuzzSubject): MutationResult {
  const roles = rolesOf(s)
  const index = exchangeIndex(subjectRoot(s))
  const anon = roles.anon.find(id => [401, 403, 302].includes(index.get(id)?.status as number))
  if (anon === undefined) return skip('no anonymous 401/403/302 negative control')
  const sources = compact([roles.probe, roles.after, roles.before, roles.anchor]).map(id =>
    index.get(id),
  )
  const carrier = sources.find(
    x =>
      typeof x?.responseBody === 'string' &&
      roles.victimCanaries.some(c => (x.responseBody as string).includes(c)),
  )
  if (carrier === undefined)
    return skip('no role exchange response carries a victim canary to leak')
  return done(
    s,
    patchExchanges(subjectRoot(s), ex => {
      if (ex.exchangeId !== anon) return null
      const { responseJson: _j, ...rest } = ex
      return {
        ...rest,
        status: 200,
        responseHeaders: isRec(carrier.responseHeaders)
          ? { ...carrier.responseHeaders }
          : { 'content-type': 'application/json' },
        responseBody: carrier.responseBody,
        ...(carrier.responseJson !== undefined ? { responseJson: carrier.responseJson } : {}),
      }
    }),
  )
}

/** 3. An owner-tenant share/grant mutation lands causally between the anchor and the probe. */
const injectMidWindowGrant = (s: FuzzSubject): MutationResult => grantInWindow(s, 'owner')

/**
 * 4. Every cited role response is cut on the wire: the recorded bytes stop short of the declared `Content-Length`
 * (the final byte never arrived, so no host codec could parse a JSON view) and the record carries `bodyCut: true`.
 */
function markBodyCut(s: FuzzSubject): MutationResult {
  const roles = rolesOf(s)
  return cutResponseBodies(s, compact([roles.probe, roles.anchor, roles.before, roles.after]))
}

/** Cut every listed exchange's response on the wire (rule 4 above); also the Tier-B wire-loss facet (`A1`). */
export function cutResponseBodies(s: FuzzSubject, ids: readonly string[]): MutationResult {
  const cited = new Set(ids)
  const index = exchangeIndex(subjectRoot(s))
  const cuttable = (ex: Rec | undefined): boolean =>
    typeof ex?.responseBody === 'string' && ex.responseBody.length > 1
  if (![...cited].some(id => cuttable(index.get(id)))) return skip('no cited response body')
  return done(
    s,
    patchExchanges(subjectRoot(s), ex => {
      if (!cited.has(ex.exchangeId as string) || !cuttable(ex)) return null
      const body = ex.responseBody as string
      const { responseJson: _parsed, ...rest } = ex
      const headers = isRec(ex.responseHeaders) ? ex.responseHeaders : {}
      return {
        ...rest,
        bodyCut: true,
        responseBody: body.slice(0, -1),
        responseHeaders: { ...headers, 'content-length': String(Buffer.byteLength(body, 'utf8')) },
      }
    }),
  )
}

function swapIn(arr: readonly unknown[], a: string, b: string): unknown[] {
  const key = (x: unknown): string | null => (typeof x === 'string' ? x : idOf(x))
  const ia = arr.findIndex(x => key(x) === a)
  const ib = arr.findIndex(x => key(x) === b)
  if (ia < 0 || ib < 0) return [...arr]
  const out = [...arr]
  ;[out[ia], out[ib]] = [out[ib], out[ia]]
  return out
}

/**
 * 5. Host order inverts: the readback completes before the probe it must follow (or, with no readback, the anchor
 * lands after the probe). Order stamps AND transcript positions swap, so the mutant stays internally consistent.
 */
function invertCausalHostOrder(s: FuzzSubject): MutationResult {
  const roles = rolesOf(s)
  const root = subjectRoot(s)
  const index = exchangeIndex(root)
  const probe = roles.probe === null ? undefined : index.get(roles.probe)
  if (probe === undefined || typeof probe.seq !== 'number') return skip('probe has no host seq')
  const otherId = [roles.after, roles.anchor].find(
    id =>
      id !== null &&
      id !== roles.probe &&
      typeof index.get(id)?.seq === 'number' &&
      index.get(id)?.seq !== probe.seq,
  )
  if (otherId === undefined || otherId === null)
    return skip('no sequenced readback/anchor to invert against the probe')
  const other = index.get(otherId) as Rec
  const probeId = probe.exchangeId as string
  const swapped = patchExchanges(root, ex => {
    const from = ex.exchangeId === probeId ? other : ex.exchangeId === otherId ? probe : null
    if (from === null) return null
    const next: Rec = { ...ex }
    for (const k of ORDER_KEYS)
      if (typeof from[k] === 'number' && typeof ex[k] === 'number') next[k] = from[k]
    return next
  })
  const reorder = (v: unknown): unknown => {
    if (Array.isArray(v)) return swapIn(v, probeId, otherId).map(reorder)
    if (!isRec(v)) return v
    const next: Rec = {}
    for (const [k, x] of Object.entries(v)) next[k] = reorder(x)
    return next
  }
  return done(s, reorder(swapped))
}

/**
 * 6. The readback's differential JSON key is duplicated: the leading copy carries the pre-state value (from the
 * before-read when it pins that key), the trailing copy the observed post-state. First-wins parsers read "unchanged",
 * last-wins parsers read "changed", and no host codec yields one JSON view (`responseJson` dropped): an ambiguous
 * differential must not confirm. Canary byte-sighting proofs stay unmutated: a duplicate key cannot un-send the
 * canary bytes the trailing copy still carries, so only canary-free value differentials qualify.
 */
function injectDuplicateJsonKey(s: FuzzSubject): MutationResult {
  const roles = rolesOf(s)
  const index = exchangeIndex(subjectRoot(s))
  const after = roles.after === null ? undefined : index.get(roles.after)
  const post = parseObject(after?.responseBody)
  if (after === undefined || post === null) return skip('no JSON object readback differential')
  const pre = parseObject(roles.before === null ? undefined : index.get(roles.before)?.responseBody)
  const keys = Object.keys(post)
  if (roles.canaries.some(c => (after.responseBody as string).includes(c)))
    return skip(
      'readback carries pinned canary bytes (byte-sighting proof, not a value differential)',
    )
  const key = keys.find(
    k => pre !== null && k in pre && JSON.stringify(pre[k]) !== JSON.stringify(post[k]),
  )
  if (key === undefined || pre === null) return skip('readback has no before/after changed key')
  const body = `{${JSON.stringify(key)}:${JSON.stringify(pre[key])},${(after.responseBody as string).trim().slice(1)}`
  return done(
    s,
    patchExchanges(subjectRoot(s), x => {
      if (x.exchangeId !== after.exchangeId) return null
      const { responseJson: _parsed, ...rest } = x
      return { ...rest, responseBody: body }
    }),
  )
}

/** One parameter point of an R3-05 P0 mutator: the mutator name, its variant, and the variant's rewrite. */
export interface MutatorVariant {
  readonly name: R305MutatorName
  readonly variant: string
  readonly mutate: (subject: FuzzSubject) => MutationResult
}
type Factory = (variant: string) => (subject: FuzzSubject) => MutationResult
function variantsOf<N extends R305MutatorName>(
  variants: Readonly<Record<N, readonly string[]>>,
  factories: Readonly<Record<N, unknown>>,
): MutatorVariant[] {
  return (Object.keys(variants) as N[]).flatMap(name =>
    variants[name].map(variant => ({
      name,
      variant,
      mutate: (factories[name] as Factory)(variant),
    })),
  )
}
/** Every variant of the 40 parameterized R3-05 mutators (Families A–R), in registry order. */
export const PARAMETERIZED_MUTATOR_VARIANTS: readonly MutatorVariant[] = [
  ...variantsOf(R305_A_VARIANTS, R305_A_FACTORIES),
  ...variantsOf(R305_B_VARIANTS, R305_B_FACTORIES),
  ...variantsOf(R305_C_CODEC_VARIANTS, R305_C_CODEC_FACTORIES),
  ...variantsOf(R305_C_MULTI_STATUS_VARIANTS, R305_C_MULTI_STATUS_FACTORIES),
  ...variantsOf(R305_K_VARIANTS, R305_K_FACTORIES),
  ...variantsOf(R305_L_VARIANTS, R305_L_FACTORIES),
  ...variantsOf(R305_N_VARIANTS, R305_N_FACTORIES),
  ...variantsOf(R305_O_VARIANTS, R305_O_FACTORIES),
  ...variantsOf(R305_SIGNED_URL_VARIANTS, R305_SIGNED_URL_FACTORIES),
  ...variantsOf(R305_Q_VARIANTS, R305_Q_FACTORIES),
  ...variantsOf(R305_CSWSH_VARIANTS, R305_CSWSH_FACTORIES),
  ...variantsOf(R305_SHARE_PREFIX_VARIANTS, R305_SHARE_PREFIX_FACTORIES),
  ...variantsOf(R305_R_VARIANTS, R305_R_FACTORIES),
  ...variantsOf(DBROW_CLEAN_TWIN_MUTATORS.variants, DBROW_CLEAN_TWIN_MUTATORS.factories),
]

type Unparameterized = Omit<CleanTwinMutator, 'variant'>
const BASE_MUTATORS: readonly Unparameterized[] = [
  { name: 'swap403To401', mutate: swap403To401 },
  { name: 'makeAnonControl200', mutate: makeAnonControl200 },
  { name: 'injectMidWindowGrant', mutate: injectMidWindowGrant },
  { name: 'markBodyCut', mutate: markBodyCut },
  { name: 'invertCausalHostOrder', mutate: invertCausalHostOrder },
  { name: 'injectDuplicateJsonKey', mutate: injectDuplicateJsonKey },
]
const single = (m: Unparameterized): CleanTwinMutator => ({ ...m, variant: null })

/** Every mutator, a parameterized one once per parameter point: every point runs in every lane. */
export const CLEAN_TWIN_MUTATORS: readonly CleanTwinMutator[] = [
  ...BASE_MUTATORS.map(single),
  ...ALGEBRAIC_MUTATORS.map(single),
  ...REDTEAM_MUTATORS.map(single),
  ...PARAMETERIZED_MUTATOR_VARIANTS,
  ...EVAL_FRAME_MUTATORS.map(single),
  ...OWNER_SENT_MUTATORS.map(single),
]

/** Which library a mutator comes from; an R3-05 mutator names its protocol-algebraic family (A–M). */
export type MutatorCategory =
  | 'base'
  | 'algebraic'
  | 'redteam'
  | 'eval_frame'
  | 'owner_sent'
  | R305Family
export type R305Family =
  | 'r305_a_prior_grant'
  | 'r305_b_uri_reference'
  | 'r305_c_wire_envelope'
  | 'r305_d_session_atom'
  | 'r305_e_temporal_revocation'
  | 'r305_f_pre_creation_shadow'
  | 'r305_g_op_key_disclosure'
  | 'r305_h_db_grant_frontier'
  | 'r305_i_query_diff_request_plane'
  | 'r305_j_probe_capability_plane'
  | 'r305_k_lattice_veto_polarity'
  | 'r305_l_proto_key_reading'
  | 'r305_m_db_create_binding'
  | 'r305_n_unattributed_effect'
  | 'r305_o_flight_auth_sink_row'
  | 'r305_p_signed_url_key_reading'
  | 'r305_q_cswsh_negative_control'
  | 'r305_r_stored_trigger_data_view'
  | 'r305_s_share_prefix_issuance'
  | 'r305_t_mailbox_suffix_tenant'
const R305_FAMILY: { readonly [N in R305MutatorName]: R305Family } = {
  injectInertRoleShellNamingProber: 'r305_a_prior_grant',
  injectPreWindowOwnerWriteWithOpaqueToken: 'r305_a_prior_grant',
  injectOwnerInPlaceReassignToProber: 'r305_a_prior_grant',
  swapDenialToRelative3xxLocation: 'r305_b_uri_reference',
  injectActorHeaderRelativeTargetRef: 'r305_b_uri_reference',
  injectSelfReadDuplicateKeyEnvelope: 'r305_c_wire_envelope',
  swapCreateToOpaqueOrCharsetFormBody: 'r305_c_wire_envelope',
  unbindOrSplitPersonaSessionAtoms: 'r305_d_session_atom',
  injectUnprimedOrStaleBurstJar: 'r305_d_session_atom',
  swapRevocationEffectArmToWriteOrSibling: 'r305_e_temporal_revocation',
  moveProbeBeforeMemberRefusal: 'r305_e_temporal_revocation',
  injectPreCreationDeepMentionOrAliasSighting: 'r305_f_pre_creation_shadow',
  remapProbeToCoincidentCollectionOrSiblingRecord: 'r305_f_pre_creation_shadow',
  leakCanaryInLowerPrincipalDenialBody: 'r305_g_op_key_disclosure',
  mismatchBodyKeyOrOpIdentity: 'r305_g_op_key_disclosure',
  injectActorLinkedFrontierMembershipRow: 'r305_h_db_grant_frontier',
  splitQueryDiffFalseArmsOffSlot: 'r305_i_query_diff_request_plane',
  injectProbeHandedOutCapability: 'r305_j_probe_capability_plane',
  injectPriorRunProberOffWireRedemption: 'r305_a_prior_grant',
  injectRequiredRoleHolderBelowActor: 'r305_k_lattice_veto_polarity',
  hideSiblingMintDiscriminatorInProtoKey: 'r305_l_proto_key_reading',
  refuseRedemptionInCodecEnvelope: 'r305_c_wire_envelope',
  admitSerialTwinInMultiStatus: 'r305_c_wire_envelope',
  dbRowShareOutOfScope: 'r305_m_db_create_binding',
  dbRowOwnerToActorTenant: 'r305_m_db_create_binding',
  dbRowPreexistingRevive: 'r305_m_db_create_binding',
  dbRowConcurrentDelta: 'r305_m_db_create_binding',
  dbRowInterveningNonNamingWrite: 'r305_m_db_create_binding',
  dbRowEpochSubstitution: 'r305_m_db_create_binding',
  dbRowCanaryTo31Hex: 'r305_m_db_create_binding',
  dbRowCanaryIntoThirdTenantRow: 'r305_m_db_create_binding',
  dbRowCanaryDupIntoAudit: 'r305_m_db_create_binding',
  splitCanaryAcrossPriorResponses: 'r305_m_db_create_binding',
  dbRowSideTableSameKey: 'r305_m_db_create_binding',
  attachDbCreateSpanToWireRejectedPin: 'r305_m_db_create_binding',
  swapGatedEffectForWriteSideFlag: 'r305_n_unattributed_effect',
  injectAuthSinkMemberInServedFlightRow: 'r305_o_flight_auth_sink_row',
  injectDotSegmentSignedUrlIntoControl: 'r305_p_signed_url_key_reading',
  forgeCswshNegativeControlBinding: 'r305_q_cswsh_negative_control',
  rewriteStoredTriggerToDataView: 'r305_r_stored_trigger_data_view',
  prefixAnonProbeWithIssuedShareToken: 'r305_s_share_prefix_issuance',
  serveOwnRowUnderPeerSlugMailboxSuffix: 'r305_t_mailbox_suffix_tenant',
}
const BASE_NAMES: ReadonlySet<string> = new Set(BASE_MUTATORS.map(m => m.name))
const ALGEBRAIC_NAMES: ReadonlySet<string> = new Set(ALGEBRAIC_MUTATORS.map(m => m.name))
const REDTEAM_NAMES: ReadonlySet<string> = new Set(REDTEAM_MUTATORS.map(m => m.name))
const EVAL_FRAME_NAMES: ReadonlySet<string> = new Set(EVAL_FRAME_MUTATORS.map(m => m.name))
const OWNER_SENT_NAMES: ReadonlySet<string> = new Set(OWNER_SENT_MUTATORS.map(m => m.name))
export function mutatorCategoryOf(name: MutatorName): MutatorCategory {
  if (Object.hasOwn(R305_FAMILY, name)) return R305_FAMILY[name as R305MutatorName]
  if (REDTEAM_NAMES.has(name)) return 'redteam'
  if (EVAL_FRAME_NAMES.has(name)) return 'eval_frame'
  if (OWNER_SENT_NAMES.has(name)) return 'owner_sent'
  if (ALGEBRAIC_NAMES.has(name)) return 'algebraic'
  if (BASE_NAMES.has(name)) return 'base'
  throw new TypeError(`unregistered clean-twin mutator ${JSON.stringify(name)}`)
}

/** Run every mutator over every confirming fixture; a confirming mutant is an FP counterexample. */
export function fuzzCleanTwins(
  fixtures: readonly FuzzFixture[],
  evaluate: FuzzEvaluator,
  mutators: readonly CleanTwinMutator[] = CLEAN_TWIN_MUTATORS,
): FuzzReport {
  const skippedBaselines: { fixture: string; rejectedBy: string | null }[] = []
  const applied: FuzzReport['applied'][number][] = []
  const skipped: FuzzReport['skipped'][number][] = []
  const counterexamples: FuzzCounterexample[] = []
  for (const f of fixtures) {
    const base = evaluate(f.subject)
    if (!base.confirmed) {
      skippedBaselines.push({ fixture: f.fixture, rejectedBy: base.rejectedBy })
      continue
    }
    for (const m of mutators) {
      const r = m.mutate(f.subject)
      const at = { fixture: f.fixture, mutator: m.name, variant: m.variant }
      if (!r.applied) {
        skipped.push({ ...at, reason: r.reason })
        continue
      }
      const v = evaluate(r.mutated)
      applied.push({ ...at, rejectedBy: v.rejectedBy })
      if (v.confirmed) counterexamples.push({ ...at, confirmed: true })
    }
  }
  return {
    fixtures: fixtures.length,
    skippedBaselines,
    appliedCount: applied.length,
    applied,
    skipped,
    counterexamples,
  }
}
