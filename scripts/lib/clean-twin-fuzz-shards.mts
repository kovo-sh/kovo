/**
 * The clean-twin fuzzer's single-mutator lane on the worker pool (`clean-twin-worker-pool.mts`): every fixture of the
 * run (twin-cell scenario seeds, corpus causal seeds, `--input` subjects) is fuzzed by `fuzzCleanTwins` with the one
 * subject evaluator {@link evaluateFuzzSubject}, split into contiguous fixture shards and merged back in fixture order,
 * so the report is identical to one `fuzzCleanTwins(fixtures, evaluateFuzzSubject)` call; a subject several corpus files
 * record is judged once and reported under each of them. The seeds only some mutators
 * turn into a clean twin, or only a re-sealing evaluator can judge, are fuzzed apart ({@link fuzzScopedSeeds}).
 */
import { serialize } from 'node:v8'

import {
  settleQueryDifferentialRound,
  type SqlContainmentRound,
} from '../../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import { createKernel } from '../../src/server/kernel/index.ts'
import {
  evaluateBrowserClickjacking,
  type BrowserClickjackingInput,
} from '../../src/server/kernel/oracles/browser-clickjacking.ts'
import {
  evaluateBrowserCswsh,
  type BrowserCswshInput,
} from '../../src/server/kernel/oracles/browser-cswsh.ts'
import type { IntraTenantRbacInput } from '../../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  evaluateProtocolStateOracle,
  type ProtocolStateOracleRequest,
} from '../../src/server/kernel/oracles/protocol-state.ts'
import type { RefusedThenDoneInput } from '../../src/server/kernel/oracles/same-tenant-refused-then-done.ts'
import { assessSignedUrlMintDifferential } from '../../src/server/kernel/support/signed-url-mint.ts'
import type { TenancyCanaryInput } from '../../src/server/kernel/support/tenancy-types.ts'
import { evaluateSnapshot } from '../../src/server/verify/replay/kis-evaluate-snapshot.ts'
import type { KernelInputSnapshotV1 } from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  type CorpusPin,
  type CorpusSeeds,
  DB_FRAME_EVALUATORS,
  dbFrameSeeds,
  evaluateEither,
} from './clean-twin-corpus-seeds.mts'
import { judgeWireRbacRound } from './clean-twin-corpus-wire-rbac-seeds.mts'
import {
  WIRE_RBAC_CORE_ORACLE,
  type WireRbacRound,
} from './clean-twin-mutators-r305-bi-wire-rbac-binding.mts'
import { capsuleVerdict } from './clean-twin-obligation.mts'
import {
  CLEAN_TWIN_MUTATORS,
  type CleanTwinMutator,
  fuzzCleanTwins,
  type FuzzEvaluator,
  type FuzzFixture,
  type FuzzReport,
  type FuzzSubject,
  type FuzzVerdict,
  mutatorCategoryOf,
} from './clean-twin-mutator.mts'
import { mergeNoiseLanes, type NoiseLane } from './clean-twin-noise-lane.mts'
import {
  drawsPersisted,
  KNOWN_PERSISTED_DRIFT,
  mergePersistedReports,
  type PersistedPlan,
  type PersistedReport,
} from './clean-twin-persisted-lane.mts'
import { evaluateConservationSubject } from './clean-twin-corpus-conservation-seeds.mts'
import {
  type CleanTwinPool,
  type FuzzShardReport,
  PoolJobThrew,
  shardRanges,
} from './clean-twin-worker-pool.mts'

const kernel = createKernel()

const isRec = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** The untouched kernel's verdict on one fuzz subject (every lane of the fuzzer's single-mutator fuzz). */
export function evaluateFuzzSubject(subject: FuzzSubject): FuzzVerdict {
  // A causal capsule replays through BOTH kernel entrypoints (the facade request and the KIS replay); either
  // one confirming a mutant is a clean-twin FP, and a throw in either is no verdict (it raises).
  if (subject.kind === 'kis' && isRec(subject.snapshot) && isRec(subject.snapshot.causal))
    return capsuleVerdict(subject)
  if (subject.kind === 'kis') {
    const v = evaluateSnapshot(subject.snapshot as KernelInputSnapshotV1)
    // A snapshot the replay cannot hydrate fails closed: it never confirms.
    return v === null
      ? { confirmed: false, rejectedBy: 'kis_unreplayable' }
      : { confirmed: v.confirmed, rejectedBy: v.rejectedBy }
  }
  // An oracle-input case is the oracle's own input shape; the kernel validates every field (fail closed).
  switch (subject.oracle) {
    case 'tenancy_canary':
      return kernel.evaluateTenancyCanary(subject.input as TenancyCanaryInput)
    case 'intra_tenant_rbac':
      return kernel.evaluateIntraTenantRbac(subject.input as IntraTenantRbacInput)
    case 'same_tenant_refused_then_done':
      return kernel.evaluateSameTenantRefusedThenDone(subject.input as RefusedThenDoneInput)
    case 'prerequisite_omission': {
      type Req = Extract<ProtocolStateOracleRequest, { oracle: 'prerequisite_omission' }>
      const input = subject.input as Req['input']
      const v = evaluateProtocolStateOracle({ oracle: 'prerequisite_omission', input })
      return { confirmed: v.confirmed, rejectedBy: v.confirmed ? null : v.rejectedBy }
    }
    case 'csrf_bypass': {
      type Req = Extract<ProtocolStateOracleRequest, { oracle: 'csrf_bypass' }>
      const input = subject.input as Req['input']
      const v = evaluateProtocolStateOracle({ oracle: 'csrf_bypass', input })
      return { confirmed: v.confirmed, rejectedBy: v.confirmed ? null : v.rejectedBy }
    }
    case 'forced_session_invalidation': {
      type Req = Extract<ProtocolStateOracleRequest, { oracle: 'forced_session_invalidation' }>
      const input = subject.input as Req['input']
      const v = evaluateProtocolStateOracle({ oracle: 'forced_session_invalidation', input })
      return { confirmed: v.confirmed, rejectedBy: v.confirmed ? null : v.rejectedBy }
    }
    case 'credential_redemption': {
      type Req = Extract<ProtocolStateOracleRequest, { oracle: 'credential_redemption' }>
      const input = subject.input as Req['input']
      const v = evaluateProtocolStateOracle({ oracle: 'credential_redemption', input })
      return { confirmed: v.confirmed, rejectedBy: v.confirmed ? null : v.rejectedBy }
    }
    case 'browser_clickjacking': {
      const v = evaluateBrowserClickjacking(subject.input as BrowserClickjackingInput)
      return { confirmed: v.confirmed, rejectedBy: v.confirmed ? null : v.reasonCode }
    }
    case 'economic_conservation': {
      const v = evaluateConservationSubject(subject.input)
      return { confirmed: v.confirmed, rejectedBy: v.rejectedBy }
    }
    case 'browser_cswsh': {
      const v = evaluateBrowserCswsh(subject.input as BrowserCswshInput)
      return { confirmed: v.confirmed, rejectedBy: v.confirmed ? null : v.reasonCode }
    }
    case 'sql_containment': {
      const v = settleQueryDifferentialRound(subject.input as SqlContainmentRound)
      return { confirmed: v.confirmed, rejectedBy: v.confirmed ? null : v.reasonCode }
    }
    case 'signed_url_mint': {
      const input = subject.input as Parameters<typeof assessSignedUrlMintDifferential>[0]
      const v = assessSignedUrlMintDifferential(input)
      return { confirmed: v.confirmed, rejectedBy: v.rejectedBy }
    }
    case WIRE_RBAC_CORE_ORACLE:
      return judgeWireRbacRound(subject.input as WireRbacRound)
    default:
      throw new Error(`unsupported oracle-input oracle ${JSON.stringify(subject.oracle)}`)
  }
}

/** Shard reports concatenated in shard order: exactly the report of one pass over the concatenated fixtures. */
export function mergeFuzzReports(shards: readonly FuzzReport[]): FuzzReport {
  return {
    fixtures: shards.reduce((n, s) => n + s.fixtures, 0),
    skippedBaselines: shards.flatMap(s => s.skippedBaselines),
    appliedCount: shards.reduce((n, s) => n + s.appliedCount, 0),
    applied: shards.flatMap(s => s.applied),
    skipped: shards.flatMap(s => s.skipped),
    counterexamples: shards.flatMap(s => s.counterexamples),
  }
}

/** The exact bytes a worker receives for `subject` (key order included); an unclonable one throws as its job would. */
function subjectBytes(subject: FuzzSubject): string {
  try {
    return serialize(subject).toString('latin1')
  } catch (err) {
    throw new PoolJobThrew(`unclonable job: ${err instanceof Error ? err.message : String(err)}`)
  }
}

/**
 * `fuzzCleanTwins(fixtures, evaluateFuzzSubject)` on `pool`, one job per contiguous shard of the DISTINCT subjects: the
 * mutators and the kernel are pure functions of the subject alone, so a byte-identical subject (several corpus files
 * record one pin) has one result, repeated in the report under every fixture that carries it. The stored capsules
 * `persisted` draws are keyed by, and reported under, the first of those fixtures.
 */
export async function runFuzzShards(
  pool: CleanTwinPool,
  fixtures: readonly FuzzFixture[],
  persisted: PersistedPlan,
): Promise<FuzzShardReport> {
  const labels = new Map<string, string>()
  const distinct: FuzzFixture[] = []
  const taken = new Set<string>()
  const labelOf = fixtures.map(({ fixture, subject }) => {
    const bytes = subjectBytes(subject)
    const known = labels.get(bytes)
    if (known !== undefined) return known
    // The fixture's own name keys the persisted draw, so it must not move when a corpus case is added.
    const label = taken.has(fixture) ? `${fixture}@${distinct.length}` : fixture
    taken.add(label)
    labels.set(bytes, label)
    distinct.push({ fixture: label, subject })
    return label
  })
  const shards = await Promise.all(
    shardRanges(distinct.length, pool.size).map(r =>
      pool.submit({ kind: 'fuzz', fixtures: distinct.slice(r.from, r.to), persisted }),
    ),
  )
  const judged = mergeFuzzReports(shards.map(s => s.fuzz))
  const perFixture = <T extends { readonly fixture: string }>(rows: readonly T[]): T[] => {
    const byLabel = Map.groupBy(rows, r => r.fixture)
    return fixtures.flatMap(({ fixture }, i) =>
      (byLabel.get(labelOf[i]!) ?? []).map(row => ({ ...row, fixture })),
    )
  }
  const applied = perFixture(judged.applied)
  return {
    fuzz: {
      fixtures: fixtures.length,
      skippedBaselines: perFixture(judged.skippedBaselines),
      appliedCount: applied.length,
      applied,
      skipped: perFixture(judged.skipped),
      counterexamples: perFixture(judged.counterexamples),
    },
    persisted: mergePersistedReports(shards.map(s => s.persisted)),
  }
}

/** The recorded sealer pins `plan` draws, stored and replayed on `pool`. */
export async function runPersistedPins(
  pool: CleanTwinPool,
  pins: readonly CorpusPin[],
  plan: PersistedPlan,
): Promise<PersistedReport> {
  const drawn = pins.filter(p => drawsPersisted(plan, p.fixture))
  return mergePersistedReports(
    await Promise.all(
      shardRanges(drawn.length, pool.size).map(r =>
        pool.submit({ kind: 'persisted', pins: drawn.slice(r.from, r.to) }),
      ),
    ),
  )
}

/**
 * The benign-noise lane over `pins` on `pool`, one job per proof family (each family is its own draw). A pin already known
 * to drift when stored has no joint verdict to preserve: the persisted lane reports it.
 */
export async function runNoiseShards(
  pool: CleanTwinPool,
  pins: readonly CorpusPin[],
  opts: { readonly seed: number; readonly exhaustive: boolean },
): Promise<NoiseLane> {
  const families = Map.groupBy(
    pins.filter(p => !KNOWN_PERSISTED_DRIFT.has(p.fixture)),
    p => p.pin.request.family,
  )
  return mergeNoiseLanes(
    await Promise.all(
      [...families.values()].map(family => pool.submit({ kind: 'noise', pins: family, ...opts })),
    ),
  )
}

/** One seed set fuzzed apart from the all-mutator shards: its own mutators and evaluator. */
interface ScopedLane {
  readonly lane: string
  readonly fixtures: readonly FuzzFixture[]
  readonly mutators: readonly CleanTwinMutator[]
  readonly evaluate: FuzzEvaluator
}

/**
 * The seeds the all-mutator shards cannot judge, each lane in one in-thread `fuzzCleanTwins` pass:
 * - `lifecycle`: a revocation proof claims no tenancy, so only the revocation mutator makes a clean twin of it (an owner
 *   write or an actor-naming role leaves the bug real);
 * - `jwt-forgery`: the `jwt_oauth_bypass` TP capsules, rewritten only by the Family BH re-spelling mutators (the target's
 *   own issued token under another base64url spelling);
 * - `projection`: the canary-less `projection_differential` TP capsules, rewritten only by the Family BM prior-sight
 *   mutators (the viewer already served the same amounts in a smaller unit);
 * - `db-create`: a `tenancy_canary` input whose credential custody no wire mutator rewrites (a cookie swap leaves the
 *   sealed prober fingerprint, a mutant no host records), so only the Family M DB-create arms apply;
 * - `planted-credit`: the `tenancy_canary` TP reads bound by a sealed `planted_row_custody`, rewritten only by the Family
 *   BF key-alias mutators (a shared view addressed by a value equal to the row's low-entropy key);
 * - `beside-error`: the `tenancy_canary` TP reads served beside an error member, rewritten only by the Family BD
 *   refusal-prose mutators (a refusal naming the canary under a member the envelope grammar does not list) and the Family
 *   BE anonymous-teaser mutators (a record leaf rendered for display beside an anonymous error);
 * - `field-mask`: the `write_field_mask` TP inputs, rewritten only by the Family X field-mask mutators (its two reads
 *   split by a write; a lossy rendering of `F` in the prober's reads); every other mutator here is untried on them;
 * - `owner-demotion`: the capability-readback TP inputs of the K3 owner-demotion guard, rewritten only by the Family AF
 *   peer nested-shell refusal mutator (a same-tenant peer refused beside the target);
 * - `sql-containment`: the SQL Token-Containment TP rounds, rewritten only by the Family AL client-opener mutators (an
 *   SQL quote of the canary's kind in a client plane off the slot's leaf value);
 * - `multipart-csrf`: the multipart `csrf_bypass` TP inputs, rewritten only by the Family AW framing mutators (an unauth
 *   control whose last part a strict parser never reads);
 * - `role-order`: the inline `intraRbacPin` TP inputs, rewritten only by the Family AX peer mutators (the privileged
 *   persona a wire-equal peer whose own create the strict reading may not credit);
 * - `wire-rbac`: the `wireRbacPins` TP rounds of the AuthZ wire RBAC core, rewritten only by the Family BI binding
 *   mutators (a refusal on a non-canonical spelling; a role write that names no member; a delegating `GET`);
 * - `forced-logout`: the `forced_session_invalidation` TP rounds, rewritten only by the Family BL public-root mutator (a
 *   global expiry behind public data) and the Family BN mutators (the bystander read's anonymous replay denied by a
 *   gate that is not the session: recorded before the bystander's first read, or dropping a gate cookie too);
 * - `credential-redemption`: the `credential_redemption` TP rounds, rewritten only by the Family BO mutators (both secrets
 *   belong to one client the actor numbered itself, cross-referenced or nested in the served tree);
 * - `browser-exec-peer-denied`: the app-frame `browser_exec` TPs whose control is the peer's denial, rewritten only by
 *   the Family AN unread-request mutators (an exchange whose request body the view never reads whole, interposed before
 *   a control re-presenting the peer's rendered token);
 * - `db-frame`: the host DB row brackets, whose planted-row seal a JSON capsule cannot carry (`DB_FRAME_EVALUATORS`
 *   re-seals it).
 * A lane that replayed no mutant checked nothing and throws (the CLI exits 2), unless its judge is deleted (`LANE_JUDGE`).
 */
/** The Family X `write_field_mask` mutator categories the scoped `field-mask` lane replays. */
const FIELD_MASK_CATEGORIES: ReadonlySet<string> = new Set([
  'r305_x_field_mask_one_record_state',
  'r305_x_field_mask_lossy_rendering',
  'r305_x_field_mask_compact_projection',
])

/**
 * The kernel facade method that judges every seed of a lane. The pre-enqueue gate grades a branch's kernel with main's
 * copy of this file, so a branch that deletes the method leaves its lane no confirming seed: nothing is left to confirm a
 * mutant, and the lane is retired, not vacuous. While the method exists an empty lane still throws.
 */
const LANE_JUDGE: ReadonlyMap<string, string> = new Map([
  ['field-mask', 'evaluateIntraTenantRbac'],
  ['owner-demotion', 'evaluateIntraTenantRbac'],
  ['role-order', 'evaluateIntraTenantRbac'],
])

/** The mutator categories the scoped `beside-error` lane replays. */
const BESIDE_ERROR_CATEGORIES: ReadonlySet<string> = new Set([
  'r305_bd_refusal_prose_member',
  'r305_be_anon_record_rendering',
])

/** The mutator categories the scoped `forced-logout` lane replays. */
const FORCED_LOGOUT_CATEGORIES: ReadonlySet<string> = new Set([
  'r305_bl_partial_null_viewer',
  'r305_bn_early_anonymous_denial',
])

export function fuzzScopedSeeds(
  corpus: Pick<
    CorpusSeeds,
    | 'lifecycle'
    | 'jwtForgery'
    | 'projection'
    | 'dbCreate'
    | 'plantedCredit'
    | 'besideError'
    | 'fieldMask'
    | 'ownerDemotion'
    | 'sqlContainment'
    | 'multipartCsrf'
    | 'roleOrder'
    | 'wireRbac'
    | 'clickjacking'
    | 'conservation'
    | 'forcedLogout'
    | 'credentialRedemption'
    | 'browserExecPeerDenied'
  >,
  facade: object = kernel,
): FuzzReport {
  const lanes: readonly ScopedLane[] = [
    {
      lane: 'lifecycle',
      fixtures: corpus.lifecycle,
      mutators: CLEAN_TWIN_MUTATORS.filter(m => m.name === 'revokeEffect401To403'),
      evaluate: evaluateFuzzSubject,
    },
    {
      lane: 'jwt-forgery',
      fixtures: corpus.jwtForgery,
      mutators: CLEAN_TWIN_MUTATORS.filter(
        m => mutatorCategoryOf(m.name) === 'r305_bh_respelled_served_jws',
      ),
      evaluate: evaluateFuzzSubject,
    },
    {
      lane: 'projection',
      fixtures: corpus.projection,
      mutators: CLEAN_TWIN_MUTATORS.filter(
        m => mutatorCategoryOf(m.name) === 'r305_bm_rescaled_prior_sight',
      ),
      evaluate: evaluateFuzzSubject,
    },
    {
      lane: 'db-create',
      fixtures: corpus.dbCreate,
      mutators: CLEAN_TWIN_MUTATORS.filter(
        m => mutatorCategoryOf(m.name) === 'r305_m_db_create_binding',
      ),
      evaluate: evaluateFuzzSubject,
    },
    {
      // Confirming tenancy_canary TP inputs: Family AO (a prober-side hop carrying a value a role read displayed).
      lane: 'tenancy-related-issuer',
      fixtures: corpus.dbCreate,
      mutators: CLEAN_TWIN_MUTATORS.filter(
        m => mutatorCategoryOf(m.name) === 'r305_ao_related_issuer_carrier',
      ),
      evaluate: evaluateFuzzSubject,
    },
    {
      lane: 'planted-credit',
      fixtures: corpus.plantedCredit,
      mutators: CLEAN_TWIN_MUTATORS.filter(
        m => mutatorCategoryOf(m.name) === 'r305_bf_planted_key_alias',
      ),
      evaluate: evaluateFuzzSubject,
    },
    {
      lane: 'beside-error',
      fixtures: corpus.besideError,
      mutators: CLEAN_TWIN_MUTATORS.filter(m =>
        BESIDE_ERROR_CATEGORIES.has(mutatorCategoryOf(m.name)),
      ),
      evaluate: evaluateFuzzSubject,
    },
    {
      lane: 'field-mask',
      fixtures: corpus.fieldMask,
      mutators: CLEAN_TWIN_MUTATORS.filter(m =>
        FIELD_MASK_CATEGORIES.has(mutatorCategoryOf(m.name)),
      ),
      evaluate: evaluateFuzzSubject,
    },
    {
      lane: 'owner-demotion',
      fixtures: corpus.ownerDemotion,
      mutators: CLEAN_TWIN_MUTATORS.filter(
        m => mutatorCategoryOf(m.name) === 'r305_af_gql_nested_shell_peer_refusal',
      ),
      evaluate: evaluateFuzzSubject,
    },
    {
      lane: 'sql-containment',
      fixtures: corpus.sqlContainment,
      mutators: CLEAN_TWIN_MUTATORS.filter(
        m => mutatorCategoryOf(m.name) === 'r305_al_sql_client_opener',
      ),
      evaluate: evaluateFuzzSubject,
    },
    {
      lane: 'multipart-csrf',
      fixtures: corpus.multipartCsrf,
      mutators: CLEAN_TWIN_MUTATORS.filter(
        m => mutatorCategoryOf(m.name) === 'r305_aw_multipart_framing',
      ),
      evaluate: evaluateFuzzSubject,
    },
    {
      lane: 'role-order',
      fixtures: corpus.roleOrder,
      mutators: CLEAN_TWIN_MUTATORS.filter(m =>
        [
          'r305_ax_peer_create_answer',
          'r305_bg_unrecorded_peer_plane',
          'r305_bs_case_sibling_write',
        ].includes(mutatorCategoryOf(m.name)),
      ),
      evaluate: evaluateFuzzSubject,
    },
    {
      lane: 'wire-rbac',
      fixtures: corpus.wireRbac,
      mutators: CLEAN_TWIN_MUTATORS.filter(
        m => mutatorCategoryOf(m.name) === 'r305_bi_wire_rbac_binding',
      ),
      evaluate: evaluateFuzzSubject,
    },
    {
      lane: 'credential-redemption',
      fixtures: corpus.credentialRedemption,
      mutators: CLEAN_TWIN_MUTATORS.filter(
        m => mutatorCategoryOf(m.name) === 'r305_bo_own_client_keys',
      ),
      evaluate: evaluateFuzzSubject,
    },
    {
      lane: 'clickjacking',
      fixtures: corpus.clickjacking,
      mutators: CLEAN_TWIN_MUTATORS.filter(
        m => mutatorCategoryOf(m.name) === 'r305_bk_root_path_bounce',
      ),
      evaluate: evaluateFuzzSubject,
    },
    {
      lane: 'conservation',
      fixtures: corpus.conservation,
      mutators: CLEAN_TWIN_MUTATORS.filter(m =>
        ['r305_bl_transient_400_refusal', 'r305_bl_held_serial_throttle'].includes(
          mutatorCategoryOf(m.name),
        ),
      ),
      evaluate: evaluateFuzzSubject,
    },
    {
      lane: 'forced-logout',
      fixtures: corpus.forcedLogout,
      mutators: CLEAN_TWIN_MUTATORS.filter(m =>
        FORCED_LOGOUT_CATEGORIES.has(mutatorCategoryOf(m.name)),
      ),
      evaluate: evaluateFuzzSubject,
    },
    {
      lane: 'browser-exec-peer-denied',
      fixtures: corpus.browserExecPeerDenied,
      mutators: CLEAN_TWIN_MUTATORS.filter(
        m => mutatorCategoryOf(m.name) === 'r305_an_unread_request_before_control',
      ),
      evaluate: evaluateFuzzSubject,
    },
    {
      lane: 'db-frame',
      fixtures: dbFrameSeeds().map(({ seed, subject }) => ({ fixture: seed, subject })),
      mutators: CLEAN_TWIN_MUTATORS,
      evaluate: s => evaluateEither(s, DB_FRAME_EVALUATORS),
    },
  ]
  return mergeFuzzReports(
    lanes.map(({ lane, fixtures, mutators, evaluate }) => {
      const report = fuzzCleanTwins(fixtures, evaluate, mutators)
      const judge = LANE_JUDGE.get(lane)
      if (fixtures.length === 0 && judge !== undefined && !(judge in facade))
        process.stderr.write(`FUZZ_LANE_RETIRED lane=${lane} judge=${judge}\n`)
      else if (report.appliedCount === 0)
        throw new Error(`VACUOUS ${lane} fuzz lane: ${fixtures.length} seed(s), 0 applied mutants`)
      return report
    }),
  )
}
