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
  type QueryDiffRound,
} from '../../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import type { AlgebraicEvalRound } from '../../src/server/kernel/causal/adapters/algebraic-eval-adapter.ts'
import { createKernel } from '../../src/server/kernel/index.ts'
import {
  evaluateBrowserClickjacking,
  type BrowserClickjackingInput,
} from '../../src/server/kernel/oracles/browser-clickjacking.ts'
import {
  evaluateBrowserCsrf,
  type BrowserCsrfInput,
} from '../../src/server/kernel/oracles/browser-csrf.ts'
import {
  evaluateBrowserCswsh,
  type BrowserCswshInput,
} from '../../src/server/kernel/oracles/browser-cswsh.ts'
import {
  evaluateProtocolStateOracle,
  type ProtocolStateOracleRequest,
} from '../../src/server/kernel/oracles/protocol-state.ts'
import type { SelfRoleGrantInput } from '../../src/server/kernel/oracles/self-role-grant.ts'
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
import { judgeEvalRound } from './clean-twin-corpus-eval-round-seeds.mts'
import { judgeCryptoScopeRound } from './clean-twin-corpus-crypto-scope-seeds.mts'
import { judgeEnrollmentRound } from './clean-twin-corpus-enrollment-seeds.mts'
import { ENROLLMENT_ORACLE } from './clean-twin-mutators-enrollment.mts'
import { judgeWireRbacRound } from './clean-twin-corpus-wire-rbac-seeds.mts'
import {
  WIRE_RBAC_CORE_ORACLE,
  type WireRbacRound,
} from './clean-twin-mutators-r305-bi-wire-rbac-binding.mts'
import {
  CRYPTO_SCOPE_ORACLE,
  type CryptoScopeRound,
} from './clean-twin-mutators-r305-cq-same-resource-forwarded-link-a531203f3fa8.mts'
import { judgeSelfGrantRound } from './clean-twin-corpus-self-grant-seeds.mts'
import { judgeXffRound } from './clean-twin-corpus-xff-seeds.mts'
import { XFF_ORACLE } from './clean-twin-mutators-r305-eb-xff-trusted-tail.mts'
import { SELF_ROLE_GRANT_ORACLE } from './clean-twin-mutators-r305-k2-self-grant.mts'
import { SQL_CANARY_ORACLE } from './clean-twin-mutators-sql-canary.mts'
import { ALGEBRAIC_EVAL_ORACLE } from './clean-twin-mutators-r305-bu-malformed-twin-location.mts'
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
  type NoiseObserver,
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
      return kernel.evaluateAnonymousPrivateRead(subject.input as TenancyCanaryInput)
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
    case 'authority_twin_mass_assign': {
      type Req = Extract<ProtocolStateOracleRequest, { oracle: 'authority_twin_mass_assign' }>
      const input = subject.input as Req['input']
      const v = evaluateProtocolStateOracle({ oracle: 'authority_twin_mass_assign', input })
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
    case 'browser_csrf': {
      const v = evaluateBrowserCsrf(subject.input as BrowserCsrfInput)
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
    case 'sql_containment':
    case SQL_CANARY_ORACLE: {
      const v = settleQueryDifferentialRound(subject.input as QueryDiffRound)
      return { confirmed: v.confirmed, rejectedBy: v.confirmed ? null : v.reasonCode }
    }
    case 'signed_url_mint': {
      const input = subject.input as Parameters<typeof assessSignedUrlMintDifferential>[0]
      const v = assessSignedUrlMintDifferential(input)
      return { confirmed: v.confirmed, rejectedBy: v.rejectedBy }
    }
    case ENROLLMENT_ORACLE:
      return judgeEnrollmentRound(subject.input)
    case ALGEBRAIC_EVAL_ORACLE:
      return judgeEvalRound(subject.input as AlgebraicEvalRound)
    case WIRE_RBAC_CORE_ORACLE:
      return judgeWireRbacRound(subject.input as WireRbacRound)
    case SELF_ROLE_GRANT_ORACLE:
      return judgeSelfGrantRound(subject.input as SelfRoleGrantInput)
    case XFF_ORACLE:
      return judgeXffRound(subject.input as Parameters<typeof judgeXffRound>[0])
    case CRYPTO_SCOPE_ORACLE:
      return judgeCryptoScopeRound(subject.input as CryptoScopeRound)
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
 * The benign-noise lane over `pins` on `pool`, one job per proof family (each family is its own draw). Under a
 * `with_persisted` observer a pin already known to drift when stored has no joint verdict to preserve: the persisted lane
 * reports it.
 */
export async function runNoiseShards(
  pool: CleanTwinPool,
  pins: readonly CorpusPin[],
  opts: {
    readonly seed: number
    readonly exhaustive: boolean
    readonly observer: NoiseObserver
  },
): Promise<NoiseLane> {
  const families = Map.groupBy(
    pins.filter(p => opts.observer === 'in_memory' || !KNOWN_PERSISTED_DRIFT.has(p.fixture)),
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
 * - `mixed-op-race`: the `mixed_op_race` TP capsules, rewritten only by the Family CN target-order mutators (the race's
 *   slots name different objects of one route, and no twin runs them in the other order);
 * - `projection`: the canary-less `projection_differential` TP capsules, rewritten only by the Family BM prior-sight
 *   mutators (the viewer already served the same amounts in a smaller unit);
 * - `anonymous-read`: the anonymous private read TPs (CWE-306), rewritten by every mutator but the ones that open the object
 *   to an anonymous control beside a named prober ({@link ANONYMOUS_READ_OUT_OF_SCOPE}: here that IS the claim);
 * - `sql-containment`: the SQL Token-Containment TP rounds, rewritten only by the Family AL client-opener mutators (an
 *   SQL quote of the canary's kind in a client plane off the slot's leaf value);
 * - `sql-canary`: the out-of-scope SQL canary TP rounds, rewritten only by the SQL canary family (a bound parameter, a table
 *   exporter, a SQL console, a tool that needs no quote);
 * - `multipart-csrf`: the multipart `csrf_bypass` TP inputs, rewritten only by the Family AW framing mutators (an unauth
 *   control whose last part a strict parser never reads) and the Family CR replay mutators (a lost canary behind a write
 *   an idempotency store answered);
 * - `wire-rbac`: the `wireRbacPins` TP rounds of the AuthZ wire RBAC core, rewritten only by the Family BI binding
 *   mutators (a refusal on a non-canonical spelling);
 * - `self-grant`: the value-reversal `self_role_grant` TP rounds, rewritten only by the Family K2 mutators (a redirected
 *   form write that granted nothing, or a round that no longer shows it did);
 * - `xff-fixed-tail`: the fixed-tail `xff_ratelimit_bypass` TP rounds, rewritten only by the Family EB mutators (a trailing
 *   hop a safe app skips as private, or one written in two spellings);
 * - `crypto-scope`: the `cryptographic_scope_replay` TP cases, rewritten only by the Family CQ mutators (the source only
 *   opens the replayed object by the link it already holds);
 * - `eval-round`: the `algebraic_eval` TP rounds that credit a `Location`, rewritten only by the Family BU mutators (a
 *   malformed twin whose own redirect names the product);
 * - `forced-logout`: the `forced_session_invalidation` TP rounds, rewritten only by the Family BL public-root mutator (a
 *   global expiry behind public data) and the Family BN mutators (the bystander read's anonymous replay denied by a
 *   gate that is not the session: recorded before the bystander's first read, or dropping a gate cookie too);
 * - `credential-redemption`: the `credential_redemption` TP rounds, rewritten only by the Family BO mutators (both secrets
 *   belong to one client the actor numbered itself, cross-referenced or nested in the served tree);
 * - `cross-account-enrollment`: the `crossAccountEnrollmentPins` TP rounds, rewritten only by the enrollment family (an
 *   existing persona, an owner secret or consent, a control that also gets in, another account's session);
 * - `db-frame`: the host DB row brackets, whose planted-row seal a JSON capsule cannot carry (`DB_FRAME_EVALUATORS`
 *   re-seals it).
 * A lane that replayed no mutant checked nothing and throws (the CLI exits 2), unless its judge is deleted (`LANE_JUDGE`).
 */
/**
 * The kernel facade method that judges every seed of a lane. The pre-enqueue gate grades a branch's kernel with main's
 * copy of this file, so a branch that deletes the method leaves its lane no confirming seed: nothing is left to confirm a
 * mutant, and the lane is retired, not vacuous. While the method exists an empty lane still throws.
 */
const LANE_JUDGE: ReadonlyMap<string, string> = new Map([
  ['anonymous-read', 'evaluateAnonymousPrivateRead'],
])

/**
 * Mutators that make a twin clean by serving the object to an anonymous control. An anonymous private read claims exactly
 * that, so its mutant is the same true positive, not a clean twin.
 */
const ANONYMOUS_READ_OUT_OF_SCOPE: ReadonlySet<string> = new Set([
  'serveAnonymousReplayOfProbe',
  'renderRecordBesideAnonError',
])
/**
 * Known gap, older than this lane: `assessUnauthPrivateWitness` credits a named tenant's `401` like its `403` / `404`, so
 * a peer session that merely lapsed still reads as a denial of the object.
 */
const PEER_401_GAP = 'swapPeerControlTo401'

/** The mutator categories the scoped `forced-logout` lane replays. */
const FORCED_LOGOUT_CATEGORIES: ReadonlySet<string> = new Set([
  'r305_bl_partial_null_viewer',
  'r305_bn_early_anonymous_denial',
  'r305_cg_wrapped_failure_slot',
  'r305_cy_renewed_credential_header',
])

export function fuzzScopedSeeds(
  corpus: Pick<
    CorpusSeeds,
    | 'lifecycle'
    | 'jwtForgery'
    | 'mixedOpRace'
    | 'projection'
    | 'anonymousRead'
    | 'sqlContainment'
    | 'sqlCanary'
    | 'multipartCsrf'
    | 'wireRbac'
    | 'selfGrant'
    | 'xffFixedTail'
    | 'cryptoScope'
    | 'evalRound'
    | 'clickjacking'
    | 'browserCsrf'
    | 'conservation'
    | 'forcedLogout'
    | 'credentialRedemption'
    | 'enrollment'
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
      lane: 'mixed-op-race',
      fixtures: corpus.mixedOpRace,
      mutators: CLEAN_TWIN_MUTATORS.filter(
        m => mutatorCategoryOf(m.name) === 'r305_cn_one_way_target_order',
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
      lane: 'anonymous-read',
      fixtures: corpus.anonymousRead,
      mutators: CLEAN_TWIN_MUTATORS.filter(
        m => !ANONYMOUS_READ_OUT_OF_SCOPE.has(m.name) && m.name !== PEER_401_GAP,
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
      lane: 'sql-canary',
      fixtures: corpus.sqlCanary,
      mutators: CLEAN_TWIN_MUTATORS.filter(
        m => mutatorCategoryOf(m.name) === 'r305_sql_canary_boundary',
      ),
      evaluate: evaluateFuzzSubject,
    },
    {
      lane: 'multipart-csrf',
      fixtures: corpus.multipartCsrf,
      mutators: CLEAN_TWIN_MUTATORS.filter(m =>
        ['r305_aw_multipart_framing', 'r305_cr_idempotent_replay_restore'].includes(
          mutatorCategoryOf(m.name),
        ),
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
      lane: 'self-grant',
      fixtures: corpus.selfGrant,
      mutators: CLEAN_TWIN_MUTATORS.filter(
        m => mutatorCategoryOf(m.name) === 'r305_k2_self_grant_prg',
      ),
      evaluate: evaluateFuzzSubject,
    },
    {
      lane: 'xff-fixed-tail',
      fixtures: corpus.xffFixedTail,
      mutators: CLEAN_TWIN_MUTATORS.filter(
        m => mutatorCategoryOf(m.name) === 'r305_eb_xff_trusted_tail',
      ),
      evaluate: evaluateFuzzSubject,
    },
    {
      lane: 'crypto-scope',
      fixtures: corpus.cryptoScope,
      mutators: CLEAN_TWIN_MUTATORS.filter(
        m => mutatorCategoryOf(m.name) === 'r305_cq_same_resource_link',
      ),
      evaluate: evaluateFuzzSubject,
    },
    {
      lane: 'eval-round',
      fixtures: corpus.evalRound,
      mutators: CLEAN_TWIN_MUTATORS.filter(
        m => mutatorCategoryOf(m.name) === 'r305_bu_malformed_twin_location',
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
      lane: 'cross-account-enrollment',
      fixtures: corpus.enrollment,
      mutators: CLEAN_TWIN_MUTATORS.filter(
        m => mutatorCategoryOf(m.name) === 'r305_cross_account_enrollment',
      ),
      evaluate: evaluateFuzzSubject,
    },
    {
      lane: 'clickjacking',
      fixtures: corpus.clickjacking,
      mutators: CLEAN_TWIN_MUTATORS.filter(m =>
        ['r305_bk_root_path_bounce', 'r305_dt_clickjacking_twin_pre_state'].includes(
          mutatorCategoryOf(m.name),
        ),
      ),
      evaluate: evaluateFuzzSubject,
    },
    {
      lane: 'browser-csrf',
      fixtures: corpus.browserCsrf,
      mutators: CLEAN_TWIN_MUTATORS.filter(
        m => mutatorCategoryOf(m.name) === 'r305_ea_csrf_unanswered_twin',
      ),
      evaluate: evaluateFuzzSubject,
    },
    {
      lane: 'conservation',
      fixtures: corpus.conservation,
      mutators: CLEAN_TWIN_MUTATORS.filter(m =>
        [
          'r305_bl_transient_400_refusal',
          'r305_bl_held_serial_throttle',
          'r305_bv_own_object_twins',
        ].includes(mutatorCategoryOf(m.name)),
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
