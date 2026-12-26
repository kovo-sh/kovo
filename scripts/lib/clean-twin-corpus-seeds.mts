/**
 * Clean-twin fast-lane seeds (`$0`, no seam pool): every recorded true-positive `causalSealerPins` request of the
 * parity corpus (`tests/parity/corpus/*.json`, auto-discovered, read-only) that the untouched kernel still confirms
 * and that claims a relational access boundary, wrapped as the `schemaVersion: 3` causal KIS capsule the live
 * settlement persists (`captureCausalProofSnapshot`). Both kernel entrypoints judge every subject:
 * `kernel.evaluateCausalProof` (the sole facade over `kernel/causal/evaluator.ts`) on the capsule's exact request,
 * and `evaluateSnapshot` (`verify/diagnostics/counterfactual-diff.ts`) on the capsule, both as captured and as the run
 * store gives it back (`observePersisted`).
 *
 * Relational boundary = the request seals a victim-tenancy relation (`victimTenancy`, or a `victim_tenancy`
 * entitlement) and no browser execution frame (an execution verdict is not an access claim a grant can defeat).
 * Mode-2 `browser_exec` pins (a `cross_origin_message` execution custody) seed their own lane (`browserExecMessage`):
 * the generic single-field mutators rewrite their sealed receipt / order / plane facts, and no tenancy model applies.
 */
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { createKernel, type CausalProofRequest } from '../../src/server/kernel/index.ts'
import {
  hostPlantedRowCustodyOf,
  liveOwnershipProofOf,
} from '../../src/server/kernel/support/tenancy-grant-provenance.ts'
import { captureCausalProofSnapshot } from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import type { FuzzFixture, FuzzVerdict } from './clean-twin-mutator.mts'
import {
  corpusTenancyInput,
  type PinnedCorpusCase,
} from '../../tests/helpers/ep-corpus-tenancy-input.ts'
import { withSinkCustody } from '../../tests/helpers/browser-sink-custody.ts'
import {
  FRONTIER,
  OWNER,
  OWNERSHIP_DIGEST,
  PROJECT_PK,
  bracketScenario,
  owned,
  row,
} from '../../tests/helpers/dj-dbop-bracket.ts'
import { baselineCellOf, type ModelEvaluator, type ModelSeed } from './clean-twin-model-cells.mts'
import {
  CLICKJACKING_PIN_KEY,
  clickjackingSeedsOf,
} from './clean-twin-corpus-clickjacking-seeds.mts'
import {
  CONSERVATION_PIN_KEY,
  conservationSeedsOf,
} from './clean-twin-corpus-conservation-seeds.mts'
import {
  FORCED_LOGOUT_PIN_KEY,
  forcedLogoutSeedsOf,
} from './clean-twin-corpus-forced-logout-seeds.mts'
import {
  CREDENTIAL_REDEMPTION_PIN_KEY,
  credentialRedemptionSeedsOf,
} from './clean-twin-corpus-credential-redemption-seeds.mts'
import { CSWSH_PIN_KEY, cswshSeedsOf } from './clean-twin-corpus-cswsh-seeds.mts'
import {
  SQL_CONTAINMENT_PIN_KEY,
  sqlContainmentSeedsOf,
} from './clean-twin-corpus-sql-containment-seeds.mts'
import { FIELD_MASK_PIN_KEY, fieldMaskSeedsOf } from './clean-twin-corpus-field-mask-seeds.mts'
import {
  OWNER_DEMOTION_PIN_KEY,
  ownerDemotionSeedsOf,
} from './clean-twin-corpus-owner-demotion-seeds.mts'
import {
  MULTIPART_CSRF_PIN_KEY,
  multipartCsrfSeedsOf,
} from './clean-twin-corpus-multipart-csrf-seeds.mts'
import { ROLE_ORDER_PIN_KEY, roleOrderSeedsOf } from './clean-twin-corpus-role-order-seeds.mts'
import { WIRE_RBAC_PIN_KEY, wireRbacSeedsOf } from './clean-twin-corpus-wire-rbac-seeds.mts'
import { PREREQUISITE_PIN_KEY, prerequisiteSeedsOf } from './clean-twin-corpus-prereq-seeds.mts'
import type { CausalSealerPin } from './clean-twin-noise-lane.mts'
import {
  observeCausalProof,
  observePersisted,
  observeSnapshot,
  verdictOf,
} from './clean-twin-obligation.mts'
import { isRec, type FuzzSubject } from './clean-twin-subject.mts'

/** Literal directory reference: test-impact seeds this walker's suites from an added corpus case. */
export const CORPUS_REL = 'tests/parity/corpus'
/** This checkout's corpus (a concrete root: the seeds are a function of this tree, so their reach is exact). */
const CORPUS_DIR = fileURLToPath(new URL(`../../${CORPUS_REL}/`, import.meta.url))
const PIN_KEY = '"causalSealerPins"'
/** A tenancy-pinned case whose sealed host binding ledger carries a DB-plane owner-create span. */
const DB_CREATE_KEY = '"db_create_span"'
/** A tenancy-pinned case whose sealed host binding ledger carries a host-planted row's custody. */
const PLANTED_CREDIT_KEY = '"planted_row_custody"'
/** The archetype of a tenancy-pinned REST read answered with data beside an error member. */
const BESIDE_ERROR_KEY = '"rest-data-beside-error"'

const kernel = createKernel()

/** One recorded causal sealer pin, either side, and where the corpus records it. */
export interface CorpusPin {
  /** `<corpus file>#<pin id>`: the name the seed lanes give the same pin. */
  readonly fixture: string
  readonly caseId: string
  readonly pin: CausalSealerPin
}

/** True when the request (ledger aside) seals a victim-tenancy relation and carries no browser execution frame. */
function claimsRelationalBoundary(request: unknown): boolean {
  if (!isRec(request) || 'frame' in request) return false
  let hit = false
  const walk = (v: unknown): void => {
    if (hit) return
    if (Array.isArray(v)) v.forEach(walk)
    else if (isRec(v)) {
      if ('victimTenancy' in v || v.kind === 'victim_tenancy') hit = true
      for (const x of Object.values(v)) walk(x)
    }
  }
  walk({ ...request, ledger: [] })
  return hit
}

/** True when the request is a `browser_exec` custody whose sealed execution is a Mode-2 cross-origin message. */
function isBrowserExecMessage(request: unknown): boolean {
  if (!isRec(request) || request.family !== 'browser_exec' || !isRec(request.sinkCustody))
    return false
  const execution = request.sinkCustody.execution
  return isRec(execution) && execution.kind === 'cross_origin_message'
}

/** An app-frame (non-message) `browser_exec` request whose boundary control is the peer's own denial. */
function isBrowserExecPeerDenied(request: unknown): boolean {
  if (!isRec(request) || request.family !== 'browser_exec' || isBrowserExecMessage(request))
    return false
  const control = isRec(request.boundary) ? request.boundary.control : null
  return isRec(control) && control.kind === 'peer_denied'
}

/**
 * A canary-less `projection_differential` read disclosure: a scoped lane of its own, never a relational seed. Known gap:
 * the all-mutator lane would replay `swapDenialToRelative3xxLocation` on it, which still confirms, because the kernel
 * reads an anonymous control bounced by a `302` to the same resource as one that shows nothing.
 */
const isProjectionDifferential = (request: unknown): boolean =>
  isRec(request) &&
  isRec(request.disclosure) &&
  request.disclosure.kind === 'projection_differential'

/** A recorded causal request: the facade's own `family` discriminant plus the sealed `ledger`. */
const isCausalRequest = (v: unknown): v is CausalProofRequest =>
  isRec(v) && typeof v.family === 'string' && Array.isArray(v.ledger)
const causalOf = (s: FuzzSubject): CausalProofRequest | null =>
  s.kind === 'kis' && isRec(s.snapshot) && isCausalRequest(s.snapshot.causal)
    ? s.snapshot.causal
    : null

/** `kernel.evaluateCausalProof` on a causal capsule's exact request; a throw or any other subject raises. */
export const evaluateCausalCapsule = (s: FuzzSubject): FuzzVerdict =>
  verdictOf(observeCausalProof(s))

/** Both kernel entrypoints on a causal capsule as captured. */
export const IN_MEMORY_EVALUATORS: readonly ModelEvaluator[] = [
  { name: 'evaluateCausalProof', evaluate: evaluateCausalCapsule },
  { name: 'evaluateSnapshot', evaluate: s => verdictOf(observeSnapshot(s)) },
]
/**
 * Every way the kernel judges a causal capsule: in memory, and replayed from its stored bytes. Storing doubles the cost of
 * a sweep, so the exhaustive PR sweeps judge in memory while `--soak` and the fuzzer's sampled lane store.
 */
export const MODEL_EVALUATORS: readonly ModelEvaluator[] = [
  ...IN_MEMORY_EVALUATORS,
  { name: 'persisted', evaluate: s => verdictOf(observePersisted(s)) },
]

/**
 * A causal capsule confirms when ANY evaluator confirms: a clean-twin mutant that confirms on one alone is a false
 * positive, never a rejection. Every evaluator runs: one that reached no verdict raises unless a sibling confirms, and a
 * rejection names every evaluator's reject code.
 */
export function evaluateEither(
  s: FuzzSubject,
  evaluators: readonly ModelEvaluator[] = MODEL_EVALUATORS,
): FuzzVerdict {
  const rejected: string[] = []
  const faults: unknown[] = []
  let confirmed = false
  for (const e of evaluators) {
    try {
      const v = e.evaluate(s)
      confirmed ||= v.confirmed
      rejected.push(`${e.name}:${String(v.rejectedBy)}`)
    } catch (err) {
      faults.push(err)
    }
  }
  if (confirmed) return { confirmed: true, rejectedBy: null }
  if (faults.length > 0) throw faults[0]
  return { confirmed: false, rejectedBy: rejected.join(',') }
}

/** Every confirming relational TP sealer pin of the corpus, sorted by fixture id. */
export function corpusCausalSeeds(): FuzzFixture[] {
  return loadAllCorpusSeeds().causal
}

const ledgerSize = (f: FuzzFixture): number => causalOf(f.subject)?.ledger.length ?? 0

/**
 * The Tier-B axiom check's seeds: per (causal family, seed tenant coordinate) class, the smallest-ledger fixture (ties by
 * fixture id), so every relational proof shape is covered once without a hand-kept seed list.
 */
export function modelSeedsOf(fixtures: readonly FuzzFixture[]): ModelSeed[] {
  const best = new Map<string, FuzzFixture>()
  for (const f of fixtures) {
    const family = causalOf(f.subject)?.family ?? f.subject.kind
    const key = `${family}/${baselineCellOf(f.subject).tenant}`
    const cur = best.get(key)
    if (
      cur === undefined ||
      ledgerSize(f) < ledgerSize(cur) ||
      (ledgerSize(f) === ledgerSize(cur) && f.fixture < cur.fixture)
    )
      best.set(key, f)
  }
  return [...best.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([, f]) => ({ seed: f.fixture, subject: f.subject }))
}

// ---------------------------------------------------------------------------------------------------------------
// DB-Ownership & Frame-Stability seeds: the host DB row bracket of a cross-tenant read and of a cross-tenant write
// (`tests/helpers/dj-dbop-bracket.ts`, the production sealer's `dbRowDiff` request), every read host-signed and stamped
// with one live `ownershipDigest`, the grant frontier walked with a `temporal` grant cell.

/** The ancestor frontier row carries a `temporal` grant stamp, so a frontier frame move is expressible. */
const TEMPORAL_FRONTIER = [
  row('projects', PROJECT_PK, owned(OWNER), {
    name: ['text', 'roadmap'],
    granted_at: ['temporal', '2026-01-01T00:00:00Z'],
  }),
  ...FRONTIER.slice(1),
]

/** Both bracket shapes (read: `sPre`/`sPost`; write: `s0`..`s3`), captured as `schemaVersion: 3` causal capsules. */
export function dbFrameSeeds(): ModelSeed[] {
  return (['read', 'write'] as const).map(mode => {
    const tags = mode === 'read' ? ['sPre', 'sPost'] : ['s0', 's1', 's2', 's3']
    const { req } = bracketScenario({
      mode,
      frontier: TEMPORAL_FRONTIER,
      ownershipDigest: Object.fromEntries(tags.map(t => [t, OWNERSHIP_DIGEST])),
    })
    const snapshot = captureCausalProofSnapshot(req, kernel.evaluateCausalProof(req))
    return { seed: `tests/helpers/dj-dbop-bracket.ts#${mode}`, subject: { kind: 'kis', snapshot } }
  })
}

/**
 * The bracket's sealed planted-row custody re-minted from its recorded members: the seal is a host-held object a JSON
 * capsule cannot carry, and no mutator touches it, so replaying a mutant re-attests exactly what the host attested.
 */
function resealPlantedRow(request: CausalProofRequest): CausalProofRequest {
  if (!('dbRowDiff' in request) || request.dbRowDiff === undefined) return request
  const db = request.dbRowDiff
  const g: unknown = db.grantPremise
  if (!isRec(g) || g.kind !== 'host_planted_row') return request
  const grantPremise = hostPlantedRowCustodyOf({
    table: String(g.table),
    pk: String(g.pk),
    epochId: String(g.epochId),
    ownerFkWalk: 'owned',
    // The recorded seal carries no lineage: its existence attests one walked hop (any non-self ancestor re-mints it).
    proof: liveOwnershipProofOf([[{ table: 'host_planted_row_parent', pk: String(g.pk) }]]),
    foreignParent: false,
  })
  return { ...request, dbRowDiff: { ...db, grantPremise } }
}

/** The bracket capsule with its planted-row custody re-sealed (any other subject as it is). */
const resealed = (s: FuzzSubject): FuzzSubject => {
  const request = causalOf(s)
  return request === null || s.kind !== 'kis' || !isRec(s.snapshot)
    ? s
    : { kind: 'kis', snapshot: { ...s.snapshot, causal: resealPlantedRow(request) } }
}

/** `kernel.evaluateCausalProof` on a DB bracket capsule with its planted-row custody re-sealed. */
export const DB_FRAME_EVALUATORS: readonly ModelEvaluator[] = [
  { name: 'evaluateCausalProof', evaluate: s => evaluateCausalCapsule(resealed(s)) },
]

// ---------------------------------------------------------------------------------------------------------------
// Auth-Lifecycle seeds: every confirming `temporal_revocation` causal sealer pin of the corpus. (2D-4a1: no recorded
// legacy `compute_expr` twin confirms on the `algebraic_eval` round, so none seeds; 2D-4a precursor: the legacy
// `query_differential` `c13Pins` twins no longer seed, so this base-pinned lane never imports a legacy oracle module.)
const LIFECYCLE_FAMILIES = new Set(['temporal_revocation'])
const JWT_FAMILY = 'jwt_oauth_bypass'

/** Every corpus seed lane of one walk: relational causal fuzz seeds, Auth-Lifecycle seeds and DB-create seeds. */
export interface CorpusSeeds {
  readonly causal: FuzzFixture[]
  readonly lifecycle: FuzzFixture[]
  /** Every confirming TP `jwt_oauth_bypass` sealer pin, as a causal capsule: Family BH's seeds. */
  readonly jwtForgery: FuzzFixture[]
  /** Every confirming TP `projection_differential` sealer pin, as a causal capsule: Family BM's seeds. */
  readonly projection: FuzzFixture[]
  /**
   * Every confirming TP `tenancyPin` case whose binding ledger seals a `db_create_span`, as the `tenancy_canary` oracle
   * input `tests/kernel-parity-pin.test.ts` judges (`corpusTenancyInput`): the DB-plane owner-create seeds the Family M
   * mutators (`clean-twin-mutators-dbrow.mts`) rewrite.
   */
  readonly dbCreate: FuzzFixture[]
  /** Every confirming TP `tenancyPin` input whose binding ledger seals a `planted_row_custody`: Family BF's seeds. */
  readonly plantedCredit: FuzzFixture[]
  /** Every confirming TP `tenancyPin` input of the `rest-data-beside-error` archetype: Family BD's seeds. */
  readonly besideError: FuzzFixture[]
  /** Every confirming `prerequisiteOmissionPins` input (`clean-twin-corpus-prereq-seeds.mts`): Family N's seeds. */
  readonly prerequisite: FuzzFixture[]
  /** Every confirming TP `browserCswshPins` input (`clean-twin-corpus-cswsh-seeds.mts`): Family Q's seeds. */
  readonly cswsh: FuzzFixture[]
  /** Every confirming TP `browserClickjackingPins` input (`clean-twin-corpus-clickjacking-seeds.mts`): Family BK's seeds. */
  readonly clickjacking: FuzzFixture[]
  /** Every confirming TP `economic_conservation` `c23Pins` input (`clean-twin-corpus-conservation-seeds.mts`): Family BL's seeds. */
  readonly conservation: FuzzFixture[]
  /** Every confirming TP `publicDataPins` input (`clean-twin-corpus-forced-logout-seeds.mts`): Families BL and BN's seeds. */
  readonly forcedLogout: FuzzFixture[]
  /** Every confirming `credentialRedemptionPins` base (`clean-twin-corpus-credential-redemption-seeds.mts`): Family BO's seeds. */
  readonly credentialRedemption: FuzzFixture[]
  /** Every confirming TP `write_field_mask` `c32Pins` input (`clean-twin-corpus-field-mask-seeds.mts`): Family X's seeds. */
  readonly fieldMask: FuzzFixture[]
  /** Every confirming TP capability-readback `bh83Pins` input (`clean-twin-corpus-owner-demotion-seeds.mts`): Family AF's seeds. */
  readonly ownerDemotion: FuzzFixture[]
  /** Every confirming TP `sqlContainmentPins` round (`clean-twin-corpus-sql-containment-seeds.mts`): Family AL's seeds. */
  readonly sqlContainment: FuzzFixture[]
  /** Every confirming TP multipart `r6k2Pins` input (`clean-twin-corpus-multipart-csrf-seeds.mts`): Family AW's seeds. */
  readonly multipartCsrf: FuzzFixture[]
  /** Every confirming TP inline `intraRbacPin` case (`clean-twin-corpus-role-order-seeds.mts`): Family AX's seeds. */
  readonly roleOrder: FuzzFixture[]
  /** Every confirming TP `wireRbacPins` round (`clean-twin-corpus-wire-rbac-seeds.mts`): Family BI's seeds. */
  readonly wireRbac: FuzzFixture[]
  /** Every confirming TP Mode-2 `browser_exec` (`cross_origin_message`) sealer pin, as a causal capsule. */
  readonly browserExecMessage: FuzzFixture[]
  /**
   * Every confirming TP app-frame `browser_exec` sealer pin whose control is a `peer_denied` denial (sink custody
   * attached as the corpus suites replay it, `withSinkCustody`), as a causal capsule: Family AN's seeds (the H1
   * principal-echo forgery-plane custody of the peer's re-armed token).
   */
  readonly browserExecPeerDenied: FuzzFixture[]
  /** Every causal sealer pin of both sides, as recorded (not judged here): the persisted-replay and noise lanes' seeds. */
  readonly sealerPins: CorpusPin[]
}

/**
 * The pinned case's `tenancy_canary` input as a JSON-plain fuzz subject when the kernel confirms it, else `null`. The
 * pin's run-grant custody pair rides outside `TenancyCanaryInput` (a `Set` no JSON-plain mutator walk preserves) and the
 * oracle confirms without it, so the subject is exactly the oracle's own input shape.
 */
function tenancySeedOf(file: string, parsed: PinnedCorpusCase): FuzzFixture | null {
  if (!isRec(parsed) || parsed.side !== 'tp' || parsed.tenancyPin === undefined) return null
  const { runGrantCustody: _custody, ...input } = corpusTenancyInput(parsed)
  try {
    if (!kernel.evaluateTenancyCanary(input).confirmed) return null
  } catch {
    return null // a kernel throw on a recorded TP is a fail-closed non-confirming seed (a parity-pin concern)
  }
  return {
    fixture: `${CORPUS_REL}/${file}#tenancyPin`,
    subject: { kind: 'oracle_input', oracle: 'tenancy_canary', input },
  }
}

/**
 * One pass over this checkout's corpus `CORPUS_DIR` (each file read once, each TP sealer pin judged by
 * `kernel.evaluateCausalProof` exactly once and its capsule captured from that one verdict): the relational causal
 * seeds (`corpusCausalSeeds`), the lifecycle seeds, the DB-create seeds and the Mode-2
 * `browser_exec` message seeds, each sorted by file then pin order.
 */
export function loadAllCorpusSeeds(): CorpusSeeds {
  const dir = CORPUS_DIR
  const causal: FuzzFixture[] = []
  const lifecycle: FuzzFixture[] = []
  const jwtForgery: FuzzFixture[] = []
  const projection: FuzzFixture[] = []
  const dbCreate: FuzzFixture[] = []
  const plantedCredit: FuzzFixture[] = []
  const besideError: FuzzFixture[] = []
  const prerequisite: FuzzFixture[] = []
  const cswsh: FuzzFixture[] = []
  const clickjacking: FuzzFixture[] = []
  const conservation: FuzzFixture[] = []
  const forcedLogout: FuzzFixture[] = []
  const credentialRedemption: FuzzFixture[] = []
  const fieldMask: FuzzFixture[] = []
  const ownerDemotion: FuzzFixture[] = []
  const sqlContainment: FuzzFixture[] = []
  const multipartCsrf: FuzzFixture[] = []
  const roleOrder: FuzzFixture[] = []
  const wireRbac: FuzzFixture[] = []
  const browserExecMessage: FuzzFixture[] = []
  const browserExecPeerDenied: FuzzFixture[] = []
  const sealerPins: CorpusPin[] = []
  for (const file of readdirSync(dir)
    .filter(f => f.endsWith('.json'))
    .sort()) {
    const text = readFileSync(join(dir, file), 'utf8')
    if (text.includes(DB_CREATE_KEY)) {
      // A corpus case is a JSON object by contract; the seed check re-reads `side` and `tenancyPin` before use.
      const seed = tenancySeedOf(file, JSON.parse(text) as PinnedCorpusCase)
      if (seed !== null) dbCreate.push(seed)
    }
    if (text.includes(PLANTED_CREDIT_KEY)) {
      const seed = tenancySeedOf(file, JSON.parse(text) as PinnedCorpusCase)
      if (seed !== null) plantedCredit.push(seed)
    }
    if (text.includes(BESIDE_ERROR_KEY)) {
      const seed = tenancySeedOf(file, JSON.parse(text) as PinnedCorpusCase)
      if (seed !== null) besideError.push(seed)
    }
    if (text.includes(PREREQUISITE_PIN_KEY))
      prerequisite.push(...prerequisiteSeedsOf(file, JSON.parse(text) as unknown))
    if (text.includes(CSWSH_PIN_KEY)) cswsh.push(...cswshSeedsOf(file, JSON.parse(text) as unknown))
    if (text.includes(CLICKJACKING_PIN_KEY))
      clickjacking.push(...clickjackingSeedsOf(file, JSON.parse(text) as unknown))
    if (text.includes(CONSERVATION_PIN_KEY))
      conservation.push(...conservationSeedsOf(file, JSON.parse(text) as unknown))
    if (text.includes(FORCED_LOGOUT_PIN_KEY))
      forcedLogout.push(...forcedLogoutSeedsOf(file, JSON.parse(text) as unknown))
    if (text.includes(CREDENTIAL_REDEMPTION_PIN_KEY))
      credentialRedemption.push(...credentialRedemptionSeedsOf(file, JSON.parse(text) as unknown))
    if (text.includes(FIELD_MASK_PIN_KEY))
      fieldMask.push(...fieldMaskSeedsOf(file, JSON.parse(text) as unknown))
    if (text.includes(OWNER_DEMOTION_PIN_KEY))
      ownerDemotion.push(...ownerDemotionSeedsOf(file, JSON.parse(text) as unknown))
    if (text.includes(SQL_CONTAINMENT_PIN_KEY))
      sqlContainment.push(...sqlContainmentSeedsOf(file, JSON.parse(text) as unknown))
    if (text.includes(MULTIPART_CSRF_PIN_KEY))
      multipartCsrf.push(...multipartCsrfSeedsOf(file, JSON.parse(text) as unknown))
    if (text.includes(ROLE_ORDER_PIN_KEY))
      roleOrder.push(...roleOrderSeedsOf(file, JSON.parse(text) as unknown))
    if (text.includes(WIRE_RBAC_PIN_KEY))
      wireRbac.push(...wireRbacSeedsOf(file, JSON.parse(text) as unknown))
    if (!text.includes(PIN_KEY)) continue
    const parsed: unknown = JSON.parse(text)
    if (!isRec(parsed)) continue
    const pins = (
      Array.isArray(parsed.causalSealerPins) ? parsed.causalSealerPins : []
    ) as CausalSealerPin[]
    for (const pin of pins) {
      sealerPins.push({
        fixture: `${CORPUS_REL}/${file}#${pin.id}`,
        caseId: String(parsed.id),
        pin,
      })
      if (pin.side !== 'tp') continue
      const projected = isProjectionDifferential(pin.request)
      const relational = !projected && claimsRelationalBoundary(pin.request)
      const lifecycleFamily = LIFECYCLE_FAMILIES.has(pin.request.family)
      const message = isBrowserExecMessage(pin.request)
      const jwt = pin.request.family === JWT_FAMILY
      if (!relational && !lifecycleFamily && !message && !jwt && !projected) continue
      const snapshot = confirmedCapsuleOf(pin.request)
      if (snapshot === null) continue // a stale / rejecting recorded TP is a parity-pin concern, not a fuzz seed
      const seed = `${CORPUS_REL}/${file}#${pin.id}`
      if (relational) causal.push({ fixture: seed, subject: { kind: 'kis', snapshot } })
      if (message) browserExecMessage.push({ fixture: seed, subject: { kind: 'kis', snapshot } })
      if (lifecycleFamily) lifecycle.push({ fixture: seed, subject: { kind: 'kis', snapshot } })
      if (jwt) jwtForgery.push({ fixture: seed, subject: { kind: 'kis', snapshot } })
      if (projected) projection.push({ fixture: seed, subject: { kind: 'kis', snapshot } })
    }
    for (const pin of pins) {
      if (pin.side !== 'tp' || !isBrowserExecPeerDenied(pin.request)) continue
      const snapshot = confirmedCapsuleOf(withSinkCustody(pin.request))
      if (snapshot === null) continue
      const fixture = `${CORPUS_REL}/${file}#${pin.id}`
      browserExecPeerDenied.push({ fixture, subject: { kind: 'kis', snapshot } })
    }
  }
  return {
    causal,
    lifecycle,
    jwtForgery,
    projection,
    dbCreate,
    plantedCredit,
    besideError,
    prerequisite,
    cswsh,
    clickjacking,
    conservation,
    forcedLogout,
    credentialRedemption,
    fieldMask,
    ownerDemotion,
    sqlContainment,
    multipartCsrf,
    roleOrder,
    wireRbac,
    browserExecMessage,
    browserExecPeerDenied,
    sealerPins,
  }
}

/** The pin's `schemaVersion: 3` capsule when the kernel confirms it (one evaluation), else null (a throw included). */
function confirmedCapsuleOf(
  request: CausalProofRequest,
): ReturnType<typeof captureCausalProofSnapshot> | null {
  try {
    const verdict = kernel.evaluateCausalProof(request)
    return verdict.ok ? captureCausalProofSnapshot(request, verdict) : null
  } catch {
    // A kernel throw on a recorded pin is a non-confirming (fail-closed) seed: never fuzzed, same as before.
    return null
  }
}
