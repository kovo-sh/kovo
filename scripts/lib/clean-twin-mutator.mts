/**
 * Pre-R3-05 counterexample clean-twin mutator library (pure and deterministic; its only I/O is family discovery at load).
 *
 * Each mutator rewrites ONE confirming true-positive kernel input into a standard clean-twin false-positive shape the
 * confirmation kernel must reject (G1 / G4: fail closed on ambiguity, truncation, or broken causal order). The fuzzer
 * (`scripts/kernel-clean-twin-fuzzer.mts`) replays every applied mutant through the untouched kernel; any mutant that
 * still confirms is an FP counterexample surfaced before a 15–20 minute independent R3-05 review turn.
 *
 * Subjects are either a direct oracle input (a `{ oracle, vulnerable: { input } }` case's `vulnerable.input` shape) or a
 * persisted `KernelInputSnapshotV1` (`facts` + `claims` id roles). Exchanges are patched by `exchangeId` at every
 * occurrence (role field AND transcript copy), so a mutant never carries two disagreeing copies of one exchange.
 *
 * This file holds the 6 base mutators and the fuzz loop. Every other family is a `clean-twin-mutators-*.mts` sibling that
 * registers itself (`clean-twin-mutator-registry.mts`): adding one never edits this file.
 */

import {
  buildMutatorRegistry,
  discoverMutatorFamilies,
  type CategoriesOf,
  type MutatorCategories,
  type PlainMutatorFamily,
  type PreservedVerdicts,
} from './clean-twin-mutator-registry.mts'
import {
  BROWSER_EXEC_BODY_SKIP,
  compact,
  done,
  exchangeIndex,
  grantInWindow,
  idOf,
  isBrowserExecCapsule,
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
export { grantInWindow, type GrantWindowGrantor } from './clean-twin-subject.mts'

/**
 * Every registered clean-twin mutator (`must_reject`): the base ones below plus each family module's (merged into
 * `MutatorCategories`). A `noise_*` family's names are excluded: its mutants must keep confirming, so handing one to
 * `fuzzCleanTwins` is a compile error.
 */
export type MutatorName = {
  [N in keyof MutatorCategories]: MutatorCategories[N] extends `noise_${string}` ? never : N
}[keyof MutatorCategories]
export type NoiseMutatorName = Exclude<keyof MutatorCategories, MutatorName>
/** Which library a mutator comes from; an R3-05 mutator names its protocol-algebraic family (`r305_*`). */
export type MutatorCategory = MutatorCategories[MutatorName]
export type R305Family = Extract<MutatorCategory, `r305_${string}`>
/** The mutators registered under a category in `C`. */
export type MutatorNameIn<C extends MutatorCategory> = {
  [N in MutatorName]: MutatorCategories[N] extends C ? N : never
}[MutatorName]
export type R305MutatorName = MutatorNameIn<R305Family>
export type RedTeamMutatorName = MutatorNameIn<'redteam'>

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
/** Which case of a fuzz pass a subject is: a fixture's baseline (`mutator: null`) or its mutant (`mutatorLabel`). */
export interface FuzzCase {
  readonly fixture: string
  readonly mutator: string | null
}
/** An evaluator that is also told which case it judges (any `FuzzEvaluator` is one). */
export type FuzzCaseEvaluator = (subject: FuzzSubject, at: FuzzCase) => FuzzVerdict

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
    /** Arm-Identity W1 R3 Part A interim: the baseline carries a decoded `fact_log_unbound` / `legacy_pre_w1` arm. */
    readonly armIdentityInterim: boolean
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
  if (isBrowserExecCapsule(s)) return skip(BROWSER_EXEC_BODY_SKIP)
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

const BASE_MUTATOR_FAMILY = {
  kind: 'plain',
  order: 0,
  category: 'base',
  mutators: [
    { name: 'swap403To401', mutate: swap403To401 },
    { name: 'makeAnonControl200', mutate: makeAnonControl200 },
    { name: 'injectMidWindowGrant', mutate: injectMidWindowGrant },
    { name: 'markBodyCut', mutate: markBodyCut },
    { name: 'invertCausalHostOrder', mutate: invertCausalHostOrder },
    { name: 'injectDuplicateJsonKey', mutate: injectDuplicateJsonKey },
  ],
} as const satisfies PlainMutatorFamily
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof BASE_MUTATOR_FAMILY> {}
}

const REGISTRY = buildMutatorRegistry([
  { file: 'clean-twin-mutator.mts', family: BASE_MUTATOR_FAMILY },
  ...(await discoverMutatorFamilies(import.meta.dirname)),
])

/** Every `must_reject` mutator, a parameterized one once per parameter point: every point runs in every lane. */
export const CLEAN_TWIN_MUTATORS = REGISTRY.entries.filter(
  e => e.polarity.kind === 'must_reject',
) as readonly CleanTwinMutator[]

/** One benign-noise mutator: its mutant must keep the verdicts `over` names. */
export interface NoisePreserveMutator {
  readonly name: NoiseMutatorName
  readonly over: PreservedVerdicts
  readonly mutate: (subject: FuzzSubject) => MutationResult
}
/** Every `must_preserve` mutator (replayed by `runNoiseLane` in `clean-twin-noise-lane.mts`), in registry order. */
export const NOISE_PRESERVE_MUTATORS: readonly NoisePreserveMutator[] = REGISTRY.entries.flatMap(
  ({ name, mutate, polarity }) =>
    polarity.kind === 'must_preserve'
      ? [{ name: name as NoiseMutatorName, over: polarity.over, mutate }]
      : [],
)

/** Every variant of every parameterized R3-05 mutator, in registry order. */
export const PARAMETERIZED_MUTATOR_VARIANTS: readonly MutatorVariant[] = CLEAN_TWIN_MUTATORS.filter(
  (m): m is MutatorVariant => m.variant !== null,
)

export function mutatorCategoryOf(name: MutatorName): MutatorCategory {
  const category = REGISTRY.categories.get(name)
  if (category === undefined)
    throw new TypeError(`unregistered clean-twin mutator ${JSON.stringify(name)}`)
  return category as MutatorCategory
}

const INTERIM_ARMS = new Set([
  JSON.stringify({ kind: 'unattested', reason: 'fact_log_unbound' }),
  JSON.stringify({ kind: 'legacy_pre_w1' }),
])

/**
 * Arm-Identity W1 R3 Part A interim: a KIS capsule reads an arm its live producer left identity-less as
 * `fact_log_unbound` (stamped) or `legacy_pre_w1` (unstamped), both read fail-closed by the unchanged kernel (live read
 * the absent field as legacy). A skipped baseline names whether that is why, so the vacuity check can tell it from a
 * real TP loss.
 */
function carriesInterimArm(subject: unknown): boolean {
  const seen = new Set<object>()
  const walk = (v: unknown): boolean => {
    if (v === null || typeof v !== 'object' || seen.has(v)) return false
    seen.add(v)
    if (Array.isArray(v)) return v.some(walk)
    if (v instanceof Map) return [...v.values()].some(walk)
    const rec = v as Record<string, unknown>
    if ('armIdentity' in rec && INTERIM_ARMS.has(JSON.stringify(rec.armIdentity))) return true
    return Object.values(rec).some(walk)
  }
  return walk(subject)
}

/** `evaluate(subject)`; a mutant the kernel reached no verdict on fails the run naming the case, never counts as rejected. */
function judged(evaluate: FuzzCaseEvaluator, subject: FuzzSubject, at: FuzzCase): FuzzVerdict {
  try {
    return evaluate(subject, at)
  } catch (err) {
    const where = `${at.fixture} under ${at.mutator}`
    throw new Error(`${where}: ${err instanceof Error ? err.message : String(err)}`, { cause: err })
  }
}

/** Run every mutator over every confirming fixture; a confirming mutant is an FP counterexample. */
export function fuzzCleanTwins(
  fixtures: readonly FuzzFixture[],
  evaluate: FuzzCaseEvaluator,
  mutators: readonly CleanTwinMutator[] = CLEAN_TWIN_MUTATORS,
): FuzzReport {
  const skippedBaselines: FuzzReport['skippedBaselines'][number][] = []
  const applied: FuzzReport['applied'][number][] = []
  const skipped: FuzzReport['skipped'][number][] = []
  const counterexamples: FuzzCounterexample[] = []
  for (const f of fixtures) {
    const base = evaluate(f.subject, { fixture: f.fixture, mutator: null })
    if (!base.confirmed) {
      skippedBaselines.push({
        fixture: f.fixture,
        rejectedBy: base.rejectedBy,
        armIdentityInterim: carriesInterimArm(f.subject),
      })
      continue
    }
    for (const m of mutators) {
      const r = m.mutate(f.subject)
      const at = { fixture: f.fixture, mutator: m.name, variant: m.variant }
      if (!r.applied) {
        skipped.push({ ...at, reason: r.reason })
        continue
      }
      const v = judged(evaluate, r.mutated, { fixture: f.fixture, mutator: mutatorLabel(m) })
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
