/**
 * Host-side shrink-only fence for every automatic regen of a ratchet baseline (merge-train-regen-registry.mts rows with
 * `fence: 'shrink-only'`: the bl-heuristic and unwired baselines), in addition to each tool's own growth refusal.
 * ENQUEUE_AUTOFIX and the merge train never raise a ceiling automatically: after the generator ran, its output is
 * compared per key with the pre-regen copy and with the base copy, and any new key or raised count rejects the regen.
 *
 * Keys are structural, never per-ratchet: a numeric leaf is a count keyed by its path; an array element is a member
 * keyed by its `key` field (its own leaves nested under it) or by its JSON value; every other scalar leaf is a member
 * keyed by path and value (so a changed `root`, `ticket` or `reason` is a new key). A repeated member counts twice.
 *
 * One carve-out, against the base copy only: a ticketed entry (an array element carrying a non-empty string `ticket`)
 * and every scalar member equal to its `key` (e.g. the baselined export a `ticketedAdditions` row admits) were
 * reviewed into a side's own history, so a conflict's union keeps a sibling's ticketed add. Against the pre-regen
 * copy nothing is exempt: the generator itself never adds.
 *
 * A rotated cycle member (`a -> b -> a` written from another start node) is the same member: string members of the
 * `x -> ... -> x` shape are keyed by their rotation that starts at the least node (`canonicalCycleMember`).
 *
 * Growth never throws the whole regen away: `shrinkOnlySubset` projects the output onto the pre-regen copy per key
 * (removed / lowered keys applied, new / raised keys keep their pre-regen value or stay absent); the caller commits
 * that subset only when the ratchet's own check passes on it. `fenceRatchetRegen` is that one sequence, run by the
 * merge-train base reset (merge-train-generated-reset.mts: a regen that also emits base-grandfathered entries keeps
 * the batch's prunes instead of reverting to the unpruned copy).
 *
 * The merge-train reset seeds the regen (`seedShrinkOnlyCopy`): per key the tightest committed value across base and
 * every member's committed changes, members' new keys carried, so a member-tightened copy is never reset upward; the
 * fence then judges the regen against that seed.
 *
 * Growth is the batch's only above what the BASE TREE measures (`ratchetRegenVerdictOverBaseTree`): a base whose
 * committed copy lags its own tree carries that growth as-is, so a net-negative batch composed on it is never refused.
 *
 * A rejection is ONE `reason: 'ratchet-growth'` record in `<state>/dispatch-rejections.jsonl` (the ledger
 * `merge-queue-daemon.mjs --status` reports as SILENT dispatch_rejections), plus the caller's own skip / reject line.
 */
import { readFileSync, writeFileSync } from 'node:fs'
import {
  BL_HEURISTIC_BASELINE_SCHEMA,
  decodeBlHeuristicBaseline,
  formatBlHeuristicBaseline,
  rederiveBlHeuristicBaseline,
} from './bl-baseline-format.mts'
import { appendDispatchRejection } from './dispatch-rejection-ledger.mts'
import { resolveKovoStatePath } from './kovo-state-dir.mts'

type Env = Record<string, string | undefined>
type Segment = string
type Facts = ReadonlyMap<string, number>

export type RatchetFenceVerdict =
  | { readonly kind: 'shrink-only' }
  | { readonly kind: 'growth'; readonly growth: readonly string[] }

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

const CYCLE_SEP = ' -> '

/** `a -> b -> c -> a` rotated to start at its least node; any other string is returned unchanged. */
function canonicalCycleMember(s: string): string {
  const nodes = s.split(CYCLE_SEP)
  if (nodes.length < 3 || nodes[0] !== nodes[nodes.length - 1]) return s
  const ring = nodes.slice(0, -1)
  const rotations = ring.map((_, i) => [...ring.slice(i), ...ring.slice(0, i)].join(CYCLE_SEP))
  const least = rotations.reduce((a, b) => (b < a ? b : a))
  return `${least}${CYCLE_SEP}${least.split(CYCLE_SEP)[0]}`
}

/** An array element's identity: a record's `key` field, else its JSON value (a cycle string canonicalized). */
const memberId = (el: unknown): string =>
  isRecord(el) && typeof el.key === 'string'
    ? `[${el.key}]`
    : `=${JSON.stringify(typeof el === 'string' ? canonicalCycleMember(el) : el)}`

/** Every keyed fact of `doc` (see the module doc), accumulated into `out`; `ticketed` collects ticketed entry keys. */
function collect(
  v: unknown,
  path: readonly Segment[],
  out: Map<string, number>,
  ticketed: Set<string>,
): void {
  const add = (segments: readonly Segment[], n: number) => {
    const k = JSON.stringify(segments)
    out.set(k, (out.get(k) ?? 0) + n)
  }
  if (typeof v === 'number') return add(path, v)
  if (Array.isArray(v)) {
    for (const el of v) {
      if (isRecord(el) && typeof el.key === 'string') {
        if (typeof el.ticket === 'string' && el.ticket.trim()) ticketed.add(el.key)
        collect(el, [...path, memberId(el)], out, ticketed)
      } else add([...path, memberId(el)], 1)
    }
    return
  }
  if (isRecord(v)) {
    for (const [k, x] of Object.entries(v)) collect(x, [...path, k], out, ticketed)
    return
  }
  add([...path, `=${JSON.stringify(v)}`], 1)
}

function parseCopy(text: string, label: string): unknown {
  try {
    return JSON.parse(text) as unknown
  } catch (err) {
    throw new Error(`ratchet fence: ${label} copy is not JSON (${(err as Error).message})`)
  }
}

function factsOfDoc(doc: unknown): { facts: Facts; ticketed: ReadonlySet<string> } {
  const facts = new Map<string, number>()
  const ticketed = new Set<string>()
  collect(doc, [], facts, ticketed)
  return { facts, ticketed }
}

const factsOf = (text: string, label: string) => factsOfDoc(parseCopy(text, label))

const render = (key: string) => (JSON.parse(key) as Segment[]).join(' ')

/** `out`'s keys absent from `ref` or above its count, minus `exempt` ones, as `<label>: +key` / `key a -> b` lines. */
function growthAgainst(
  out: Facts,
  ref: Facts,
  label: string,
  exempt: (key: string) => boolean,
): string[] {
  const lines: string[] = []
  for (const [k, n] of out) {
    if (exempt(k)) continue
    const was = ref.get(k)
    if (was === undefined) lines.push(`${label}: +${render(k)}`)
    else if (n > was) lines.push(`${label}: ${render(k)} ${was} -> ${n}`)
  }
  return lines
}

/** Per key the larger of `ref` and `measured` (the base tree's own measurement lifts a stale committed copy). */
function liftedBy(ref: Facts, measured: Facts): Facts {
  const lifted = new Map(ref)
  for (const [k, n] of measured) lifted.set(k, Math.max(n, ref.get(k) ?? n))
  return lifted
}

const NO_FACTS: Facts = new Map()

/** `out`'s growth over `p` and `b` (see `ratchetRegenVerdict`), each reference lifted per key by `measured`. */
function verdictOf(out: string, p: Facts, b: Facts, measured: Facts): RatchetFenceVerdict {
  const o = factsOf(out, 'regenerated')
  const reviewed = (key: string) =>
    (JSON.parse(key) as Segment[]).some(
      s =>
        (s.startsWith('[') && o.ticketed.has(s.slice(1, -1))) ||
        (s.startsWith('="') && o.ticketed.has(JSON.parse(s.slice(1)) as string)),
    )
  const growth = [
    ...growthAgainst(o.facts, liftedBy(p, measured), 'pre-regen', () => false),
    ...growthAgainst(o.facts, liftedBy(b, measured), 'base', reviewed),
  ]
  return growth.length ? { kind: 'growth', growth } : { kind: 'shrink-only' }
}

const baseFacts = (base: string | null): Facts =>
  base === null ? NO_FACTS : factsOf(base, 'base').facts

/**
 * Judge one regen: `out` (the generator's output), `pre` (the copy the generator started from) and `base` (the copy
 * the result must not exceed; null when the base tree lacks the file: every key is then new). Throws on a copy that
 * is not JSON (callers fail closed).
 */
function ratchetRegenVerdict(
  out: string,
  pre: string,
  base: string | null,
): RatchetFenceVerdict {
  return verdictOf(out, factsOf(pre, 'pre-regen').facts, baseFacts(base), NO_FACTS)
}

/**
 * What the BASE TREE itself measures for a ratchet row: the row's generator run on a detached base worktree from no
 * committed copy (a raw scan, never refused against base's own copy). `unmeasured`: the run gave no output (`reason`).
 */
export type BaseTreeMeasure =
  | { readonly kind: 'measured'; readonly text: string }
  | { readonly kind: 'unmeasured'; readonly reason: string }

/**
 * `ratchetRegenVerdict`, with growth attributed to the batch only above what the base tree measures. A base whose
 * committed copy lags its own tree (a hit landed without its baseline entry) makes every regen over that tree "grow"
 * on those keys whatever the batch changed; such growth is the base's, carried as-is, never blamed on the batch. Per
 * key the ceiling is the larger of the committed copy (`pre` / `base`) and `measureBase()`'s copy, so a key the batch
 * raises past the base tree's own measurement still refuses, and the accepted output is the merged tree's own scan.
 * `measureBase` runs only when the strict verdict sees growth; `unmeasured` keeps the strict verdict, its reason
 * appended (fail closed). Throws on a copy that is not JSON (callers fail closed).
 */
export function ratchetRegenVerdictOverBaseTree(
  out: string,
  pre: string,
  base: string | null,
  measureBase: () => BaseTreeMeasure,
): RatchetFenceVerdict {
  const strict = ratchetRegenVerdict(out, pre, base)
  if (strict.kind === 'shrink-only') return strict
  const m = measureBase()
  switch (m.kind) {
    case 'unmeasured':
      return { kind: 'growth', growth: [...strict.growth, `base-tree: unmeasured (${m.reason})`] }
    case 'measured':
      return verdictOf(
        out,
        factsOf(pre, 'pre-regen').facts,
        baseFacts(base),
        factsOf(m.text, 'base-tree').facts,
      )
    default: {
      const never: never = m
      throw new Error(`ratchet fence: unknown base-tree measure ${JSON.stringify(never)}`)
    }
  }
}

/**
 * `out` projected onto `pre` per key: an object keeps only keys both copies have; a count takes the lower value; an
 * array keeps `out`'s members that `pre` has (by `memberId`, at most `pre`'s multiplicity), each projected onto its
 * `pre` twin; any other scalar (or a type change) keeps `pre`'s value. Never exceeds `pre` on any key.
 */
function project(out: unknown, pre: unknown): unknown {
  if (typeof out === 'number' && typeof pre === 'number') return Math.min(out, pre)
  if (Array.isArray(out) && Array.isArray(pre)) {
    const pool = new Map<string, unknown[]>()
    for (const el of pre) pool.set(memberId(el), [...(pool.get(memberId(el)) ?? []), el])
    return out.flatMap(el => {
      const twin = pool.get(memberId(el))?.shift()
      return twin === undefined ? [] : [project(el, twin)]
    })
  }
  if (isRecord(out) && isRecord(pre))
    return Object.fromEntries(
      Object.entries(out).flatMap(([k, x]) =>
        Object.hasOwn(pre, k) ? [[k, project(x, pre[k])]] : [],
      ),
    )
  return pre
}

type ShrinkOnlySubset =
  /** The projection drops or lowers nothing of `pre`: there is no shrink to keep. */
  | { readonly kind: 'unchanged' }
  /** `text`: the projection as committed text (`encodeProjected`). */
  | { readonly kind: 'subset'; readonly text: string }

/**
 * A projected copy as committed text. A copy with a codec that derives counts from other counts (the bl-heuristic
 * baseline: subdirs and total sum its per-file tables) is re-derived and written through that codec, since `project`
 * lowers each key independently; any other copy is `JSON.stringify(_, null, 2)` + newline (the generators' layout).
 * Throws when the re-derived copy still fails its codec (callers fail closed).
 */
function encodeProjected(doc: unknown): { readonly doc: unknown; readonly text: string } {
  const bl = rederiveBlHeuristicBaseline(doc, 'shrink-only subset')
  switch (bl.kind) {
    case 'not_bl':
      return { doc, text: `${JSON.stringify(doc, null, 2)}\n` }
    case 'ok': {
      const text = formatBlHeuristicBaseline(bl.baseline)
      return { doc: JSON.parse(text) as unknown, text }
    }
    case 'invalid_input':
      throw new Error(`ratchet fence: ${bl.reason}`)
    default: {
      const never: never = bl
      throw new Error(`ratchet fence: unknown codec result ${JSON.stringify(never)}`)
    }
  }
}

/**
 * Why `text` cannot seed a regen: not JSON, or a copy whose codec rejects it (a bl-heuristic baseline whose subdirs /
 * total drift from its per-file tables); null when it can.
 */
export function ratchetCopyDefect(text: string): string | null {
  let doc: unknown
  try {
    doc = JSON.parse(text) as unknown
  } catch (err) {
    return `not JSON (${(err as Error).message})`
  }
  if (!isRecord(doc) || doc.schema !== BL_HEURISTIC_BASELINE_SCHEMA) return null
  const d = decodeBlHeuristicBaseline(text, 'carried copy')
  return d.kind === 'ok' ? null : d.reason
}

/** A member's committed copy (`head`) beside its copy at its fork point from the batch base (`fork`; null = absent). */
export type CommittedCopy = {
  readonly label: string
  readonly fork: string | null
  readonly head: string
}

const ABSENT: unique symbol = Symbol('absent')
type Slot = unknown
/** One member's committed change at one key: its fork-point value -> its head value (`ABSENT` = no such key). */
type Change = { readonly fork: Slot; readonly head: Slot }

/** Key-order-independent JSON for change detection. */
const canon = (v: Slot): string =>
  v === ABSENT
    ? '<absent>'
    : JSON.stringify(v, (_k, x: unknown) =>
        isRecord(x)
          ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : 1)))
          : x,
      )

/**
 * A ratchet array in its generator's order (check-unwired `--write-baseline`): records by `key` (`localeCompare`),
 * scalars by code unit. A seeded copy is then byte-stable whatever order members appended in.
 */
function sortedLikeGenerator(els: readonly unknown[]): unknown[] {
  const keyOf = (el: unknown) => (isRecord(el) && typeof el.key === 'string' ? el.key : null)
  if (els.every(el => keyOf(el) !== null))
    return [...els].sort((a, b) => keyOf(a)!.localeCompare(keyOf(b)!))
  if (els.every(el => typeof el === 'string')) return [...(els as string[])].sort()
  return [...els]
}

/** `doc[k]`, or `ABSENT` when `doc` is not a record holding `k`. */
const field = (doc: Slot, k: string): Slot =>
  isRecord(doc) && Object.hasOwn(doc, k) ? doc[k] : ABSENT

/** Array elements by `memberId` (first wins), or none when `arr` is not an array. */
const byMember = (arr: Slot): Map<string, unknown> => {
  const m = new Map<string, unknown>()
  if (Array.isArray(arr)) for (const el of arr) if (!m.has(memberId(el))) m.set(memberId(el), el)
  return m
}

/** A count key: base and every touched fork / head is a count or absent (no hits), and one of them is a count. */
const isCountKey = (base: Slot, touched: readonly Change[]): boolean => {
  const vals = [base, ...touched.flatMap(c => [c.fork, c.head])]
  return vals.every(v => v === ABSENT || typeof v === 'number') && vals.some(v => v !== ABSENT)
}

/**
 * A count key's seed: base plus every member's own fork-to-head delta (absent = 0: a fork without the key adds the
 * member's whole head, a head without it drops the member's whole fork), so a raise that landed on main after a member
 * forked survives that member's lowering or prune. Never below the tightest committed value either (a stale fork whose
 * drop base already holds): base and the heads, a key new over base the members that added it, none for a pruned key.
 * A seed of no hits drops the key unless that tightest value keeps it.
 */
function seedCount(base: Slot, touched: readonly Change[]): Slot {
  const n = (v: Slot): number => (typeof v === 'number' ? v : 0)
  const composed = touched.reduce((s, c) => s + n(c.head) - n(c.fork), n(base))
  const added = touched.filter(c => c.fork === ABSENT).map(c => n(c.head))
  const tightest: Slot = touched.some(c => c.fork !== ABSENT && c.head === ABSENT)
    ? ABSENT
    : base !== ABSENT
      ? Math.min(n(base), ...touched.map(c => n(c.head)))
      : added.length
        ? Math.min(...added)
        : ABSENT
  const seeded = Math.max(composed, n(tightest))
  return tightest === ABSENT && seeded <= 0 ? ABSENT : seeded
}

/** See `seedShrinkOnlyCopy`: the seeded value at one key from `base` and the members' changes there. */
function seedAt(
  base: Slot,
  changes: readonly Change[],
  admit: (path: readonly string[], el: unknown) => boolean,
  path: readonly string[],
): Slot {
  const touched = changes.filter(c => canon(c.fork) !== canon(c.head))
  if (touched.length === 0) return base
  if (isCountKey(base, touched)) return seedCount(base, touched)
  // A member pruned the key (held at its fork, gone at its head): the tightest value is none.
  if (touched.some(c => c.fork !== ABSENT && c.head === ABSENT)) return ABSENT
  if (base === ABSENT) {
    // A key new over base: carried from the first member that added it (a key only an older fork held stays pruned).
    const added = touched.filter(c => c.fork === ABSENT).map(c => c.head)
    return added.length === 0 ? ABSENT : added[0]
  }
  if (Array.isArray(base)) {
    const live = touched.filter(c => Array.isArray(c.head))
    const forks = live.map(c => byMember(c.fork))
    const heads = live.map(c => byMember(c.head))
    const at = (id: string): Change[] =>
      live.map((_, i) => ({ fork: forks[i]!.get(id) ?? ABSENT, head: heads[i]!.get(id) ?? ABSENT }))
    const kept = base.flatMap(el => {
      const v = seedAt(el, at(memberId(el)), admit, path)
      return v === ABSENT ? [] : [v]
    })
    const had = new Set(base.map(memberId))
    const fresh = [...new Set(heads.flatMap(h => [...h.keys()]))].filter(id => !had.has(id))
    const adds = fresh.flatMap(id => {
      const v = seedAt(ABSENT, at(id), admit, path)
      return v !== ABSENT && admit(path, v) ? [v] : []
    })
    return adds.length ? sortedLikeGenerator([...kept, ...adds]) : kept
  }
  if (isRecord(base)) {
    const live = touched.filter(c => isRecord(c.head))
    const own = Object.keys(base)
    const all = [...new Set([...own, ...live.flatMap(c => Object.keys(c.head as object))])]
    // A base in code-unit key order (a generator's sorted table) keeps that order; any other keeps base's, adds last.
    const keys = own.every((k, i) => i === 0 || own[i - 1]! < k) ? all.sort() : all
    const out: Record<string, unknown> = {}
    for (const k of keys) {
      const v = seedAt(
        field(base, k),
        live.map(c => ({ fork: field(c.fork, k), head: field(c.head, k) })),
        admit,
        [...path, k],
      )
      if (v !== ABSENT) out[k] = v
    }
    return out
  }
  return base // any other scalar (a root, a schema, a reason): base's value, never a member's rewrite
}

/**
 * The reset copy of a shrink-only ratchet row (merge-train-generated-reset.mts): never looser than any member's
 * committed version. Each member's change is read against its own fork point (`fork` -> `head`), per structural key
 * (the fence's keys: object fields, array members by `memberId`, counts):
 *   - a count members changed (absent = no hits) is base plus every member's delta over its own fork: lowered stays
 *     lowered, raised by a member carries the raise, and a raise that landed on main after a member forked survives
 *     that member's lowering or prune (the merged tree's composition); never below the tightest of base and the
 *     committed values (a key new over base: the members that added it); a count of no hits drops the key;
 *   - any other key a member pruned is gone; any other key new over base is carried as committed; a new array member
 *     only when `admit(path, el)` (the caller's own admission gate);
 *   - every key no member changed, and every non-count scalar, keeps base's value.
 * The regen then only prunes the seed, and the merged-tree gate's own check reports real growth over base. Encoded as
 * the fence encodes a subset (a bl baseline's subdirs / total re-derived from its per-file counts); `base` verbatim when
 * no member changed anything. Throws on a copy that is not JSON or a seed its codec rejects (callers fail closed).
 */
export function seedShrinkOnlyCopy(
  base: string,
  members: readonly CommittedCopy[],
  admit: (path: readonly string[], el: unknown) => boolean,
): string {
  const baseDoc = parseCopy(base, 'base')
  const changes = members.map(m => ({
    fork: m.fork === null ? ABSENT : parseCopy(m.fork, `${m.label} fork`),
    head: parseCopy(m.head, m.label),
  }))
  const seeded = seedAt(baseDoc, changes, admit, [])
  if (canon(seeded) === canon(baseDoc)) return base
  return encodeProjected(seeded).text
}

/** The shrink-only part of a regen whose output `out` grew over `pre` (see `project`). Throws on a non-JSON copy. */
function shrinkOnlySubset(out: string, pre: string): ShrinkOnlySubset {
  const preDoc = parseCopy(pre, 'pre-regen')
  const { doc: subset, text } = encodeProjected(project(parseCopy(out, 'regenerated'), preDoc))
  const shrunk = growthAgainst(
    factsOfDoc(preDoc).facts,
    factsOfDoc(subset).facts,
    'shrink',
    () => false,
  )
  return shrunk.length ? { kind: 'subset', text } : { kind: 'unchanged' }
}

/** A row check's non-passing outcome (merge-train-manifest-conflict.mts `RowToolOutcome`), passed through verbatim. */
type CheckFailure = { readonly kind: 'failed' | 'unplaced'; readonly detail: string }

export type FencedRatchetRegen<F extends CheckFailure> =
  /** The output adds nothing over `pre` / `base`: the generator's file stands as written. */
  | { readonly kind: 'shrink-only' }
  /** Growth fenced: `file` now holds the shrink-only subset and the row's own check passed on it. */
  | { readonly kind: 'shrink-subset'; readonly growth: readonly string[] }
  /**
   * Growth with no usable subset: nothing shrunk, the subset adds a key over `base` (`subsetCheck: null`), or the
   * row's check did not pass on it (`subsetCheck`). The caller restores `pre` and ledgers the growth.
   */
  | { readonly kind: 'growth'; readonly growth: readonly string[]; readonly subsetCheck: F | null }

/**
 * The ONE host fence on a ratchet regen (the merge-train base reset): judge the generator's output
 * in `file` against `pre` and `base` (`ratchetRegenVerdict`); on growth, write `shrinkOnlySubset(out, pre)` to `file`
 * when it shrinks something and adds nothing over `base`, then run the row's own `check` on it. Never raises a count
 * or adds a key. Throws on a copy that is not JSON (callers fail closed).
 */
export function fenceRatchetRegen<F extends CheckFailure>(
  file: string,
  pre: string,
  base: string | null,
  check: () => { readonly kind: 'passed' } | F,
): FencedRatchetRegen<F> {
  const out = readFileSync(file, 'utf8')
  const v = ratchetRegenVerdict(out, pre, base)
  if (v.kind === 'shrink-only') return v
  const refused = (subsetCheck: F | null) =>
    ({ kind: 'growth', growth: v.growth, subsetCheck }) as const
  const subset = shrinkOnlySubset(out, pre)
  if (subset.kind === 'unchanged') return refused(null)
  if (ratchetRegenVerdict(subset.text, pre, base).kind === 'growth') return refused(null)
  writeFileSync(file, subset.text)
  const r = check()
  return r.kind === 'passed' ? { kind: 'shrink-subset', growth: v.growth } : refused(r)
}

export type RatchetGrowthRecord = {
  readonly where: 'merge-train'
  readonly branch: string
  readonly file: string
  readonly growth: readonly string[]
}

/**
 * Append the rejection to the `--status` silent-failure ledger (the one writer, dispatch-rejection-ledger.mts) and return
 * the caller's reason text `ratchet-growth: <file>: <growth>`; a ledger write failure is printed via `say`.
 */
export function recordRatchetGrowth(
  env: Env,
  rec: RatchetGrowthRecord,
  say: (line: string) => void,
): string {
  const dir = resolveKovoStatePath('gate', env as NodeJS.ProcessEnv) // the gate dir (the --status reader's)
  const code = appendDispatchRejection(dir, {
    ts: new Date().toISOString(),
    stream: rec.branch,
    streams: [rec.branch],
    reason: 'ratchet-growth',
    message: `${rec.where}: ${rec.file}: ${rec.growth.length} new key(s) / raised count(s)`,
    file: rec.file,
    where: rec.where,
    growth: rec.growth,
  })
  if (code !== null) say(`RATCHET_GROWTH_LEDGER_WRITE_FAILED dir=${dir} error=${code}`)
  return `ratchet-growth: ${rec.file}: ${rec.growth.join('; ')}`
}
