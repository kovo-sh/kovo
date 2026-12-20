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

/**
 * Judge one regen: `out` (the generator's output), `pre` (the copy the generator started from) and `base` (the copy
 * the result must not exceed; null when the base tree lacks the file: every key is then new). Throws on a copy that
 * is not JSON (callers fail closed).
 */
export function ratchetRegenVerdict(
  out: string,
  pre: string,
  base: string | null,
): RatchetFenceVerdict {
  const o = factsOf(out, 'regenerated')
  const p = factsOf(pre, 'pre-regen')
  const b = base === null ? new Map<string, number>() : factsOf(base, 'base').facts
  const reviewed = (key: string) =>
    (JSON.parse(key) as Segment[]).some(
      s =>
        (s.startsWith('[') && o.ticketed.has(s.slice(1, -1))) ||
        (s.startsWith('="') && o.ticketed.has(JSON.parse(s.slice(1)) as string)),
    )
  const growth = [
    ...growthAgainst(o.facts, p.facts, 'pre-regen', () => false),
    ...growthAgainst(o.facts, b, 'base', reviewed),
  ]
  return growth.length ? { kind: 'growth', growth } : { kind: 'shrink-only' }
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
  return shrunk.length
    ? { kind: 'subset', text }
    : { kind: 'unchanged' }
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
