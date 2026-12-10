/**
 * Rank-then-allocate `codeSlice` budget for compiled sink hypotheses (defensive white-box QA, `$0` LLM).
 *
 * The compiler emits families in a fixed order (route families first, each in file-lex order), so spending the
 * briefing char budget at emit time starves whatever emits late. Instead every hypothesis is collected first, ranked
 * structurally, and the budget is allocated round-robin across hypothesis kinds in rank order:
 *   1. `structuralPriorityTier` (request-shape hint strength: concrete `k=v` guard > free hint > none);
 *   2. more caller-controlled unbound names first;
 *   3. fewer call hops first;
 *   4. deterministic `file:line` (then id).
 * No vocabulary: only hint shape and counts.
 */

export interface SliceCandidate {
  readonly id: string
  readonly kind: string
  readonly file: string
  readonly line: number
  readonly hops: number
  readonly unboundParams: readonly string[]
  readonly requestShapeHint?: string
}

export interface SliceAllocation {
  /** Hypothesis id -> rendered code slice (absent = no slice: dropped or empty source). */
  readonly slices: ReadonlyMap<string, string>
  /** Hypotheses whose non-empty slice did not fit the remaining budget. */
  readonly slicesDropped: number
}

/** A concrete `k=v` dispatch guard (a literal value, never a `<expr>` placeholder) inside a request-shape hint. */
export const DISPATCH_GUARD_RE = /[A-Za-z_]\w*=[^<\s,;]+/

/** Request-shape hint strength: 2 = concrete dispatch guard, 1 = free hint only, 0 = no hint. */
export function requestShapeHintRank(hint: string | undefined): 0 | 1 | 2 {
  if (!hint) return 0
  return DISPATCH_GUARD_RE.test(hint) ? 2 : 1
}

/**
 * Single authoritative structural rank (0..2, higher first), shared by slice allocation and `sinkHypothesisRisk`
 * (zero drift): the request-shape hint strength of the hypothesis.
 */
export function structuralPriorityTier(h: Pick<SliceCandidate, 'requestShapeHint'>): number {
  return requestShapeHintRank(h.requestShapeHint)
}

/** Structural slice priority (negative = `a` first). */
export function compareSliceCandidates(a: SliceCandidate, b: SliceCandidate): number {
  return (
    structuralPriorityTier(b) - structuralPriorityTier(a) ||
    b.unboundParams.length - a.unboundParams.length ||
    a.hops - b.hops ||
    (a.file < b.file ? -1 : a.file > b.file ? 1 : 0) ||
    a.line - b.line ||
    (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)
  )
}

/** Rank order, interleaved round-robin across kinds (kinds ordered by their best-ranked member). */
export function sliceAllocationOrder<T extends SliceCandidate>(candidates: readonly T[]): T[] {
  const lanes = new Map<string, T[]>()
  for (const c of [...candidates].sort(compareSliceCandidates)) {
    const lane = lanes.get(c.kind) ?? []
    lane.push(c)
    lanes.set(c.kind, lane)
  }
  const ordered = [...lanes.values()]
  const out: T[] = []
  for (let k = 0; out.length < candidates.length; k += 1) {
    for (const lane of ordered) if (k < lane.length) out.push(lane[k]!)
  }
  return out
}

/** Spend `maxChars` over the ranked, kind-interleaved candidates; a slice that does not fit is dropped and counted. */
export function allocateCodeSlices<T extends SliceCandidate>(
  candidates: readonly T[],
  sliceOf: (c: T) => string,
  maxChars: number,
): SliceAllocation {
  const slices = new Map<string, string>()
  let used = 0
  let slicesDropped = 0
  for (const c of sliceAllocationOrder(candidates)) {
    const text = sliceOf(c)
    if (!text) continue
    if (used + text.length > maxChars) {
      slicesDropped += 1
      continue
    }
    used += text.length
    slices.set(c.id, text)
  }
  return { slices, slicesDropped }
}

/** Code-slice window: lines kept above the sink line, total line ceiling and chars per line. */
export interface CodeSliceRender {
  readonly before: number
  readonly lines: number
  readonly lineChars: number
}

/** `<= render.lines` source lines from `line - before` (each clipped to `render.lineChars`). */
export function renderHypothesisCodeSlice(
  h: { readonly line: number },
  text: string,
  render: CodeSliceRender,
): string {
  const from = Math.max(0, h.line - render.before)
  return text
    .split('\n')
    .slice(from, from + render.lines)
    .map(l => (l.length > render.lineChars ? `${l.slice(0, render.lineChars)}…` : l))
    .join('\n')
}
