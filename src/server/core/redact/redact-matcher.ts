import { decodeRefs } from './redact-char-refs.ts'
import { redactHost } from './redact-host.ts'
import type { NamedSecret } from './redact-types.ts'
import { getCachedEncodingVariants } from './redact-variants.ts'

/** Aho-Corasick exact + encoded secret matcher and its bounded caches (split from `src/server/redact.ts`). */

const AC_PREFIX_DEPTH = 16

const AC_BUCKET_SPLIT_THRESHOLD = 8

const AC_MAX_SPLIT_DEPTH = 256

export interface SecretMatcherOptions {
  minLength?: number
  maxSecrets?: number
  variantMinLengthFloor?: number
}

interface MatchSpan {
  start: number
  end: number
  placeholder: string
}

/**
 * Compiled multi-needle matcher backed by an adaptive-depth prefix Aho-Corasick trie.
 * Compiles variants + automaton once per secret set and scrubs arbitrary strings in linear O(n + matches) time.
 */
export class SecretMatcher {
  readonly secretCount: number
  readonly needleCount: number
  readonly minNeedleLength: number
  private readonly maxNeedleLength: number
  readonly dedupedSecrets: readonly NamedSecret[]
  private readonly needles: readonly string[]
  private readonly spanLengths: readonly number[]
  private readonly failClosedOverflow: boolean
  private readonly placeholders: readonly string[]
  private readonly primarySecretIdx: readonly number[]
  private readonly sharedSecretIndices: ReadonlyMap<number, readonly number[]>
  private readonly onlyChar: readonly number[]
  private readonly onlyChild: readonly number[]
  private readonly branch: ReadonlyArray<Map<number, number> | undefined>
  private readonly bucket: ReadonlyArray<number[] | undefined>
  private readonly depth: readonly number[]
  /** A needle whose prefix is the path to each trie node (every node lies on at least one needle). */
  private readonly pathNeedle: readonly number[]
  private readonly fail: Int32Array
  private readonly dict: Int32Array

  constructor(
    dedupedSecrets: readonly NamedSecret[],
    needles: readonly string[],
    spanLengths: readonly number[],
    placeholders: readonly string[],
    primarySecretIdx: readonly number[],
    sharedSecretIndices: ReadonlyMap<number, readonly number[]>,
    minNeedleLength: number,
    failClosedOverflow: boolean,
  ) {
    this.dedupedSecrets = dedupedSecrets
    this.secretCount = dedupedSecrets.length
    this.needles = needles
    this.spanLengths = spanLengths
    this.failClosedOverflow = failClosedOverflow
    this.needleCount = needles.length
    this.placeholders = placeholders
    this.primarySecretIdx = primarySecretIdx
    this.sharedSecretIndices = sharedSecretIndices
    this.minNeedleLength = minNeedleLength
    let maxNeedleLength = 0
    for (const n of needles) if (n.length > maxNeedleLength) maxNeedleLength = n.length
    this.maxNeedleLength = maxNeedleLength

    const onlyChar: number[] = [-1]
    const onlyChild: number[] = [-1]
    const branch: Array<Map<number, number> | undefined> = [undefined]
    const bucket: Array<number[] | undefined> = [undefined]
    const depth: number[] = [0]
    const pathNeedle: number[] = [-1]

    const getNext = (state: number, ch: number): number | undefined => {
      const oc = onlyChar[state]!
      if (oc === ch) return onlyChild[state]!
      const map = branch[state]
      return map ? map.get(ch) : undefined
    }

    const addEdge = (state: number, ch: number, nxt: number): void => {
      const oc = onlyChar[state]!
      if (oc === -1) {
        onlyChar[state] = ch
        onlyChild[state] = nxt
      } else if (oc >= 0) {
        const map = new Map<number, number>()
        map.set(oc, onlyChild[state]!)
        map.set(ch, nxt)
        onlyChar[state] = -2
        onlyChild[state] = -1
        branch[state] = map
      } else {
        branch[state]!.set(ch, nxt)
      }
    }

    const newNode = (d: number, ni: number): number => {
      const id = onlyChar.length
      onlyChar.push(-1)
      onlyChild.push(-1)
      branch.push(undefined)
      bucket.push(undefined)
      depth.push(d)
      pathNeedle.push(ni)
      return id
    }

    for (let ni = 0; ni < needles.length; ni += 1) {
      const w = needles[ni]!
      const lim = Math.min(w.length, AC_PREFIX_DEPTH)
      let cur = 0
      for (let i = 0; i < lim; i += 1) {
        const ch = w.charCodeAt(i)
        let nxt = getNext(cur, ch)
        if (nxt === undefined) {
          nxt = newNode(i + 1, ni)
          addEdge(cur, ch, nxt)
        }
        cur = nxt
      }
      const b = bucket[cur]
      if (!b) bucket[cur] = [ni]
      else b.push(ni)
    }

    // Adaptively split oversized buckets (e.g. thousands of tokens sharing a long prefix)
    // so worst-case matching remains linear in text length.
    for (let st = 0; st < bucket.length; st += 1) {
      const b = bucket[st]
      if (!b || b.length <= AC_BUCKET_SPLIT_THRESHOLD) continue
      const d = depth[st]!
      if (d >= AC_MAX_SPLIT_DEPTH) continue
      const stay: number[] = []
      for (const ni of b) {
        const w = needles[ni]!
        if (w.length <= d) {
          stay.push(ni)
          continue
        }
        const ch = w.charCodeAt(d)
        let nxt = getNext(st, ch)
        if (nxt === undefined) {
          nxt = newNode(d + 1, ni)
          addEdge(st, ch, nxt)
        }
        const nb = bucket[nxt]
        if (!nb) bucket[nxt] = [ni]
        else nb.push(ni)
      }
      bucket[st] = stay.length > 0 ? stay : undefined
    }

    const fail = new Int32Array(onlyChar.length)
    const dict = new Int32Array(onlyChar.length).fill(-1)
    const queue: number[] = []
    if (onlyChar[0]! >= 0) {
      const child = onlyChild[0]!
      fail[child] = 0
      queue.push(child)
    } else if (onlyChar[0] === -2) {
      for (const child of branch[0]!.values()) {
        fail[child] = 0
        queue.push(child)
      }
    }

    for (let qi = 0; qi < queue.length; qi += 1) {
      const u = queue[qi]!
      const fu = fail[u]!
      dict[u] = bucket[fu] ? fu : dict[fu]!
      const oc = onlyChar[u]!
      if (oc >= 0) {
        const v = onlyChild[u]!
        let f = fu
        while (f !== 0 && getNext(f, oc) === undefined) f = fail[f]!
        fail[v] = getNext(f, oc) ?? 0
        queue.push(v)
      } else if (oc === -2) {
        for (const [ch, v] of branch[u]!) {
          let f = fu
          while (f !== 0 && getNext(f, ch) === undefined) f = fail[f]!
          fail[v] = getNext(f, ch) ?? 0
          queue.push(v)
        }
      }
    }

    this.onlyChar = onlyChar
    this.onlyChild = onlyChild
    this.branch = branch
    this.bucket = bucket
    this.depth = depth
    this.pathNeedle = pathNeedle
    this.fail = fail
    this.dict = dict
  }

  private step(state: number, ch: number): number {
    const oc = this.onlyChar[state]!
    if (oc === ch) return this.onlyChild[state]!
    if (oc === -2) {
      const hit = this.branch[state]!.get(ch)
      if (hit !== undefined) return hit
    }
    let s = state
    while (s !== 0) {
      s = this.fail[s]!
      const soc = this.onlyChar[s]!
      if (soc === ch) return this.onlyChild[s]!
      if (soc === -2) {
        const hit = this.branch[s]!.get(ch)
        if (hit !== undefined) return hit
      }
    }
    return 0
  }

  /**
   * Replaces all exact & encoded secret variants in longest-first order in a single linear pass. A matcher that had
   * to drop live secrets past its count cap fails closed and replaces the whole text.
   */
  redact(text: string): string {
    if (text && this.failClosedOverflow) return SECRET_OVERFLOW_PLACEHOLDER
    if (!text || this.needleCount === 0 || text.length < this.minNeedleLength) return text
    return applySpans(text, this.collectSpans(text))
  }

  /** The places {@link redact} replaces, in order. */
  spans(text: string): readonly MatchSpan[] {
    return acceptedSpans(text, this.collectSpans(text))
  }

  /**
   * Redaction entry for previews. `clipped` says whether `text` was cut from a longer source: a secret straddling
   * that cut never matches as a whole needle, so on clipped text any non-empty tail that is a prefix of a needle is
   * masked too (fail closed, no length threshold), together with every full match overlapping it. Unclipped text
   * redacts exactly like {@link redact}.
   */
  redactPreview(text: string, clipped: boolean): string {
    if (!clipped) return this.redact(text)
    if (text && this.failClosedOverflow) return SECRET_OVERFLOW_PLACEHOLDER
    if (!text || this.needleCount === 0) return text
    const tail = this.clippedNeedleTail(text)
    if (!tail) return this.redact(text)
    const spans = text.length < this.minNeedleLength ? [] : this.collectSpans(text)
    let cut = tail.start
    for (let grew = true; grew;) {
      grew = false
      for (const span of spans) {
        if (span.start < cut && span.end > cut) {
          cut = span.start
          grew = true
        }
      }
    }
    const head = text.slice(0, cut)
    return (
      applySpans(
        head,
        spans.filter(span => span.end <= cut),
      ) + this.placeholders[tail.needle]!
    )
  }

  /**
   * Equal-length twin of {@link redactPreview}: every needle occurrence (and, on clipped text, a needle cut by the end)
   * overwritten with `*`. `null` when live secrets were dropped past the count cap: nothing can be vouched for.
   */
  mask(text: string, clipped: boolean): string | null {
    if (this.failClosedOverflow) return null
    if (!text || this.needleCount === 0) return text
    const tail = clipped ? this.clippedNeedleTail(text) : null
    const spans: { readonly start: number; readonly end: number }[] = [
      ...this.collectSpans(text),
      ...(tail ? [{ start: tail.start, end: text.length }] : []),
    ].sort((a, b) => a.start - b.start)
    const parts: string[] = []
    let cursor = 0
    for (const { start, end } of spans) {
      if (end <= cursor) continue
      const from = Math.max(start, cursor)
      parts.push(text.slice(cursor, from), '*'.repeat(end - from))
      cursor = end
    }
    parts.push(text.slice(cursor))
    return parts.join('')
  }

  /** Earliest start of a tail of `text`, as written or decoded, that is a prefix of some needle, else null. */
  private clippedNeedleTail(text: string): { start: number; needle: number } | null {
    const written = this.needleTail(text)
    const decoded = decodeRefs(text, true)
    const read = decoded && this.needleTail(decoded.text)
    if (!decoded || !read) return written
    const start = decoded.at[read.start]!
    return written && written.start <= start ? written : { start, needle: read.needle }
  }

  private needleTail(text: string): { start: number; needle: number } | null {
    for (let p = Math.max(0, text.length - this.maxNeedleLength); p < text.length; p += 1) {
      const needle = this.needleExtendingTail(text, p)
      if (needle !== -1) return { start: p, needle }
    }
    return null
  }

  /** A needle that `text.slice(p)` is a prefix of, else -1: walk the trie, then check the stopping node's bucket. */
  private needleExtendingTail(text: string, p: number): number {
    let state = 0
    let i = p
    while (i < text.length) {
      const ch = text.charCodeAt(i)
      const oc = this.onlyChar[state]!
      const next =
        oc === ch ? this.onlyChild[state]! : oc === -2 ? this.branch[state]!.get(ch) : undefined
      if (next === undefined) break
      state = next
      i += 1
    }
    if (i === text.length) return this.pathNeedle[state]!
    const b = this.bucket[state]
    if (!b) return -1
    const tailLength = text.length - p
    for (const ni of b) {
      const needle = this.needles[ni]!
      if (needle.length < tailLength) continue
      let j = i
      while (j < text.length && needle.charCodeAt(j - p) === text.charCodeAt(j)) j += 1
      if (j === text.length) return ni
    }
    return -1
  }

  /** Calls `visit` for every full exact / encoded needle occurrence in `text`. */
  private forEachNeedle(text: string, visit: (needle: number, start: number) => void): void {
    let state = 0
    for (let i = 0; i < text.length; i += 1) {
      state = this.step(state, text.charCodeAt(i))
      let d = this.bucket[state] ? state : this.dict[state]!
      while (d !== -1) {
        const b = this.bucket[d]!
        const nodeDepth = this.depth[d]!
        const start = i - nodeDepth + 1
        for (let bi = 0; bi < b.length; bi += 1) {
          const ni = b[bi]!
          const needle = this.needles[ni]!
          if (
            start + needle.length <= text.length &&
            (needle.length === nodeDepth || text.startsWith(needle, start))
          )
            visit(ni, start)
        }
        d = this.dict[d]!
      }
    }
  }

  /** Every occurrence in `text`, as written or behind HTML character references, as a candidate span (overlaps unresolved). */
  private collectSpans(text: string): MatchSpan[] {
    const candidates: MatchSpan[] = []
    const collect = (view: string, at: Int32Array | null): void =>
      this.forEachNeedle(view, (ni, from) => {
        // Oversized secrets match on a bounded prefix; the span still covers the full secret (fail closed).
        const to = Math.min(view.length, from + this.spanLengths[ni]!)
        const [start, end] = at ? [at[from]!, at[to]!] : [from, to]
        // A span of the decoded text that holds no reference was found as written.
        if (!at || end - start > to - from)
          candidates.push({ start, end, placeholder: this.placeholders[ni]! })
      })
    collect(text, null)
    const decoded = decodeRefs(text)
    if (decoded) collect(decoded.text, decoded.at)
    return candidates
  }

  /** Returns indices into `this.dedupedSecrets` for any secret whose variant occurs in `text`, as written or decoded. */
  findMatchedSecretIndices(text: string): Set<number> {
    const matched = new Set<number>()
    if (!text || this.needleCount === 0 || text.length < this.minNeedleLength) return matched
    const note = (ni: number): void => {
      matched.add(this.primarySecretIdx[ni]!)
      for (const si of this.sharedSecretIndices.get(ni) ?? []) matched.add(si)
    }
    this.forEachNeedle(text, note)
    const decoded = decodeRefs(text)
    if (decoded) this.forEachNeedle(decoded.text, note)
    return matched
  }
}

/** Replaces the longest non-overlapping candidate spans of `text` with their placeholders. */
function applySpans(text: string, candidates: MatchSpan[]): string {
  if (candidates.length === 0) return text
  const parts: string[] = []
  let cursor = 0
  for (const span of acceptedSpans(text, candidates)) {
    parts.push(text.slice(cursor, span.start), span.placeholder)
    cursor = span.end
  }
  parts.push(text.slice(cursor))
  return parts.join('')
}

/** The longest non-overlapping candidates, in the order of the text. */
function acceptedSpans(text: string, candidates: MatchSpan[]): MatchSpan[] {
  if (candidates.length < 2) return candidates
  candidates.sort((a, b) => b.end - b.start - (a.end - a.start) || a.start - b.start)
  return selectNonOverlappingSpans(candidates, text.length)
}

function selectNonOverlappingSpans(
  sortedCandidates: readonly MatchSpan[],
  textLength: number,
): MatchSpan[] {
  if (sortedCandidates.length <= 256) {
    const accepted: MatchSpan[] = []
    for (const cand of sortedCandidates) {
      let lo = 0
      let hi = accepted.length
      while (lo < hi) {
        const mid = (lo + hi) >>> 1
        if (accepted[mid]!.end <= cand.start) lo = mid + 1
        else hi = mid
      }
      if (lo < accepted.length && accepted[lo]!.start < cand.end) continue
      accepted.splice(lo, 0, cand)
    }
    return accepted
  }

  const used = new Uint8Array(textLength)
  const accepted: MatchSpan[] = []
  for (const cand of sortedCandidates) {
    if (used[cand.start] || used[cand.end - 1]) continue
    if (used.subarray(cand.start, cand.end).includes(1)) continue
    used.fill(1, cand.start, cand.end)
    accepted.push(cand)
  }
  accepted.sort((a, b) => a.start - b.start)
  return accepted
}

/** Truncation telemetry: a matcher clipped at `maxSecrets` is never silent (one warning per distinct cap). */
const warnedSecretMatcherCaps = new Set<number>()
function warnSecretMatcherTruncated(maxSecrets: number, offered: number): void {
  if (warnedSecretMatcherCaps.has(maxSecrets)) return
  warnedSecretMatcherCaps.add(maxSecrets)
  process.emitWarning(
    `exact-secret matcher clipped to ${maxSecrets} of ${offered} offered secrets; redacting whole texts (fail closed)`,
    {
      code: 'KOVO_REDACT_SECRETS_TRUNCATED',
    },
  )
}

const SECRET_OVERFLOW_PLACEHOLDER = '[redacted:secret_overflow]'

const EMPTY_SECRET_MATCHER = new SecretMatcher([], [], [], [], [], new Map(), Infinity, false)

interface WeakMatcherEntry {
  minLen: number
  maxSecrets: number
  variantFloor: number
  rawSnapshot: readonly NamedSecret[]
  matcher: SecretMatcher
}

interface LruMatcherEntry {
  minLen: number
  variantFloor: number
  deduped: readonly NamedSecret[]
  matcher: SecretMatcher
}

const matcherWeakCache = new WeakMap<readonly NamedSecret[], WeakMatcherEntry>()

const matcherLruCache = new Map<string, LruMatcherEntry>()

function hashSecretList(
  secrets: readonly NamedSecret[],
  minLen: number,
  variantFloor: number,
): string {
  let h1 = 2166136261 ^ minLen
  let h2 = 2166136261 ^ variantFloor
  for (let i = 0; i < secrets.length; i += 1) {
    const { value, placeholder } = secrets[i]!
    for (let j = 0; j < value.length; j += 1) {
      h1 = Math.imul(h1 ^ value.charCodeAt(j), 16777619)
    }
    h1 = Math.imul(h1 ^ 0xff, 16777619)
    for (let j = 0; j < placeholder.length; j += 1) {
      h2 = Math.imul(h2 ^ placeholder.charCodeAt(j), 16777619)
    }
    h2 = Math.imul(h2 ^ 0xff, 16777619)
  }
  return `${secrets.length}:${minLen}:${variantFloor}:${h1 >>> 0}:${h2 >>> 0}`
}

/**
 * Compiles (or retrieves from bounded LRU/WeakMap cache) a deduplicated, bounded `SecretMatcher`
 * for exact + encoded secret scrubbing.
 */
export function compileSecretMatcher(
  secrets: readonly NamedSecret[] = [],
  options: SecretMatcherOptions = {},
): SecretMatcher {
  const {
    DEFAULT_MAX_EXACT_SECRETS,
    MAX_EXACT_SECRETS_CEILING,
    MAX_EXACT_SECRET_CHARS,
    MAX_MATCHER_LRU_ENTRIES,
    MAX_SECRET_VARIANT_INPUT_CHARS,
    sameSecretEntries,
  } = redactHost()
  if (secrets.length === 0) return EMPTY_SECRET_MATCHER
  const minLen = Math.max(1, options.minLength ?? 4)
  // Scale with the caller's secret set (never silently drop overflow jar cookies / CSRF tokens) up to the
  // registered per-run redaction ceiling; an explicit `maxSecrets` is still honoured verbatim.
  const maxSecrets = Math.max(
    1,
    options.maxSecrets ??
      Math.min(MAX_EXACT_SECRETS_CEILING, Math.max(DEFAULT_MAX_EXACT_SECRETS, secrets.length)),
  )
  const variantFloor = Math.min(options.variantMinLengthFloor ?? 4, minLen)

  const weakHit = matcherWeakCache.get(secrets)
  if (
    weakHit &&
    weakHit.minLen === minLen &&
    weakHit.maxSecrets === maxSecrets &&
    weakHit.variantFloor === variantFloor &&
    sameSecretEntries(weakHit.rawSnapshot, secrets)
  ) {
    return weakHit.matcher
  }

  const deduped: NamedSecret[] = []
  // Full secret length per deduped entry: values past MAX_EXACT_SECRET_CHARS match on a bounded prefix but are
  // redacted through their full length (fail closed, never leak the tail).
  const fullLengths: number[] = []
  const seenValues = new Map<string, number>()
  // Overflow = a distinct, matchable secret beyond `maxSecrets` (duplicates/short values never count).
  let overflowed = false
  for (const s of secrets) {
    if (!s || !s.value || s.value.length < minLen) continue
    const boundedVal =
      s.value.length > MAX_EXACT_SECRET_CHARS ? s.value.slice(0, MAX_EXACT_SECRET_CHARS) : s.value
    const seenIdx = seenValues.get(boundedVal)
    if (seenIdx !== undefined) {
      fullLengths[seenIdx] = Math.max(fullLengths[seenIdx]!, s.value.length)
      continue
    }
    if (deduped.length >= maxSecrets) {
      overflowed = true
      warnSecretMatcherTruncated(maxSecrets, secrets.length)
      break
    }
    seenValues.set(boundedVal, deduped.length)
    deduped.push(boundedVal === s.value ? s : { value: boundedVal, placeholder: s.placeholder })
    fullLengths.push(s.value.length)
  }

  if (deduped.length === 0) return EMPTY_SECRET_MATCHER

  let oversizedKey = ''
  for (let i = 0; i < fullLengths.length; i += 1) {
    if (fullLengths[i]! > MAX_EXACT_SECRET_CHARS) oversizedKey += `${i}=${fullLengths[i]},`
  }
  const cacheKey = `${overflowed ? 'overflow' : 'exact'}:${oversizedKey}:${hashSecretList(deduped, minLen, variantFloor)}`
  const lruHit = matcherLruCache.get(cacheKey)
  if (
    lruHit &&
    lruHit.minLen === minLen &&
    lruHit.variantFloor === variantFloor &&
    sameSecretEntries(lruHit.deduped, deduped)
  ) {
    matcherLruCache.delete(cacheKey)
    matcherLruCache.set(cacheKey, lruHit)
    matcherWeakCache.set(secrets, {
      minLen,
      maxSecrets,
      variantFloor,
      rawSnapshot: secrets.map(s => ({ value: s.value, placeholder: s.placeholder })),
      matcher: lruHit.matcher,
    })
    return lruHit.matcher
  }

  const needles: string[] = []
  const spanLengths: number[] = []
  const placeholders: string[] = []
  const primarySecretIdx: number[] = []
  const sharedSecretIndices = new Map<number, number[]>()
  const needleToIdx = new Map<string, number>()
  let minNeedleLength = Infinity

  for (let si = 0; si < deduped.length; si += 1) {
    const secret = deduped[si]!
    const forms =
      secret.value.length > MAX_SECRET_VARIANT_INPUT_CHARS
        ? [secret.value]
        : getCachedEncodingVariants(secret.value, variantFloor)
    for (let fi = 0; fi < forms.length; fi += 1) {
      const variant = forms[fi]!
      const span = variant === secret.value ? fullLengths[si]! : variant.length
      const existingIdx = needleToIdx.get(variant)
      if (existingIdx !== undefined) {
        spanLengths[existingIdx] = Math.max(spanLengths[existingIdx]!, span)
        if (primarySecretIdx[existingIdx] !== si) {
          let extra = sharedSecretIndices.get(existingIdx)
          if (!extra) {
            extra = []
            sharedSecretIndices.set(existingIdx, extra)
          }
          if (!extra.includes(si)) extra.push(si)
        }
        continue
      }
      const ni = needles.length
      needleToIdx.set(variant, ni)
      needles.push(variant)
      spanLengths.push(span)
      placeholders.push(secret.placeholder)
      primarySecretIdx.push(si)
      if (variant.length < minNeedleLength) minNeedleLength = variant.length
    }
  }

  const matcher =
    needles.length === 0
      ? EMPTY_SECRET_MATCHER
      : new SecretMatcher(
          deduped,
          needles,
          spanLengths,
          placeholders,
          primarySecretIdx,
          sharedSecretIndices,
          minNeedleLength,
          overflowed,
        )

  if (matcherLruCache.size >= MAX_MATCHER_LRU_ENTRIES) {
    const oldest = matcherLruCache.keys().next().value
    if (oldest !== undefined) matcherLruCache.delete(oldest)
  }
  matcherLruCache.set(cacheKey, { minLen, variantFloor, deduped, matcher })
  matcherWeakCache.set(secrets, {
    minLen,
    maxSecrets,
    variantFloor,
    rawSnapshot: secrets.map(s => ({ value: s.value, placeholder: s.placeholder })),
    matcher,
  })
  return matcher
}
