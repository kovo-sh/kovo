/**
 * recall-f31f77a32d (B): the call-scoped public-veto reading of a correlated JSON-RPC batch. Pure: zero I/O, zero
 * clock, zero randomness, zero module state.
 *
 * An anonymous batch `[record.get(target) -> typed -32001 refusal, notice.list() -> public result]` used to read as a
 * public sighting of the target: its exchange-wide object ids hold the target (the REFUSED call's params) and one
 * member served. Correlated by `id`, the served member is an unrelated call. The veto is scoped out only when every
 * reading is exact and nothing served names the target:
 *   a. both the anon exchange and the probe pair every call with exactly one reply by a unique non-null `id`
 *      ({@link correlateJsonRpcBatch}), and every sealed reading of the anon reply is that one lossless reading;
 *   b. the probe's leaking calls (served, naming the target object or an owner canary in their params or result) are
 *      non-empty, and each identity (`method` + `params`) was answered in the anon batch by an error-only reply whose
 *      `error` carries a typed refusal code ({@link errorObjMatchesTypedCode}, the builder's one typed-code reading);
 *   c. no anon-served call repeats a leaking identity or names the target object or any owner canary in its params or
 *      result, and no anon `error` names either (any key / leaf, case-insensitive substring: over-approximate, so
 *      ambiguity keeps the veto);
 *   d. no exchange-level link source the builder's veto reading also reads (path + query, `link` / `location` /
 *      `content-location` / `content-disposition` response headers) names either.
 * Every text is read both raw and through {@link canonicalizeReflectionText} (zero-width / percent / `\u` / entity
 * decoding), the builder veto link reading's own canonicalization, and must be a canonicalization fixpoint (`+` read as
 * a space): the builder also canonicalizes every token it splits a text into, and a token of a non-fixpoint text can
 * decode past the whole text's reading (a malformed escape elsewhere, a second decode pass, an escape straddling a
 * delimiter), so a non-fixpoint text keeps the veto. The scope-out is never narrower than the veto links it scopes out.
 * Commit readings (`mutationMayHaveCommitted`, `servedBesideRefusal`) are untouched: this only answers "did the anon
 * exchange disclose the target", never "may it have landed".
 */
import {
  correlateJsonRpcBatch,
  sortedKeyJsonText,
} from '../../protocol/codecs/jsonrpc-reply-ids.ts'
import type {
  CorrelatedJsonRpcBatch,
  CorrelatedJsonRpcCall,
} from '../../protocol/codecs/jsonrpc-reply-ids.ts'
import { sealFactCustodyView } from '../evidence-view/custody-view.ts'
import { sealedResponseJsonReadings } from '../support/principal-planes.ts'
import { canonicalizeReflectionText } from './text-codecs.ts'
import { errorObjMatchesTypedCode } from './typed-error-code.ts'
import type { FactExchange, MintedCanaryFact } from './types.ts'

/**
 * The exchange's exactly correlated batch over its sealed wire bodies (a body kept only pre-parsed, cut or unobservable
 * reads nothing), its every sealed response JSON reading the lossless one as a JSON value (key order never counts).
 */
function exactBatchOf(f: FactExchange): CorrelatedJsonRpcBatch | null {
  if (f.transport !== 'jsonrpc') return null
  const view = sealFactCustodyView([f])
  if (view === null) return null
  const req = view.requestPayload(f),
    res = view.responsePayload(f)
  if (req.kind !== 'wire' || res.kind !== 'wire') return null
  const batch = correlateJsonRpcBatch(req.text, res.text)
  if (batch === null) return null
  const sealed = sealedResponseJsonReadings(f)
  if (sealed.kind !== 'read') return null
  // Object member order is no JSON value difference: a stored reading's key order never flips the comparison.
  const want = sortedKeyJsonText(batch.reply)
  return sealed.readings.every(r => sortedKeyJsonText(r) === want) ? batch : null
}

/**
 * A text read raw and canonicalized (the builder veto link reading's two readings), each lower-cased; `null` unless the
 * text is a canonicalization fixpoint (no malformed escape, nothing left to decode but `+` -> space). Every substring
 * of a fixpoint text decodes to its own `+` -> space reading, a substring of the canonical one, so the builder's
 * per-token canonical readings stay covered; any other text may decode a token past both readings.
 */
function readingsOf(t: string): string[] | null {
  const c = canonicalizeReflectionText(t)
  return c.malformed || c.text !== t.replaceAll('+', ' ')
    ? null
    : [t.toLowerCase(), c.text.toLowerCase()]
}

/**
 * Every object key and scalar leaf of a JSON value, read by {@link readingsOf} (iterative: no recursion depth); `null`
 * when any key or string leaf is no canonicalization fixpoint.
 */
function textsOf(root: unknown): string[] | null {
  const out: string[] = []
  const stack: unknown[] = [root]
  while (stack.length > 0) {
    const v = stack.pop()
    if (typeof v === 'string') {
      const r = readingsOf(v)
      if (r === null) return null
      out.push(...r)
    } else if (typeof v === 'number') out.push(String(v).toLowerCase())
    else if (Array.isArray(v)) for (const x of v as unknown[]) stack.push(x)
    else if (v !== null && typeof v === 'object')
      for (const [k, x] of Object.entries(v)) {
        const r = readingsOf(k)
        if (r === null) return null
        out.push(...r)
        stack.push(x)
      }
  }
  return out
}

/** The exchange-level (not call-scoped) link sources the builder veto link reading also reads (`null`: not fixpoint). */
const exchangeLinkTexts = (f: FactExchange): string[] | null => {
  const h = f.responseHeaders
  return textsOf(
    [f.pathAndQuery, h.link, h.location, h['content-location'], h['content-disposition']].filter(
      (v): v is string => typeof v === 'string',
    ),
  )
}

/**
 * What a call disclosed: a served call's `[method, params]` and result (read as JSON values, never an escaped
 * serialization), or an errored call's `error` record.
 */
const disclosedTexts = (c: CorrelatedJsonRpcCall): string[] | null =>
  textsOf(c.reply.kind === 'served' ? [c.call, c.reply.result] : c.reply.error)

/**
 * Whether the anon JSON-RPC batch `anon` is no public sighting of `targetObjectId` for `probe` (above). `false` keeps
 * the veto on every unreadable, uncorrelated or ambiguous shape.
 */
export function jsonRpcBatchVetoScopedOut(
  anon: FactExchange,
  probe: FactExchange,
  targetObjectId: string,
  canaries: readonly MintedCanaryFact[],
): boolean {
  const needles = [targetObjectId, ...canaries.map(c => c.value)].map(n => n.trim().toLowerCase())
  if (needles[0] === '') return false
  // May name: a text that is no canonicalization fixpoint (`null`) names over-approximately (keeps the veto).
  const named = (texts: readonly string[] | null): boolean =>
    texts === null || texts.some(t => needles.some(n => t.includes(n)))
  const names = (c: CorrelatedJsonRpcCall): boolean => named(disclosedTexts(c))
  if (named(exchangeLinkTexts(anon))) return false
  const a = exactBatchOf(anon),
    p = exactBatchOf(probe)
  if (a === null || p === null) return false
  const leaking = new Set(
    p.calls.filter(c => c.reply.kind === 'served' && names(c)).map(c => c.identity),
  )
  if (leaking.size === 0) return false
  const refused = new Set(
    a.calls
      .filter(c => c.reply.kind === 'errored' && errorObjMatchesTypedCode(c.reply.error, 'any'))
      .map(c => c.identity),
  )
  if (![...leaking].every(id => refused.has(id))) return false
  return a.calls.every(c => !names(c) && (c.reply.kind === 'errored' || !leaking.has(c.identity)))
}
