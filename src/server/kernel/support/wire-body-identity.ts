/**
 * Wire-first request body identity (QA `lossy-duplicate-key`, structural close of the `x.json ?? x.text` class): two
 * sealed request bodies are the same request body only when their raw wire text binds one value. The parsed JSON view
 * is a last-wins fold, so it is never the identity on its own:
 *   - a raw text that repeats a key inside one object (`{"role":"member","role":"admin"}`) names no single value (a
 *     first-wins server reads `member`, the codec reads `admin`): `unbound`;
 *   - a number lexeme the decode does not round-trip (`1e400` -> `null`, `-0` -> `0`, `1.0`, an integer past 2^53)
 *     folds distinct wire values into one canonical form: `unbound`;
 *   - a body the codec does not decode as JSON keys on its exact wire text, in a tag no JSON canonical form can take
 *     (a leading `\u0000`, which canonical JSON always escapes), so `null` / `abc` never equal `"null"` / `"abc"`;
 *   - a body kept only pre-parsed, cut, unobservable, or past the bounded walk ceiling is `unbound`.
 * An `unbound` identity never equals any identity, itself included ({@link sameWireBody}). The text rules live in
 * `wire-text-identity.ts` (shared with the pre-seal `canonicalBodyText`).
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import type { SealedRequestBody } from '../evidence-view/custody-view.ts'
import { NO_BODY_KEY, type WireBodyIdentity, wireTextIdentity } from './wire-text-identity.ts'

/** The wire-first identity of one sealed request body (never the parsed view alone). */
export function wireBodyIdentity(body: SealedRequestBody): WireBodyIdentity {
  switch (body.kind) {
    case 'none':
      return { kind: 'bound', key: NO_BODY_KEY }
    case 'lossy':
      return { kind: 'unbound', reason: 'pre_parsed_lossy' }
    case 'unobserved':
      return { kind: 'unbound', reason: 'unobserved' }
    case 'wire':
      // The sealed view decodes `json` from this very `text` (undefined: not JSON, or past the decode ceiling).
      return wireTextIdentity(body.text, body.json)
    default:
      return assertNeverBody(body)
  }
}

/** One wire body value on both sides; an `unbound` side never matches (fail closed). */
export function sameWireBody(a: WireBodyIdentity, b: WireBodyIdentity): boolean {
  return a.kind === 'bound' && b.kind === 'bound' && a.key === b.key
}

function assertNeverBody(body: never): never {
  throw new Error(`wire-body-identity: unhandled sealed body ${JSON.stringify(body)}`)
}
