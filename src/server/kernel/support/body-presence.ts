/**
 * c60-fb45f55456: the ONE kernel reading of a recorded body (pure k2 support leaf). Every reader that asks "does this
 * body name X?" (`object-binding-prg-mention.ts`, `tenancy-wire-primitives.ts`, `object-binding-controls.ts`,
 * `object-binding-types.ts`, `missing-authentication-binary-upload.ts`) decodes the sealed body text through the one
 * codec (`core/http/body-observation.ts`) and reads it here.
 *
 * Bedrock: the host never claims to have read bytes it only hashed. A body reads `mentioned` / `absent` only when every
 * leaf is observed text; any `digest` or `lossy` leaf is `unreadable` and takes the fail-closed polarity of its caller
 * (a veto counts it as a mention, an exemption never does).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { decodeRecordedBody, type BodyObservation } from '../../core/http/body-observation.ts'

/** A sealed request body (`object-address-planes.ts` `AddressRequest.body`; spelled here: that module reads this one). */
type SealedRequestBody = string | null | { readonly kind: 'pre_parsed_lossy' }
/** A folded request header plane (`object-address-planes.ts` `FoldedHeaderPlane`). */
type FoldedHeaders =
  | { readonly kind: 'folded'; readonly entries: ReadonlyMap<string, string> }
  | { readonly kind: 'duplicate_key' }

export type BodyPresence = 'mentioned' | 'absent' | 'unreadable'

/** The observed text of a body (its text leaves in order), or `null` when any leaf is unobserved (digest / lossy). */
export function observedBodyText(obs: BodyObservation): string | null {
  switch (obs.kind) {
    case 'text':
      return obs.text
    case 'digest':
    case 'lossy':
      return null
    case 'parts': {
      let out = ''
      for (const part of obs.parts) {
        const text = observedBodyText(part)
        if (text === null) return null
        out += text
      }
      return out
    }
    default:
      return assertNever(obs)
  }
}

/** The observed text of a sealed body text (`null`: unobservable, or some leaf only hashed / lossy). */
export const sealedBodyText = (text: string | null): string | null =>
  text === null ? null : observedBodyText(decodeRecordedBody(text))

/**
 * Whether `obs` names `needle` under the caller's reading `carries`: `unreadable` whenever any leaf is unobserved,
 * whatever the observed text around it says.
 */
export function bodyPresence(
  obs: BodyObservation,
  needle: string,
  carries: (text: string, needle: string) => boolean,
): BodyPresence {
  const text = observedBodyText(obs)
  if (text === null) return 'unreadable'
  return carries(text, needle) ? 'mentioned' : 'absent'
}

/** The observation of a sealed request body (`null`: none sent; a pre-parsed-only record is `lossy`). */
export function requestBodyObservation(body: SealedRequestBody): BodyObservation | null {
  if (body === null) return null
  return typeof body === 'string' ? decodeRecordedBody(body) : PRE_PARSED
}

/**
 * Every raw text plane of a request (its target, its observed body text when it sent one, every header value), or
 * `null` when one cannot be read: a repeated header, or a body with any unobserved (digest-only / lossy) leaf.
 */
export function requestTextPlanes(req: {
  readonly target: string
  readonly headers: FoldedHeaders
  readonly body: SealedRequestBody
}): readonly string[] | null {
  if (req.headers.kind === 'duplicate_key') return null
  const obs = requestBodyObservation(req.body)
  const body = obs === null ? '' : observedBodyText(obs)
  if (body === null) return null
  return [req.target, ...(obs === null ? [] : [body]), ...req.headers.entries.values()]
}

const PRE_PARSED: BodyObservation = Object.freeze({ kind: 'lossy', reason: 'pre_parsed' })

function assertNever(x: never): never {
  throw new TypeError(`unhandled body observation: ${JSON.stringify(x)}`)
}
