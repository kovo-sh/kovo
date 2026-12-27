/**
 * c60-fb45f55456: the ONE kernel reading of a recorded body (pure k2 support leaf). Every reader that asks "does this
 * body name X?" (`host-part-fields.ts`, `tenancy-wire-primitives.ts`, `missing-authentication-binary-upload.ts`) decodes the sealed body text through the one
 * codec (`core/http/body-observation.ts`) and reads it here.
 *
 * Bedrock: the host never claims to have read bytes it only hashed. A body reads `mentioned` / `absent` only when every
 * leaf is observed text; any `digest` or `lossy` leaf is `unreadable` and takes the fail-closed polarity of its caller
 * (a veto counts it as a mention, an exemption never does).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { decodeRecordedBody, type BodyObservation } from '../../core/http/body-observation.ts'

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

function assertNever(x: never): never {
  throw new TypeError(`unhandled body observation: ${JSON.stringify(x)}`)
}
