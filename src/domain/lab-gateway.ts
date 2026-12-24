/**
 * A lab's API gateway: a second first-party origin the app's pages call beside the app's own (Supabase's Kong, which
 * `packages/cli/src/lab-supabase.mjs` starts), and the public client headers Kovo made up for it. Every signed-out visitor's
 * bundle carries those, so they say nothing about who is signed in. `kovo lab boot` registers the exact lines it minted;
 * nothing ever infers one from how a value looks.
 *
 * A gateway shows no page: it is in scope like the app, and never where a sign-in starts or is checked.
 */
import { z } from 'zod'
import { id } from './primitives.ts'
import { labAssetOrigin } from './project-inputs.ts'

/** One request header line, exactly as the app's public client sends it. */
export interface LabHeaderLine {
  readonly name: string
  readonly value: string
}

export type LabGateway =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'gateway'
      readonly origin: string
      readonly publicHeaders: readonly LabHeaderLine[]
    }

/** A {@link LabHeaderLine} that is public on `origin` alone. */
export interface LabPublicHeader extends LabHeaderLine {
  readonly origin: string
}

const headerLine = z.object({
  // @syntactic-regex: rfc RFC 9110 §5.6.2 field-name token
  name: z.string().regex(/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/),
  // @syntactic-regex: rfc RFC 9110 §5.5 field-value of visible ASCII and inner spaces
  value: z.string().regex(/^[\x21-\x7e]+(?: [\x21-\x7e]+)*$/),
})

/** `registerLabGateway` (called by `kovo lab boot`): replace the project's gateway. */
export const registerLabGatewaySchema = z.object({
  requestId: id,
  projectId: id,
  gateway: z.discriminatedUnion('kind', [
    z.object({ kind: z.literal('none') }),
    z.object({
      kind: z.literal('gateway'),
      origin: labAssetOrigin,
      publicHeaders: z.array(headerLine),
    }),
  ]),
})
