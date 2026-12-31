/**
 * A lab's API gateway: a second first-party origin that answers the app's pages beside the app's own (Supabase's Kong, which
 * `packages/cli/src/lab-supabase.mjs` starts, or the app's Firestore, `lab-firestore.mjs`), and the public client headers Kovo
 * made up for it. Every signed-out visitor's bundle carries those, so they say nothing about who is signed in. `kovo lab boot`
 * registers the exact lines it minted; nothing ever infers one from how a value looks.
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

/**
 * Which of an account's tokens go to a gateway. `as_sent`: those a page was seen to send there. `audience`: those that `issuer`
 * (RFC 7519 §4.1.1) issued to this account's user for `audience` alone (§4.1.3), wherever the page sent them. Both are compared to the
 * letter: a session cookie of the same project has another issuer, and a list of audiences is not this one.
 */
export type LabGatewayTokens =
  | { readonly kind: 'as_sent' }
  | { readonly kind: 'audience'; readonly audience: string; readonly issuer: string }

/**
 * Under which address the app's pages call a gateway. `other`: under this origin, a public one that is never the project's own and
 * that Kovo never asks; there the app's data lies below `dataPath`, and at the gateway below the same path.
 */
export type LabGatewayCalledAs =
  | { readonly kind: 'itself' }
  | { readonly kind: 'other'; readonly origin: string; readonly dataPath: string }

interface GatewayOn {
  readonly kind: 'gateway'
  readonly origin: string
  readonly publicHeaders: readonly LabHeaderLine[]
  readonly tokens: LabGatewayTokens
  readonly calledAs: LabGatewayCalledAs
}
export type LabGateway = { readonly kind: 'none' } | GatewayOn

/** A gateway as the project's row has it: one that an older Kovo wrote does not say the last two. */
export type StoredLabGateway =
  | { readonly kind: 'none' }
  | (Omit<GatewayOn, 'tokens' | 'calledAs'> & Partial<Pick<GatewayOn, 'tokens' | 'calledAs'>>)

const AS_SENT: LabGatewayTokens = { kind: 'as_sent' }
const ITSELF: LabGatewayCalledAs = { kind: 'itself' }

export function labGatewayOf(stored: StoredLabGateway): LabGateway {
  if (stored.kind === 'none') return stored
  return { ...stored, tokens: stored.tokens ?? AS_SENT, calledAs: stored.calledAs ?? ITSELF }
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

const publicOrigin = z
  .string()
  .refine(text => URL.canParse(text) && new URL(text).origin === text, 'Enter an origin.')

/** A path as the URL standard writes it, so it holds no space and no line break. */
const urlPath = z
  .string()
  .refine(
    text => URL.canParse(text, 'http://lab') && new URL(text, 'http://lab').pathname === text,
    'Enter a path.',
  )

/** `registerLabGateway` (called by `kovo lab boot`): replace the project's gateway. An older CLI does not say the last two. */
export const registerLabGatewaySchema = z.object({
  requestId: id,
  projectId: id,
  gateway: z.discriminatedUnion('kind', [
    z.object({ kind: z.literal('none') }),
    z.object({
      kind: z.literal('gateway'),
      origin: labAssetOrigin,
      publicHeaders: z.array(headerLine),
      tokens: z
        .discriminatedUnion('kind', [
          z.object({ kind: z.literal('as_sent') }),
          z.object({
            kind: z.literal('audience'),
            audience: z.string().min(1),
            issuer: z.string().min(1),
          }),
        ])
        .default(AS_SENT),
      calledAs: z
        .discriminatedUnion('kind', [
          z.object({ kind: z.literal('itself') }),
          z.object({
            kind: z.literal('other'),
            origin: publicOrigin,
            dataPath: urlPath,
          }),
        ])
        .default(ITSELF),
    }),
  ]),
})
