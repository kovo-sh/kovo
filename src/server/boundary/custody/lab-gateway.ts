/**
 * A local-lab project's API gateway (`domain/lab-gateway.ts`), registered by `kovo lab boot`, and which token goes there: the
 * sign-in browser binds it, and `buildPersonaHeader` lets no other one out.
 *
 * - Registration: only a local-lab project has one, on an origin that is already the project's own.
 * - Reading: a project that is not local-lab never has one, whatever its row holds.
 */
import { isLabProject } from '../../../domain/project-inputs.ts'
import type { z } from 'zod'
import type {
  LabGateway,
  LabGatewayTokens,
  LabPublicHeader,
  registerLabGatewaySchema,
} from '../../../domain.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { bearerToken68 } from '../../core/http/auth-credentials.ts'
import { decodeJwtClaims } from '../../core/http/jwt-claims.ts'
import type { MintedPersonaSession, PersonaCredentialFrame, TokenHolder } from './vault-bundle.ts'

/** `kovo lab boot`: replace the project's gateway. */
export function registerLabGateway(
  storage: Store,
  input: z.output<typeof registerLabGatewaySchema>,
): { id: string; kind: LabGateway['kind'] } {
  return storage.operate(input, () => {
    const project = storage.project(input.projectId)
    if (!isLabProject(project))
      throw new Error(
        'Only a local-lab project (the project kovo lab boot registers) has a lab gateway.',
      )
    const gateway: LabGateway = input.gateway
    if (gateway.kind === 'gateway') {
      const own = storage.boundaryRows
        .projectAssetOrigins(project.id)
        .some(asset => !asset.thirdParty && asset.origin === gateway.origin)
      if (!own)
        throw new Error(
          `The lab gateway ${gateway.origin} is not one of the project's own origins.`,
        )
    }
    storage.boundaryRows.setProjectLabGateway(project.id, gateway)
    storage.event(null, 'project.lab_gateway_registered', 'Lab API gateway registered.', {
      projectId: project.id,
      origin: gateway.kind === 'gateway' ? gateway.origin : null,
    })
    return { id: project.id, kind: gateway.kind }
  })
}

export function projectLabGateway(storage: Store, projectId: string): LabGateway {
  if (!isLabProject(storage.project(projectId))) return { kind: 'none' }
  return storage.boundaryRows.projectLabGateway(projectId)
}

/** The headers any signed-out visitor of the lab sends, each on the gateway's origin alone. */
export function labPublicHeadersOf(gateway: LabGateway): LabPublicHeader[] {
  if (gateway.kind === 'none') return []
  const { origin, publicHeaders } = gateway
  return publicHeaders.map(({ name, value }) => ({ origin, name, value }))
}

/** What the gateway says of an account's tokens at `origin`; `as_sent` wherever it says nothing. */
export function tokensAt(gateway: LabGateway, origin: CanonicalOrigin): LabGatewayTokens {
  return gateway.kind === 'gateway' && gateway.origin === origin
    ? gateway.tokens
    : { kind: 'as_sent' }
}

type OneAudience = Extract<LabGatewayTokens, { kind: 'audience' }>

/** The user whom `token` names, when it is one that the gateway takes; null for every other token. */
function holderOf(token: string, { issuer, audience }: OneAudience): TokenHolder | null {
  const { iss, aud, sub } = decodeJwtClaims(token) ?? {}
  const isUsers = iss === issuer && aud === audience && typeof sub === 'string' && sub !== ''
  return isUsers ? { issuer, subject: sub } : null
}

/**
 * Who an account is, from the tokens that its sign-in service, or the answer to its login, gave in this very sign-in. Undefined when
 * they name nobody or more than one user, and for a gateway that does not ask.
 */
export function namedBySignIn(
  gateway: LabGateway,
  tokens: readonly string[],
): TokenHolder | undefined {
  if (gateway.kind === 'none' || gateway.tokens.kind !== 'audience') return undefined
  const { tokens: rule } = gateway
  const named = tokens.flatMap(token => holderOf(token, rule) ?? [])
  return new Set(named.map(({ subject }) => subject)).size === 1 ? named[0] : undefined
}

/**
 * Whose tokens an account may show at the gateway. `signed_in`: those of the user whom its sign-in named, and none without one.
 * `as_given`: whomever the token names, for one that a person gave the account, or that a login still tries.
 */
export type GatewayAccount =
  | { readonly kind: 'signed_in'; readonly as: TokenHolder | undefined }
  | { readonly kind: 'as_given' }

/** The account of a session. */
export const accountOfSession = (
  session: Pick<MintedPersonaSession, 'signedInAs'> | null,
): GatewayAccount => ({ kind: 'signed_in', as: session?.signedInAs })

/** Of `tokens`, in the order Kovo saw them, the one of `account` that was issued last. */
function lastIssued(
  tokens: readonly string[],
  rule: OneAudience,
  account: GatewayAccount,
): string | null {
  const isAccounts = (token: string): boolean => {
    const holder = holderOf(token, rule)
    if (holder === null || account.kind === 'as_given') return holder !== null
    return holder.issuer === account.as?.issuer && holder.subject === account.as.subject
  }
  // An issuer counts in whole seconds: of two tokens of the same one, the later end and then the later sight say which is newer.
  const timesOf = (token: string): readonly [number, number] => {
    const { iat, exp } = decodeJwtClaims(token) ?? {}
    return [Number(iat ?? 0), Number(exp ?? 0)]
  }
  const isOlder = (one: string, than: string): boolean => {
    const [[issued, ends], [thanIssued, thanEnds]] = [timesOf(one), timesOf(than)]
    return issued < thanIssued || (issued === thanIssued && ends < thanEnds)
  }
  return tokens
    .filter(isAccounts)
    .reduce<string | null>((last, one) => (last !== null && isOlder(one, last) ? last : one), null)
}

/**
 * The one token of an account that goes to a gateway for the tokens of one user, of all `tokens` that Kovo saw. `none`: the gateway
 * has no such rule, or the account may not go there.
 */
export function gatewayTokenOf(
  gateway: LabGateway,
  allowlist: readonly string[],
  account: GatewayAccount,
  tokens: readonly string[],
):
  | { readonly kind: 'none' }
  | { readonly kind: 'bound'; readonly origin: string; readonly token: string | null } {
  if (gateway.kind === 'none' || gateway.tokens.kind !== 'audience') return { kind: 'none' }
  const { origin, tokens: rule } = gateway
  if (!allowlist.includes(origin)) return { kind: 'none' }
  return { kind: 'bound', origin, token: lastIssued(tokens, rule, account) }
}

/**
 * What of a credential leaves for `origin`: at a gateway for the tokens of one user, a bearer token of `account` and nothing beside
 * it, whichever way the account was added; everywhere else all of it. Null when nothing is left.
 */
export function frameForGateway(
  frame: PersonaCredentialFrame,
  gateway: LabGateway,
  origin: CanonicalOrigin,
  account: GatewayAccount,
): PersonaCredentialFrame | null {
  if (tokensAt(gateway, origin).kind === 'as_sent') return frame
  const header = Object.entries(frame.headers).find(
    ([name]) => name.toLowerCase() === 'authorization',
  )
  const token = header === undefined ? null : bearerToken68(header[1])
  if (header === undefined || token === null) return null
  const found = gatewayTokenOf(gateway, [origin], account, [token])
  if (found.kind === 'none' || found.token === null) return null
  return { headers: { [header[0]]: header[1] }, cookies: [], storage: null }
}
