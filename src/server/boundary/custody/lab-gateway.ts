/**
 * A local-lab project's API gateway (`domain/lab-gateway.ts`), registered by `kovo lab boot`, and which token goes there: the
 * sign-in browser binds it, and `buildPersonaHeader` lets no other one out.
 *
 * - Registration: only a local-lab project has one, on an origin that is already the project's own.
 * - Reading: a project that is not local-lab never has one, whatever its row holds.
 */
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
import type { PersonaCredentialFrame } from './vault-bundle.ts'

/** `kovo lab boot`: replace the project's gateway. */
export function registerLabGateway(
  storage: Store,
  input: z.output<typeof registerLabGatewaySchema>,
): { id: string; kind: LabGateway['kind'] } {
  return storage.operate(input, () => {
    const project = storage.project(input.projectId)
    if (project.environment !== 'local-lab')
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
  if (storage.project(projectId).environment !== 'local-lab') return { kind: 'none' }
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

/** Whether a token names `audience` as its own, alone or among others (RFC 7519 §4.1.3). */
export function isIssuedFor(token: string, audience: string): boolean {
  const named = decodeJwtClaims(token)?.aud
  return Array.isArray(named) ? named.includes(audience) : named === audience
}

/**
 * The one token of an account that goes to a gateway which takes those of one audience: of all `tokens`, in the order Kovo saw
 * them, the one that lasts longest. `none`: the gateway has no such rule, or the account may not go there.
 */
export function gatewayTokenOf(
  gateway: LabGateway,
  allowlist: readonly string[],
  tokens: Iterable<string>,
):
  | { readonly kind: 'none' }
  | { readonly kind: 'bound'; readonly origin: string; readonly token: string | null } {
  if (gateway.kind === 'none' || gateway.tokens.kind !== 'audience') return { kind: 'none' }
  const { origin, tokens: rule } = gateway
  if (!allowlist.includes(origin)) return { kind: 'none' }
  const endOf = (token: string): number => Number(decodeJwtClaims(token)?.exp ?? 0)
  const token = [...tokens]
    .filter(one => isIssuedFor(one, rule.audience))
    .reduce<string | null>(
      (best, one) => (best !== null && endOf(best) > endOf(one) ? best : one),
      null,
    )
  return { kind: 'bound', origin, token }
}

/**
 * What of a credential leaves for `origin`: at a gateway that takes the tokens of one audience a bearer token of that audience
 * and nothing beside it, whichever way the account was added; everywhere else all of it. Null when nothing is left.
 */
export function frameForGateway(
  frame: PersonaCredentialFrame,
  gateway: LabGateway,
  origin: CanonicalOrigin,
): PersonaCredentialFrame | null {
  const tokens = tokensAt(gateway, origin)
  if (tokens.kind === 'as_sent') return frame
  const header = Object.entries(frame.headers).find(
    ([name]) => name.toLowerCase() === 'authorization',
  )
  const token = header === undefined ? null : bearerToken68(header[1])
  if (header === undefined || token === null || !isIssuedFor(token, tokens.audience)) return null
  return { headers: { [header[0]]: header[1] }, cookies: [], storage: null }
}
