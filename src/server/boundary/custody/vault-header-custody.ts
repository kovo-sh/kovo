/**
 * Which values of a sign-in's session headers are secrets, and at which tier (`SignInHeaderCustody`). A qualified
 * (minted) header, every value it held before and every other value a sign-in issued are primary needles whatever their
 * shape: an unproven or left-out header may still be a live token. A required header that is no credential (a tenant
 * selector) is a companion: it rides beside the persona's credential unless the caller sent its own. It is redacted too,
 * because a static key cannot be told from a selector; a selector the operator declares (`tenantRef`) stays readable.
 */
import type { SignInHeaderCustody } from './custody-manifest-schema.ts'
import type { MintedPersonaSession } from './vault-bundle.ts'
import type { ResolvedPersona } from './vault-types.ts'

type HeaderCustodySession = Pick<Partial<MintedPersonaSession>, 'bundle' | 'headerCustody'>

type HeaderEntry = readonly [name: string, value: string]

/** The headers the session qualified, per origin: their current values live in its bundle attachments. */
export function heldHeaders({
  bundle,
  headerCustody,
}: HeaderCustodySession): Map<string, HeaderEntry[]> {
  const held = new Map<string, HeaderEntry[]>()
  for (const { origin, headers } of bundle?.attachments ?? []) {
    const minted = new Set(headerCustody?.minted[origin]?.map(name => name.toLowerCase()))
    for (const [name, value] of Object.entries(headers ?? {}))
      if (minted.has(name.toLowerCase()) && value)
        held.set(origin, [...(held.get(origin) ?? []), [name, String(value)]])
  }
  return held
}

const mintedHeaderValues = (session: HeaderCustodySession): string[] =>
  [...heldHeaders(session).values()].flat().map(([, value]) => value)

/** The values of the headers the session's requests carry: qualified ones and companions. */
const sentHeaderValues = (session: HeaderCustodySession): string[] => [
  ...mintedHeaderValues(session),
  ...Object.values(session.headerCustody?.companions ?? {}).flatMap(headers =>
    Object.values(headers),
  ),
]

/** Every value the session's sign-ins issued, sent and retired: all primary needles. */
export function issuedHeaderValues(session: HeaderCustodySession): string[] {
  return [...new Set([...sentHeaderValues(session), ...(session.headerCustody?.retired ?? [])])]
}

/** The companion headers `persona`'s requests to `url` need; one it declares a routing header for has that value. */
export function personaCompanionHeaders(
  persona: Pick<ResolvedPersona, 'session' | 'routingHeaders'>,
  url: URL,
): HeaderEntry[] {
  const routed = new Map(
    Object.entries(persona.routingHeaders ?? {}).map(([name, value]) => [
      name.toLowerCase(),
      value,
    ]),
  )
  return Object.entries(persona.session?.headerCustody?.companions[url.origin] ?? {}).map(
    ([name, value]) => [name, routed.get(name.toLowerCase()) ?? value],
  )
}

/**
 * The companion headers of `persona` a request to `url` that carries `sent` still lacks. A caller's own value always
 * stays, so a probe that names another tenant is sent as it is; these are ordinary headers, not vault custody.
 */
export function missingCompanionHeaders(
  sent: Iterable<string>,
  persona: Pick<ResolvedPersona, 'session' | 'routingHeaders'>,
  url: URL,
): HeaderEntry[] {
  const names = new Set([...sent].map(name => name.toLowerCase()))
  return personaCompanionHeaders(persona, url).filter(([name]) => !names.has(name.toLowerCase()))
}

/**
 * The custody to write with `next` over `prior`: every issued value `prior` held is retired unless `next` still sends
 * it. Undefined when neither session has any custody.
 */
export function rollHeaderCustody(
  prior: HeaderCustodySession | null,
  next: HeaderCustodySession,
): SignInHeaderCustody | undefined {
  if (!prior?.headerCustody && !next.headerCustody) return undefined
  const current = new Set(sentHeaderValues(next))
  const held = [...issuedHeaderValues(prior ?? {}), ...issuedHeaderValues(next)]
  return {
    minted: next.headerCustody?.minted ?? {},
    companions: next.headerCustody?.companions ?? {},
    retired: [...new Set(held)].filter(value => !current.has(value)),
  }
}
