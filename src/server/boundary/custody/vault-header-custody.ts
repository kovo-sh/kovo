/**
 * Which values of a sign-in's session headers are secrets, and at which tier (`SignInHeaderCustody`). A qualified
 * (minted) header and every value it held before are credentials whatever their shape. A required header that is none (a
 * tenant selector) is a companion: it rides beside the persona's credential unless the caller sent its own, and is never
 * a needle. Values only an older session file recorded (`issuedHeaders`) go through the shape gate.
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

/** Every credential value of the session's qualified headers, current and retired. */
export function headerCredentialValues(session: HeaderCustodySession): string[] {
  return [...new Set([...mintedHeaderValues(session), ...(session.headerCustody?.retired ?? [])])]
}

/** Issued values of an older session file, except those of a header it had qualified. */
export function undecidedIssuedValues(
  issued: Readonly<Record<string, Readonly<Record<string, string>>>>,
  custody: SignInHeaderCustody | undefined,
): string[] {
  return Object.entries(issued).flatMap(([origin, headers]) => {
    const minted = new Set(custody?.minted[origin]?.map(name => name.toLowerCase()))
    // Beside a qualified header the others were told apart from it: selectors, never needles.
    return minted.size > 0 ? [] : Object.values(headers)
  })
}

/** Values of the headers a session recorded as companions: public request state, never needles. */
export const companionValues = ({ headerCustody }: HeaderCustodySession): string[] =>
  Object.values(headerCustody?.companions ?? {}).flatMap(headers => Object.values(headers))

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
 * The custody to write with `next` over `prior`: every credential value `prior` held is retired unless `next` still
 * sends it. Undefined when neither session ever qualified a header.
 */
export function rollHeaderCustody(
  prior: HeaderCustodySession | null,
  next: HeaderCustodySession,
): SignInHeaderCustody | undefined {
  if (!prior?.headerCustody && !next.headerCustody) return undefined
  const current = new Set(mintedHeaderValues(next))
  const held = [...headerCredentialValues(prior ?? {}), ...headerCredentialValues(next)]
  return {
    minted: next.headerCustody?.minted ?? {},
    companions: next.headerCustody?.companions ?? {},
    retired: [...new Set(held)].filter(value => !current.has(value)),
  }
}
