/**
 * Which values of a sign-in's session headers are secrets, and at which tier (`SignInHeaderCustody`). A qualified
 * (minted) header and every value it held before are credentials whatever their shape. A header the sign-in was issued
 * (`issuedHeaders`) but never qualified may be a tenant selector, so its value only ever goes through the shape gate.
 */
import type { SignInHeaderCustody } from './custody-manifest-schema.ts'
import type { MintedPersonaSession } from './vault-bundle.ts'

type HeaderCustodySession = Pick<
  Partial<MintedPersonaSession>,
  'bundle' | 'headerCustody' | 'issuedHeaders'
>

/** The current values of the session's qualified headers: they live in its bundle attachments, by origin. */
function mintedHeaderValues({ bundle, headerCustody }: HeaderCustodySession): string[] {
  return (bundle?.attachments ?? []).flatMap(({ origin, headers }) => {
    const minted = new Set(headerCustody?.minted[origin]?.map(name => name.toLowerCase()))
    return Object.entries(headers ?? {}).flatMap(([name, value]) =>
      minted.has(name.toLowerCase()) && value ? [String(value)] : [],
    )
  })
}

/** Every credential value of the session's qualified headers, current and retired. */
export function headerCredentialValues(session: HeaderCustodySession): string[] {
  return [...new Set([...mintedHeaderValues(session), ...(session.headerCustody?.retired ?? [])])]
}

/** Issued values split by whether their origin qualified a header, which shows the others there to be selectors. */
function issuedValues(session: HeaderCustodySession, qualified: boolean): string[] {
  const minted = session.headerCustody?.minted ?? {}
  return Object.entries(session.issuedHeaders ?? {}).flatMap(([origin, headers]) => {
    const names = new Set(minted[origin]?.map(name => name.toLowerCase()))
    if (names.size > 0 !== qualified) return []
    return Object.entries(headers).flatMap(([name, value]) =>
      names.has(name.toLowerCase()) ? [] : [value],
    )
  })
}

/** Issued values nothing tells apart from a credential: no header of their origin was qualified. */
export const undecidedIssuedValues = (session: HeaderCustodySession): string[] =>
  issuedValues(session, false)

/** Issued values beside a qualified header of the same origin: selectors, never needles. */
export const selectorIssuedValues = (session: HeaderCustodySession): string[] =>
  issuedValues(session, true)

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
