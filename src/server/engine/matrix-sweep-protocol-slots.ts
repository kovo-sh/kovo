/**
 * Redirect-id harvest for host-sent setup exchanges (`layer: engine`): a 2xx/3xx answer's `Location` /
 * `Content-Location` / followed redirect chain names the object the request just created or opened, so its path ids
 * are ingested into the `PersonaObjectLedger` for the owning persona. Pure over the response; zero I/O.
 */
import type { PersonaObjectLedger } from './persona-object-ledger.ts'

export interface SeedRedirectResponseLike {
  readonly status: number
  readonly exchangeId?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly finalUrl?: string
  readonly redirectPaths?: readonly string[]
}

const REDIRECT_AUTH_PATH_RE =
  /(?:^|\/)(?:login|signin|sign-in|signup|sign-up|logout|signout|auth|api\/auth|oauth)(?:\/|\?|$)/i

function headerCI(
  headers: Readonly<Record<string, string>> | undefined,
  name: string,
): string | undefined {
  if (!headers) return undefined
  const target = name.toLowerCase()
  for (const [k, v] of Object.entries(headers))
    if (k.toLowerCase() === target && v.trim()) return v.trim()
  return undefined
}

export function harvestSeedRedirectIds(
  ledger: PersonaObjectLedger | null | undefined,
  origin: string,
  ownerPersona: string,
  res: SeedRedirectResponseLike,
): number {
  if (!ledger || res.status < 200 || res.status >= 400) return 0
  if (res.status >= 300) {
    const loc = headerCI(res.headers, 'location') ?? headerCI(res.headers, 'x-nextjs-redirect')
    return loc
      ? ledger.ingestRedirectOrPathIds({ origin, urlOrPath: loc, ownerPersona, status: res.status })
          .length
      : 0
  }
  const finalTarget = res.finalUrl ?? headerCI(res.headers, 'content-location')
  let count = finalTarget
    ? ledger.ingestRedirectOrPathIds({
        origin,
        urlOrPath: finalTarget,
        ownerPersona,
        status: res.status,
      }).length
    : 0
  if ((!finalTarget || !REDIRECT_AUTH_PATH_RE.test(finalTarget)) && res.redirectPaths?.length) {
    for (const rp of res.redirectPaths) {
      count += ledger.ingestRedirectOrPathIds({
        origin,
        urlOrPath: rp,
        ownerPersona,
        status: res.status,
      }).length
    }
  }
  return count
}
