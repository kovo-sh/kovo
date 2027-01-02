/**
 * Request-broker cookie codec helpers (pure): Set-Cookie header -> jar entries, `Cookie` header pairs, RFC-6265 default
 * cookie paths, and the Vault-vs-jar cookie precedence rule. Split out of `broker-jar.ts`, which re-exports them.
 */
import type { IncomingHttpHeaders } from 'node:http'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import type { ResolvedPersona } from '../custody/vault.ts'
import {
  custodyCookieOfRecord,
  recordedDomainOf,
  recordOfCustodyCookie,
} from '../custody/session-snapshot-codec.ts'
import { cookieValueStrength } from '../identity/cookie-ablation.ts'
import { cookieCodec } from '../auth/auth-credential-codec.ts'
import type { CustodyCookie } from '../custody/persona-session-snapshot.ts'
import { epochMs } from '../custody/persona-session-snapshot.ts'
import type { JarCookieEntry, SessionJar } from './broker-jar-types.ts'
import { custodySetCookieLines } from '../custody/set-cookie-lines.ts'
import { isTrustworthyCookieOrigin } from '../custody/vault-bundle.ts'
import { cookiePathMatches, cookieSlotDomain } from '../../core/http/cookie-scope.ts'
import {
  cookieExpired,
  cookieHeaderPairs,
  jarCookieRidesToOrigin,
  jarredCookieAdmits,
  moreSpecificCookiePath,
} from './broker-hop-cookies.ts'

/** A cookie's stored path: an absolute `Path` verbatim (`/app/` never reaches `/app`), else the default path. */
export function normalizeCookiePath(rawPath: string | undefined, requestPathname: string): string {
  return cookieCodec.defaultPath(rawPath, requestPathname)
}

const PARTITIONED_KEY_SUFFIX = '\0partitioned'

export function parseSetCookieHeaderEntries(
  headers: IncomingHttpHeaders,
  requestUrl: URL,
): Array<{ action: 'set' | 'delete'; entry: JarCookieEntry }> {
  const out: Array<{ action: 'set' | 'delete'; entry: JarCookieEntry }> = []
  const now = Date.now()
  for (const line of custodySetCookieLines(headers['set-cookie'])) {
    const parsed = cookieCodec.parseSetCookie(line, requestUrl, now)
    if (!parsed) continue
    const { name, value, hostOnly, domain, secure, httpOnly, expiresAt } = parsed
    const path = normalizeCookiePath(parsed.path, requestUrl.pathname)
    const until = epochMs(expiresAt)
    // Host-only keys are scoped to the issuing host on every port (RFC 6265 §8.5, §5.3 step 11); Domain keys are
    // shared across in-scope subdomains (`app.` <-> `api.`) inside the same session jar.
    const scopeKey = `${hostOnly ? 'host' : 'domain'}:${domain}`
    // A CHIPS cookie and an unpartitioned one of the same name are two cookies (a clear of one keeps the other).
    const partition = parsed.partitioned ? PARTITIONED_KEY_SUFFIX : ''
    out.push({
      action: parsed.expired ? 'delete' : 'set',
      entry: {
        key: `${scopeKey}\0${path}\0${name}${partition}`,
        origin: requestUrl.origin,
        cookie: {
          name,
          value,
          scope: hostOnly ? { kind: 'host_only', host: domain } : { kind: 'domain', domain },
          path,
          secure,
          httpOnly,
          sameSite: { kind: 'wire_attested', issued: parsed.sameSite ?? 'omitted' },
          partition: parsed.partitioned ? { kind: 'declared' } : { kind: 'none' },
          lifetime: until === null ? { kind: 'session' } : { kind: 'until', at: until },
        },
        liveSeeded: false,
        setAt: now,
        heldSince: now,
        rotatedFromResponse: true,
        vaultWrite: { kind: 'none' },
        writeCount: 0,
      },
    })
  }
  return out
}

/** `Cookie` header pairs, first-wins on a repeated name (RFC 6265 §5.4: the most specific path is sent first). */
export function parseCookieHeaderPairs(headerValue: string): Map<string, string> {
  const out = new Map<string, string>()
  for (const [name, value] of cookieHeaderPairs(headerValue))
    if (!out.has(name)) out.set(name, value)
  return out
}

export function personaVaultUpdatedAtMs(persona: ResolvedPersona | undefined): number {
  if (!persona) return 0
  return Math.max(
    persona.session?.updatedAt ?? 0,
    persona.sessionMtimeMs ?? 0,
    persona.secretMtimeMs ?? 0,
  )
}

export function jarCookieSupersedesVault(
  entry: JarCookieEntry,
  vaultValue: string,
  vaultUpdatedAtMs: number,
  jarVaultRefreshedAtMs: number,
): boolean {
  if (!entry.rotatedFromResponse) return false
  if (entry.cookie.value === vaultValue) return false
  if (entry.vaultWrite.kind === 'none' || entry.vaultWrite.vaultValue !== vaultValue) return false
  if (jarVaultRefreshedAtMs > 0 && entry.setAt < jarVaultRefreshedAtMs) return false
  if (vaultUpdatedAtMs > 0 && Math.floor(vaultUpdatedAtMs) > entry.setAt) return false
  return true
}

/**
 * Whether a request SENT another value than the vault's for a cookie `vaultHeaders` carries (a jar rotation superseded
 * it), so the request's rejection says nothing about the vault's own cookie.
 */
export function jarSupersededVaultCookie(
  sent: ReadonlyMap<string, string>,
  vaultHeaders: HeaderBag,
): boolean {
  const vault = parseCookieHeaderPairs(headerCI(vaultHeaders, 'cookie'))
  return [...vault].some(([name, value]) => sent.has(name) && sent.get(name) !== value)
}

/**
 * How late `entry` leaves a full jar (higher = later): session custody the server or app marks structurally (`HttpOnly`,
 * a rotation of a persona Vault cookie, a double-submit carrier) outlasts every other cookie, which rank by value shape.
 */
export function cookieRetentionRank(
  entry: JarCookieEntry,
  csrfCarriers: ReadonlySet<string>,
): number {
  const { httpOnly, name, value } = entry.cookie
  const custody = httpOnly || entry.vaultWrite.kind !== 'none' || csrfCarriers.has(name)
  return custody ? 4 : cookieValueStrength(value)
}

/** The live, page-readable (non-HttpOnly) jar cookies riding to `parsed`, as a page there observes them. */
export function pageReadableCookiesOf(
  entries: Iterable<JarCookieEntry>,
  parsed: URL,
): CustodyCookie[] {
  const now = Date.now()
  return [...entries]
    .filter(
      entry =>
        !entry.cookie.httpOnly &&
        jarredCookieAdmits(entry, parsed) &&
        !cookieExpired(entry.cookie, now) &&
        jarCookieRidesToOrigin(entry.cookie, parsed),
    )
    .map(({ cookie }) => asPageCookie(cookie, parsed))
}

/** A lab origin's `Secure` cookie rides plain HTTP: the page only observes it without the attribute. */
const asPageCookie = (cookie: CustodyCookie, origin: URL): CustodyCookie =>
  cookie.secure && !isTrustworthyCookieOrigin(origin) ? { ...cookie, secure: false } : cookie

/**
 * The cookies `persona`'s own credential holds: its issued session-bundle cookies (recorded attributes kept), else, for
 * a static cookie-file persona whose `originAllowlist` admits the target origin (the broker's own gate), its operator
 * `Cookie` pairs as host-only cookies on the target host (no attribute is invented).
 */
function vaultCookiesFor(persona: ResolvedPersona, target: URL): readonly CustodyCookie[] {
  const issued = persona.session?.bundle?.cookies ?? []
  if (issued.length > 0 || persona.authKind !== 'cookie') return issued.map(custodyCookieOfRecord)
  if (!persona.originAllowlist.includes(target.origin)) return []
  return [...parseCookieHeaderPairs(persona.secret)].map(([name, value]) =>
    custodyCookieOfRecord({ name, value, domain: target.hostname, path: '/' }),
  )
}

/**
 * Whether the server cleared `cookie`'s own slot in `jar` (name, scope, path and CHIPS partition) and set none since. A
 * clear names its login by the vault value it took away: when `vault` holds that value no more, it speaks of an earlier one.
 */
function jarCleared(
  jar: Pick<SessionJar, 'cookies' | 'cleared'>,
  cookie: CustodyCookie,
  vault: readonly CustodyCookie[],
): boolean {
  const partition = cookie.partition.kind === 'none' ? '' : PARTITIONED_KEY_SUFFIX
  const domain = cookieSlotDomain(recordedDomainOf(cookie))
  return [...jar.cleared].some(
    ([key, { slot, vaultWrite }]) =>
      !jar.cookies.has(key) &&
      slot.name === cookie.name &&
      slot.path === cookie.path &&
      cookieSlotDomain(slot.domain) === domain &&
      key.endsWith(`\0${slot.path}\0${slot.name}${partition}`) &&
      (vaultWrite.kind === 'none' ||
        vault.some(v => v.name === slot.name && v.value === vaultWrite.vaultValue)),
  )
}

/**
 * Whether a server write of `written` replaces the `held` vault cookie (`cookieCodec.merge`'s rule): the same slot (name,
 * scope, path and CHIPS partition), or a held `Cookie` request pair, whose scope and partition were never observed. A
 * same-name twin in another slot stays, as in a browser.
 */
function replacesVaultCookie(written: CustodyCookie, held: CustodyCookie): boolean {
  if (held.name !== written.name || held.path !== written.path) return false
  const slot = (cookie: CustodyCookie) => cookieCodec.jarKey(recordOfCustodyCookie(cookie))
  return held.sameSite.kind === 'unknown' || slot(held) === slot(written)
}

/**
 * The cookies a browser holds for `persona`'s session at `target`, `HttpOnly` ones included: the vault's, overlaid with
 * `jar` under the hop merge's rule (`mergeHopCookies`). A server rotation (`jarCookieSupersedesVault`) replaces the vault
 * cookie of its own slot, a jar cookie the vault outranks where it rides is left out, and a slot the server cleared is
 * dropped. Every path is kept, and `Secure` / `SameSite` are left to the browser's own send-time decision.
 */
export function overlaidPersonaCookies(
  persona: ResolvedPersona,
  jar: Pick<SessionJar, 'cookies' | 'cleared' | 'vaultRefreshedAt'> | undefined,
  target: URL,
): readonly CustodyCookie[] {
  const issued = vaultCookiesFor(persona, target)
  if (jar === undefined) return issued
  const vault = issued.filter(cookie => !jarCleared(jar, cookie, issued))
  const now = Date.now()
  const updatedAt = personaVaultUpdatedAtMs(persona)
  const rotated = new Set<CustodyCookie>()
  const live: CustodyCookie[] = []
  for (const entry of jar.cookies.values()) {
    const { cookie } = entry
    if (!jarredCookieAdmits(entry, target) || cookieExpired(cookie, now)) continue
    const riding = vault.filter(
      v =>
        v.name === cookie.name &&
        jarredCookieAdmits({ cookie: v }, target) &&
        cookiePathMatches(cookie.path, v.path),
    )
    // The one value a hop to the jar cookie's path takes from the vault: the longest path, first on a tie.
    const presented = riding.reduce<CustodyCookie | undefined>(
      (best, v) => (best && !moreSpecificCookiePath(v.path, best.path) ? best : v),
      undefined,
    )
    if (
      presented !== undefined &&
      !jarCookieSupersedesVault(entry, presented.value, updatedAt, jar.vaultRefreshedAt)
    )
      continue
    live.push(cookie)
    for (const v of riding) if (replacesVaultCookie(cookie, v)) rotated.add(v)
  }
  return [...vault.filter(cookie => !rotated.has(cookie)), ...live]
}
