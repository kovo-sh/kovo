/**
 * PRG (`POST -> 302 / 303 + Location`) owner setups for host-brokered tenancy choreography (`layer: verify`).
 *
 * Prove-mode `kovo.http` never follows redirects, so a server-rendered create answers its owner setup with a 302 / 303
 * instead of a 2xx. A 3xx alone never proves the object exists: a login redirect, or a failed-create redirect back to
 * the form, answers the same way. The owner setup carrying a seed `victimCanary` therefore binds ONLY when a later
 * readback attests the created state, with every condition below met (attested host values only, never vocabulary):
 *   - the setup is a 302 / 303 answer to a non-read operation, sent by an authenticated tenant persona outside the
 *     probe tag, and its request carries the mint;
 *   - the proving readback is a later 2xx read operation by the SAME persona + credential + tenant, outside the probe
 *     tag, whose response returns the canary while its own request never carries it (no reflection);
 *   - it is not the first exchange on that credential after the setup: a failed create that redirects back to the form
 *     can replay its submitted input from one-shot session flash for exactly one follow-up request;
 *   - no other persona or credential sent the canary before that readback (nobody else could have planted it).
 * The setup stays the mint exchange (the host never forges one); the untouched kernel judges every anchor and probe.
 * `createdLocationDocument` is the ONE `kovo.adopt` view of a created-object `Location` (`201 Created` or PRG).
 */
import { HEADER_VALUE_CEILING_CHARS } from '../../boundary/transport/broker-response-custody.ts'
import {
  exchangeNamesCreatedLocation,
  type CreatedLocation,
} from '../../kernel/support/typed-outcome.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  decodedRequestOf,
  isHttp2xx,
  isTenantAttributedActor,
  pathSegmentsOf,
  stepOf,
} from './prove-request-targets.ts'

/** The host mint fields the PRG binding reads: the opaque handle the script sent and its substituted plaintext. */
interface SeedMint {
  readonly handle: string
  readonly plaintext: string
}

/** RFC 9110 §15.4.3 / §15.4.4: the redirects a user agent follows with a GET after a form POST (the PRG pattern). */
const isPrgRedirect = (status: number): boolean => status === 302 || status === 303

/** The request carries the mint: its handle was substituted into it, or its plaintext appears verbatim on the wire. */
function requestCarries(ex: RecordedProveExchange, mint: SeedMint): boolean {
  if (ex.usedHandles.includes(mint.handle)) return true
  const wire = [ex.pathAndQuery, ex.requestBody ?? '', ...Object.values(ex.requestHeaders)]
  return wire.some(text => text.includes(mint.plaintext))
}

const sameCredential = (a: RecordedProveExchange, b: RecordedProveExchange): boolean =>
  a.actorPersona === b.actorPersona &&
  a.credentialFingerprint === b.credentialFingerprint &&
  a.actorTenant === b.actorTenant

/** The owner readback proving a PRG setup created the canary-bearing object, or `undefined` (fail closed). */
function provingReadbackOf<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  setup: E,
  mint: SeedMint,
): E | undefined {
  const later = exchanges
    .filter(e => e.seq > setup.seq && sameCredential(e, setup))
    .sort((a, b) => a.seq - b.seq)
  // Index 0 is the one request a flashed failed-create form can replay its submitted input into.
  const proof = later.find(
    (e, i) =>
      i > 0 &&
      e.roleTag !== 'probe' &&
      isHttp2xx(e.status) &&
      decodedRequestOf(e).isReadOperation &&
      !requestCarries(e, mint) &&
      e.responseBody.includes(mint.plaintext),
  )
  if (!proof) return undefined
  const foreign = exchanges.some(
    e => e.seq < proof.seq && requestCarries(e, mint) && !sameCredential(e, setup),
  )
  return foreign ? undefined : proof
}

/**
 * The latest owner PRG setup (302 / 303) that carried `mint` and that a later owner readback proves created it; the
 * caller binds the mint to that setup exchange. `undefined` when no readback attests the created canary.
 */
export function redirectCreatedSetupOf<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  mint: SeedMint,
): E | undefined {
  const setups = exchanges.filter(
    e =>
      isPrgRedirect(e.status) &&
      isTenantAttributedActor(e) &&
      e.roleTag !== 'probe' &&
      e.usedHandles.includes(mint.handle) &&
      !decodedRequestOf(e).isReadOperation,
  )
  return setups.findLast(setup => provingReadbackOf(exchanges, setup, mint) !== undefined)
}

/**
 * Broker header custody a recorded response may carry: reader-attested raw `Location` line count (before the parser
 * keeps one of a duplicated header) and the header-ceiling clip flag. Absent fields are unattested, never "clean".
 */
export interface LocationHeaderCustody {
  readonly locationCount?: number
  readonly headerTruncated?: boolean
}

/** The `kovo.adopt` view of a created-object `Location`: its decoded path segments and query values. */
export interface CreatedLocationDocument {
  readonly location: {
    readonly path: readonly string[]
    readonly query: Readonly<Record<string, string>>
  }
}

/**
 * The kernel's {@link exchangeNamesCreatedLocation} (`201` folding `ok`, or a `302` / `303`; exactly one comma-free,
 * non-login-sink `Location` resolved against the effective request URI onto the exchange's own origin) under broker
 * custody: a duplicated (`locationCount > 1`) or clipped (`headerTruncated`, or a value at the broker header ceiling)
 * `Location` never names a target. `null` = fail closed.
 */
function custodiedCreatedLocation(
  ex: RecordedProveExchange & LocationHeaderCustody,
): CreatedLocation | null {
  if ((ex.locationCount ?? 0) > 1 || ex.headerTruncated === true) return null
  const clipped = Object.entries(ex.responseHeaders).some(
    ([k, v]) => k.trim().toLowerCase() === 'location' && v.length >= HEADER_VALUE_CEILING_CHARS,
  )
  return clipped ? null : exchangeNamesCreatedLocation(ex)
}

/**
 * The adoptable document of a created-object `Location` (`201 Created`, empty body included, or a PRG `302` / `303`),
 * else null. A server-rendered or header-only create names its new object only here.
 */
export function createdLocationDocument(
  ex: RecordedProveExchange & LocationHeaderCustody,
): CreatedLocationDocument | null {
  const named = custodiedCreatedLocation(ex)
  if (named === null) return null
  return {
    location: {
      path: pathSegmentsOf(named.target.pathname).filter(s => s.length > 0),
      query: Object.fromEntries(named.target.searchParams),
    },
  }
}

/**
 * The owner `GET` readback of the object a write's created `Location` names: the latest same persona + credential +
 * tenant 2xx read operation of exactly that resolved path, after `source` and before `probe`, outside the probe tag,
 * whose response echoes `value` verbatim. Re-anchors an empty-body `201 Created` (or PRG) create on stored state.
 */
export function createdLocationReadbackOf<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  source: E,
  probe: E,
  value: string,
): E | undefined {
  const named = custodiedCreatedLocation(source)
  if (named === null) return undefined
  return exchanges.findLast(
    e =>
      e.seq > source.seq &&
      e.seq < probe.seq &&
      e.roleTag !== 'probe' &&
      sameCredential(e, source) &&
      isHttp2xx(e.status) &&
      decodedRequestOf(e).isReadOperation &&
      e.origin === named.target.origin &&
      e.path === named.target.pathname &&
      e.responseBody.includes(value),
  )
}

/** Why the latest owner read echoing the canary after a PRG setup did not prove it (none echoes => undefined). */
function echoGapOf<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  setup: E,
  mint: SeedMint,
): { readonly echo: E; readonly gap: string } | undefined {
  const later = exchanges
    .filter(e => e.seq > setup.seq && sameCredential(e, setup))
    .sort((a, b) => a.seq - b.seq)
  const echo = later.findLast(
    e =>
      e.roleTag !== 'probe' &&
      isHttp2xx(e.status) &&
      decodedRequestOf(e).isReadOperation &&
      e.responseBody.includes(mint.plaintext),
  )
  if (!echo) return undefined
  if (requestCarries(echo, mint))
    return { echo, gap: 'its own request carries the canary (a reflection, not stored state)' }
  if (later.indexOf(echo) === 0)
    return {
      echo,
      gap:
        'it is the first request on that credential after the redirect (a failed create can replay its form ' +
        'input from one-shot flash there) — send one more owner read of the created object after it',
    }
  return { echo, gap: 'another persona or credential sent the canary before it' }
}

/**
 * Owner setup answered only 3xx: prove-mode `kovo.http` never follows redirects. When an owner read after a PRG
 * setup already echoes the seed canary, names that readback and why it did not bind; else the redirect line.
 */
export function redirectedSetupLine<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  setups: readonly E[],
  seeds: readonly SeedMint[],
): string | undefined {
  const first = setups[0]
  if (!first || !setups.every(e => e.status >= 300 && e.status < 400)) return undefined
  for (const setup of [...setups].reverse()) {
    if (!isPrgRedirect(setup.status)) continue
    for (const mint of seeds) {
      const hit = setup.usedHandles.includes(mint.handle)
        ? echoGapOf(exchanges, setup, mint)
        : undefined
      if (hit)
        return (
          `${setup.actorPersona} setup ${stepOf(exchanges, setup)} (PRG) has an echoing owner readback ` +
          `${stepOf(exchanges, hit.echo)} that did not bind the victimCanary: ${hit.gap}.`
        )
    }
  }
  return (
    `${first.actorPersona} setup returned HTTP ${first.status} (PRG/redirect; followRedirects is ` +
    'disabled in prove mode) — seed via a 2xx API/REST/AJAX write endpoint (or check Location for login ' +
    'redirect) instead of retrying a 3xx form POST.'
  )
}
