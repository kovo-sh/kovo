/**
 * PRG (`POST -> 302 / 303 + Location`) owner setups for host-brokered tenancy choreography (`layer: verify`).
 *
 * Prove-mode `kovo.http` never follows redirects, so a server-rendered create answers its owner setup with a 302 / 303
 * instead of a 2xx. A 3xx alone never proves the object exists: a login redirect, or a failed-create redirect back to
 * the form, answers the same way. The owner setup carrying a seed `victimCanary` therefore binds ONLY when a later
 * readback attests the created state, with every condition below met (attested host values only, never vocabulary):
 *   - the setup is a 302 / 303 answer to a non-read operation, sent by an authenticated tenant persona outside the
 *     probe tag, and its request carries the mint;
 *   - the proving readback is a later 2xx read operation by the SAME persona + tenant on the setup's credential
 *     lineage ({@link credentialLineagesOf}), outside the probe tag, whose response returns the canary while its own
 *     request never carries it (no reflection);
 *   - it is not the first exchange on that lineage after the setup: a failed create that redirects back to the form
 *     can replay its submitted input from one-shot session flash for exactly one follow-up request;
 *   - no other persona or credential lineage sent the canary before that readback (nobody else could have planted it);
 *   - the broker never attested a duplicated or clipped `Location` on the setup ({@link locationCustodyBroken}): the kernel
 *     binds a server-rendered PRG's created id from that header and cannot see a repeat Node's parser folded away.
 * The setup stays the mint exchange (the host never forges one); the untouched kernel judges every anchor and probe.
 * `createdLocationDocument` is the ONE `kovo.adopt` view of a created-object `Location` (`201 Created` or PRG).
 */
import { HEADER_VALUE_CEILING_CHARS } from '../../boundary/transport/broker-response-custody.ts'
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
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

/** The script itself put a credential on the wire (a raw `Cookie` / `Authorization` swap), not the persona's custody. */
const carriesCallerCredential = (ex: RecordedProveExchange): boolean =>
  Object.keys(ex.requestHeaders).some(k => CREDENTIAL_HEADERS.has(k.trim().toLowerCase()))

const setsCookie = (ex: RecordedProveExchange): boolean =>
  Object.keys(ex.responseHeaders).some(k => k.trim().toLowerCase() === 'set-cookie')

/** Exchange -> its persona session-jar lineage id; two exchanges share a credential when their lineage ids match. */
type CredentialLineages = ReadonlyMap<RecordedProveExchange, number>

/**
 * Session-jar credential lineages over one round. A cookie-store app re-encrypts its session cookie on every response,
 * so the broker's wire fingerprint of ONE persona jar changes between consecutive exchanges. Walking each persona +
 * tenant in `seq` order, the next exchange stays on the current lineage when its fingerprint is unchanged, or when it
 * changed after a host-observed `Set-Cookie` on that lineage and neither it nor the previous exchange carries a
 * script-supplied credential header (a swap could plant a foreign session in the jar). Anything else starts a new
 * lineage: a fingerprint change with no observed rotation is a different credential (fail closed).
 */
function credentialLineagesOf(exchanges: readonly RecordedProveExchange[]): CredentialLineages {
  const out = new Map<RecordedProveExchange, number>()
  const open = new Map<string, { id: number; rotated: boolean; last: RecordedProveExchange }>()
  for (const ex of [...exchanges].sort((a, b) => a.seq - b.seq)) {
    const key = JSON.stringify([ex.actorPersona, ex.actorTenant])
    const prev = open.get(key)
    const continues =
      prev !== undefined &&
      (prev.last.credentialFingerprint === ex.credentialFingerprint ||
        (prev.rotated && !carriesCallerCredential(prev.last) && !carriesCallerCredential(ex)))
    const id = continues ? prev.id : out.size
    const rotated = (continues && prev.rotated) || (setsCookie(ex) && !carriesCallerCredential(ex))
    open.set(key, { id, rotated, last: ex })
    out.set(ex, id)
  }
  return out
}

/** Same persona + tenant, and the same wire fingerprint or the same session-jar lineage. */
const sameCredential = (
  lineages: CredentialLineages,
  a: RecordedProveExchange,
  b: RecordedProveExchange,
): boolean =>
  a.actorPersona === b.actorPersona &&
  a.actorTenant === b.actorTenant &&
  (a.credentialFingerprint === b.credentialFingerprint || lineages.get(a) === lineages.get(b))

/** The owner readback proving a PRG setup created the canary-bearing object, or `undefined` (fail closed). */
function provingReadbackOf<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  setup: E,
  mint: SeedMint,
  lineages: CredentialLineages,
): E | undefined {
  const later = exchanges
    .filter(e => e.seq > setup.seq && sameCredential(lineages, e, setup))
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
    e => e.seq < proof.seq && requestCarries(e, mint) && !sameCredential(lineages, e, setup),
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
      !decodedRequestOf(e).isReadOperation &&
      !locationCustodyBroken(e),
  )
  const lineages = credentialLineagesOf(exchanges)
  return setups.findLast(setup => provingReadbackOf(exchanges, setup, mint, lineages) !== undefined)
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
 * custody: only a reader-attested single raw `Location` line names a target. An unattested header block (Node's parser
 * keeps ONE value of a repeated `Location`, so the parsed map cannot show a duplicate), a duplicated
 * (`locationCount !== 1`) or a clipped (`headerTruncated`, or a value at the broker header ceiling) `Location` never
 * names a target. `null` = fail closed.
 */
function custodiedCreatedLocation(ex: RecordedProveExchange): CreatedLocation | null {
  if (ex.headerCustody === undefined || ex.headerCustody.locationCount !== 1) return null
  return locationCustodyBroken(ex) ? null : exchangeNamesCreatedLocation(ex)
}

/**
 * The broker attested a broken `Location`: a repeated raw line (`locationCount > 1`), a clipped header block
 * (`headerTruncated`), or a value at the broker header ceiling. An unattested header block is not "broken" here
 * ({@link custodiedCreatedLocation} still refuses to adopt it).
 */
function locationCustodyBroken(ex: RecordedProveExchange): boolean {
  const custody = ex.headerCustody
  if (custody !== undefined && (custody.locationCount > 1 || custody.headerTruncated)) return true
  return Object.entries(ex.responseHeaders).some(
    ([k, v]) => k.trim().toLowerCase() === 'location' && v.length >= HEADER_VALUE_CEILING_CHARS,
  )
}

/**
 * The adoptable document of a created-object `Location` (`201 Created`, empty body included, or a PRG `302` / `303`),
 * else null. A server-rendered or header-only create names its new object only here.
 */
export function createdLocationDocument(ex: RecordedProveExchange): CreatedLocationDocument | null {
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
 * The owner `GET` readback of the object a write's created `Location` names: the latest same persona + tenant +
 * credential lineage 2xx read operation of exactly that resolved path, after `source` and before `probe`, outside the probe tag,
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
  const lineages = credentialLineagesOf(exchanges)
  return exchanges.findLast(
    e =>
      e.seq > source.seq &&
      e.seq < probe.seq &&
      e.roleTag !== 'probe' &&
      sameCredential(lineages, e, source) &&
      isHttp2xx(e.status) &&
      decodedRequestOf(e).isReadOperation &&
      e.origin === named.target.origin &&
      e.path === named.target.pathname &&
      e.responseBody.includes(value),
  )
}

/** A non-probe 2xx read operation whose response echoes `mint` (stored state, or a flash / reflection replay). */
const echoesMint = (e: RecordedProveExchange, mint: SeedMint): boolean =>
  e.roleTag !== 'probe' &&
  isHttp2xx(e.status) &&
  decodedRequestOf(e).isReadOperation &&
  e.responseBody.includes(mint.plaintext)

/**
 * Why the latest read echoing the canary after a PRG setup did not prove it (none echoes => undefined). An echo off the
 * setup's credential lineage names the credential mismatch itself (another persona, or a credential the host never saw
 * the setup's session jar rotate into), never the generic redirect advice.
 */
function echoGapOf<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  setup: E,
  mint: SeedMint,
  lineages: CredentialLineages,
): { readonly echo: E; readonly gap: string } | undefined {
  const after = exchanges.filter(e => e.seq > setup.seq).sort((a, b) => a.seq - b.seq)
  const later = after.filter(e => sameCredential(lineages, e, setup))
  const echo = later.findLast(e => echoesMint(e, mint))
  if (!echo) return credentialMismatchGapOf(after, setup, mint)
  if (locationCustodyBroken(setup))
    return {
      echo,
      gap: 'the broker saw a duplicated or clipped Location on the setup, which never names the created object',
    }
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

/** The latest canary echo after `setup` on another persona or credential lineage, named as a credential mismatch. */
function credentialMismatchGapOf<E extends RecordedProveExchange>(
  after: readonly E[],
  setup: E,
  mint: SeedMint,
): { readonly echo: E; readonly gap: string } | undefined {
  const echo = after.findLast(e => echoesMint(e, mint) && !requestCarries(e, mint))
  if (!echo) return undefined
  if (echo.actorPersona !== setup.actorPersona || echo.actorTenant !== setup.actorTenant)
    return {
      echo,
      gap:
        `credential mismatch: it was sent by persona ${echo.actorPersona}, not the setup owner ` +
        `${setup.actorPersona} — read the created object back as ${setup.actorPersona}`,
    }
  return {
    echo,
    gap:
      'credential mismatch: it rode a different credential than the setup (its fingerprint changed without a ' +
      `host-observed Set-Cookie rotation of ${setup.actorPersona}'s session jar, or a request carried a ` +
      'script-supplied Cookie / Authorization header) — let the persona session jar carry the owner credential',
  }
}

/**
 * Owner setup answered only 3xx: prove-mode `kovo.http` never follows redirects. When a read after a PRG setup
 * already echoes the seed canary, names that readback and why it did not bind (a credential mismatch included); else
 * the redirect line.
 */
export function redirectedSetupLine<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  setups: readonly E[],
  seeds: readonly SeedMint[],
): string | undefined {
  const first = setups[0]
  if (!first || !setups.every(e => e.status >= 300 && e.status < 400)) return undefined
  const lineages = credentialLineagesOf(exchanges)
  for (const setup of [...setups].reverse()) {
    if (!isPrgRedirect(setup.status)) continue
    for (const mint of seeds) {
      const hit = setup.usedHandles.includes(mint.handle)
        ? echoGapOf(exchanges, setup, mint, lineages)
        : undefined
      const reader = hit?.echo.actorPersona === setup.actorPersona ? 'owner readback' : 'readback'
      if (hit)
        return (
          `${setup.actorPersona} setup ${stepOf(exchanges, setup)} (PRG) has an echoing ${reader} ` +
          `${stepOf(exchanges, hit.echo)} that did not bind the victimCanary: ${hit.gap}.`
        )
    }
  }
  return redirectFallbackLine(setups.find(e => isPrgRedirect(e.status)) ?? first)
}

/**
 * No read after the redirect echoes the canary yet. A 302 / 303 gets the PRG recipe {@link redirectCreatedSetupOf}
 * binds (follow `Location`, then a later 2xx owner read echoing the canary; the first read after the redirect never
 * binds); a 301 / 307 / 308 is not PRG, so the write goes to its `Location` or a 2xx write endpoint instead.
 */
function redirectFallbackLine(setup: RecordedProveExchange): string {
  const owner = setup.actorPersona
  const head = `${owner} setup returned HTTP ${setup.status} (PRG/redirect; followRedirects is disabled in prove mode) — `
  if (!isPrgRedirect(setup.status))
    return (
      `${head}a ${setup.status} is not PRG and never binds via a readback: re-send the write to its Location ` +
      'or seed via a 2xx write endpoint (or check Location for login redirect).'
    )
  return (
    `${head}complete the PRG as ${owner}: send a follow-up GET to the Location target (a login Location means the ` +
    `session lapsed), then one more ${owner} 2xx read of the created object whose response echoes the seeded ` +
    'victimCanary (the first read after the redirect can replay one-shot flash input and never binds alone).'
  )
}
