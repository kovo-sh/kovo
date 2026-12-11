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
 */
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { decodedRequestOf, isHttp2xx, isTenantAttributedActor } from './prove-request-targets.ts'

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
