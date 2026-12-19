/**
 * `kovo-db-plant --auto` persona identity readback (`--whoami-path` + `--whoami-pointer`).
 *
 * A static (cookie / bearer / header) persona carries no attested identity beside its synthetic handle, so a lab whose
 * user rows hold real emails / usernames / ids never resolves the persona's identity row (`identity_unresolved`). The
 * operator declares the app's own authenticated current-user readback once, in the seed-recipe `whoami` shape
 * (`path` + JSON-pointer `principalIdCapture`): each static persona GETs it on its own origin with ONLY its own
 * credential frame (`staticPersonaFrame`), and the scalar at the pointer becomes its attested planting identity. No
 * route, field name, or app vocabulary is ever guessed. A login persona keeps its attested login email.
 *
 * A failed readback (non-2xx / redirect, non-JSON, missing or non-scalar pointer, transport error) is reported per
 * persona as a typed reason and that persona keeps only its handle (the resolver's own fail-closed fallback); a
 * credential value, cookie, or response body is never echoed.
 *
 * The same `2xx` non-redirect readback is the wire acceptance of the persona's credential-derived principal (RFC 7617
 * `Basic` user-id / RFC 7519 JWT `sub`, `lab-db-plant-credential-principal.ts`): when the frame carries one, the
 * readback is repeated with that carrier removed, and only a non-`2xx` answer there (negative control) admits the
 * principal, even when the body has no readable pointer (an app without a current-user route: any authenticated GET
 * plus `--whoami-pointer ''`). The principal replaces the synthetic handle and is matched on catalog keys only.
 */
import { staticPersonaFrame } from '../../src/server/boundary/custody/persona-extra-headers.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault-types.ts'
import {
  type CredentialAcceptance,
  type CredentialControlWire,
  credentialCarrierOf,
  CredentialPrincipal,
} from '../../src/server/runtime/lab/lab-db-plant-credential-principal.ts'
import type { LabPlantPersona } from '../../src/server/runtime/lab/lab-db-plant-startup.ts'
import type { PersonaBundleEntry } from '../../src/server/runtime/lab/persona-bundle.ts'
import { readJsonPointer } from '../../src/server/runtime/lab/seed-apply-drift.ts'

/** The operator-declared current-user readback: request path + JSON pointer of the principal identity. */
export interface WhoamiReadback {
  readonly path: string
  readonly pointer: string
}

/** The readback was never answered `2xx` without a redirect: no credential was accepted either. */
type WhoamiWireFailure = `status_${number}` | 'transport_error'
/** The readback was answered `2xx` but its body names no scalar identity. */
type WhoamiBodyFailure = 'not_json' | 'pointer_missing' | 'pointer_not_scalar'

/**
 * Per-persona readback result (secret-free: the identity is the app's own current-user value; `credential` is the
 * frame's credential-derived principal acceptance, which serializes without its value).
 */
export type WhoamiOutcome =
  | {
      readonly handle: string
      readonly kind: 'attested'
      readonly identity: string
      readonly credential: CredentialAcceptance
    }
  | { readonly handle: string; readonly kind: 'failed'; readonly reason: WhoamiWireFailure }
  | {
      readonly handle: string
      readonly kind: 'failed'
      readonly reason: WhoamiBodyFailure
      readonly credential: CredentialAcceptance
    }
  | { readonly handle: string; readonly kind: 'login_persona' }

const JSON_POINTER = /^(?:\/(?:[^~/]|~[01])*)*$/

/** Validate the `--whoami-path` / `--whoami-pointer` pair: both or neither. */
export function whoamiReadbackOf(
  path: string | undefined,
  pointer: string | undefined,
): WhoamiReadback | null {
  if (path === undefined && pointer === undefined) return null
  if (path === undefined || pointer === undefined)
    throw new Error('--whoami-path and --whoami-pointer must be given together')
  if (!path.startsWith('/') || path.startsWith('//'))
    throw new Error('--whoami-path must be an origin-relative path starting with "/"')
  if (!JSON_POINTER.test(pointer))
    throw new Error('--whoami-pointer must be an RFC 6901 JSON pointer')
  return { path, pointer }
}

type WireRead =
  | { readonly kind: 'answered'; readonly status: number; readonly text: string }
  | { readonly kind: 'transport_error' }

/** One GET of `url` with exactly `headers` (redirects never followed); a transport error is typed, an abort rethrown. */
async function getOnce(
  url: URL,
  headers: Readonly<Record<string, string>>,
  signal: AbortSignal,
): Promise<WireRead> {
  try {
    const res = await fetch(url, {
      headers: { accept: 'application/json', ...headers },
      redirect: 'manual',
      signal,
    })
    return { kind: 'answered', status: res.status, text: await res.text() }
  } catch {
    signal.throwIfAborted()
    return { kind: 'transport_error' }
  }
}

/** GET the declared readback as `entry` (its own origin + credential frame only) and read the pointer. */
export async function readPersonaWhoami(
  entry: PersonaBundleEntry,
  readback: WhoamiReadback,
  signal: AbortSignal,
): Promise<WhoamiOutcome> {
  const handle = entry.handle
  if (entry.authKind === 'login') return { handle, kind: 'login_persona' }
  const persona: ResolvedPersona = { ...entry, id: entry.handle }
  const frame = staticPersonaFrame(persona, entry.secret)
  const url = new URL(readback.path, entry.originAllowlist[0])
  const read = await getOnce(url, frame.headers, signal)
  if (read.kind === 'transport_error') return { handle, kind: 'failed', reason: 'transport_error' }
  const { status, text } = read
  if (status < 200 || status > 299) return { handle, kind: 'failed', reason: `status_${status}` }
  // Negative control: the same readback without the credential carrier must NOT be answered 2xx.
  const carrier = credentialCarrierOf(frame.headers)
  let control: CredentialControlWire = { kind: 'not_sent' }
  if (carrier.kind === 'carrier') {
    const anonymous = await getOnce(url, carrier.controlHeaders, signal)
    control =
      anonymous.kind === 'answered' ? { kind: 'status', status: anonymous.status } : anonymous
  }
  const credential = CredentialPrincipal.accept(carrier, status, control)
  let doc: unknown
  try {
    doc = JSON.parse(text) as unknown
  } catch {
    return { handle, kind: 'failed', reason: 'not_json', credential }
  }
  const pointed = readJsonPointer(doc, readback.pointer)
  if (!pointed.found) return { handle, kind: 'failed', reason: 'pointer_missing', credential }
  const value = pointed.value
  const identity =
    typeof value === 'string'
      ? value.trim()
      : typeof value === 'number' && Number.isFinite(value)
        ? String(value)
        : ''
  if (identity === '') return { handle, kind: 'failed', reason: 'pointer_not_scalar', credential }
  return { handle, kind: 'attested', identity, credential }
}

/** The wire-accepted credential-derived principal of one readback, if any. */
function acceptedPrincipalOf(whoami: WhoamiOutcome | null): CredentialPrincipal[] {
  if (whoami === null || !('credential' in whoami)) return []
  return whoami.credential.kind === 'accepted' ? [whoami.credential.principal] : []
}

/**
 * Planting identities of one persona. A static persona's readback-attested value REPLACES its synthetic handle (a
 * handle-shaped row can never outvote the app's own current-user answer); absent an attested readback, the operator's
 * declared seeded `email` replaces it the same way, then a wire-accepted credential principal (which joins any
 * attested value or email, never the handle); a login persona keeps handle + login email.
 */
export function plantPersonaOf(
  entry: PersonaBundleEntry,
  whoami: WhoamiOutcome | null,
): LabPlantPersona {
  const principal = acceptedPrincipalOf(whoami)
  const attested =
    whoami?.kind === 'attested'
      ? [whoami.identity]
      : entry.authKind !== 'login' && entry.email !== null
        ? [entry.email]
        : []
  const identities =
    entry.authKind === 'login'
      ? [entry.handle, ...(entry.loginConfig.email ? [entry.loginConfig.email] : [])]
      : attested.length > 0 || principal.length > 0
        ? [...attested, ...principal]
        : [entry.handle]
  return { handle: entry.handle, tenant: entry.tenantRef, identities }
}
