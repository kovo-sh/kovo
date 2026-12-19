/**
 * Host-held persona sessions (DRV-002): a persona the host signed in itself (`user.loginAs`) has
 * no static broker vault credential, so the seam's static persona set does not know it. Its sends ride a host broker
 * jar of its own (sent as the anonymous principal with that jar's session key, plus any captured credential headers on
 * the origin that minted them), every captured session value masked out of the response. The routing is installed on
 * the run core's `sendFn` itself, so EVERY host path that admits the persona (round script sends AND host settlement
 * replays: owner readback, prober listing, prober source read) reaches the same jar; a persona the registry admits is never refused on one path and served on another.
 */
import { ANONYMOUS_PERSONA } from '../../core/auth/unauthenticated-persona.ts'
import { setCookiePairs } from '../../core/http/html-wire-codec.ts'
import type { RuntimeHttpRequest, RuntimeHttpResponse } from '../../core/ports/kovo-scan-runtime.ts'
import type {
  CodingProveHostOptions,
  CodingProvePersonaInfo,
  ProveHostCore,
} from './prove-host-core.ts'
import type { RoundState } from './prove-round-state.ts'
import { headerOf } from './prove-wire-diff.ts'

/**
 * One host-signed-in persona's custody: its broker jar key, the captured credential headers its sends to `headerOrigin`
 * carry, the session values its responses must mask, and the round that signed it in (its jar and teardown belong to
 * that round alone).
 */
/**
 * What a host-held persona's hops ride as: `anonymous_jar` = the anonymous principal on its own jar plus captured
 * headers (`external_flow`); `vault_persona` = the vault persona `persona` on the upstream-login session `jarKey` its
 * `persona_login` generation minted, so the broker carries the credential (never a caller-set Cookie / Authorization);
 * `carrier_isolated` (C104a E3, `prove-carrier-projection.ts`) = ONLY the captured cookie-less carrier headers on a
 * fresh jar (every script `Cookie` header dropped), owned by `ownerPersona`, issued by ledger exchange
 * `issuanceExchangeId`, broker auto re-auth off.
 */
export type HostPersonaRide =
  | { readonly kind: 'anonymous_jar' }
  | { readonly kind: 'vault_persona'; readonly persona: string }
  | {
      readonly kind: 'carrier_isolated'
      readonly ownerPersona: string
      readonly issuanceExchangeId: string
      readonly autoReauth: 'disabled'
    }

export interface HostPersonaSession {
  readonly rides: HostPersonaRide
  readonly jarKey: string
  readonly headerOrigin: string
  /** Lower-case header name -> captured credential value (host custody; wins over a script header of that name). */
  readonly headers: ReadonlyMap<string, string>
  readonly secrets: Set<string>
  readonly owner: RoundState
}

/**
 * One host persona id's slot: `pending` = a round reserved the id synchronously before its handshake's first wire hop
 * (a concurrent same-id handshake fails with zero hops; nothing rides as it yet), `registered` = its live session,
 * `tombstone` = the round that registered it ended: the id is never sendable again (every host path fails closed
 * instead of reaching the transport as an unknown static persona); only a later round's fresh sign-in re-occupies it.
 * A tombstone holds no round state, jar or secret.
 */
export type HostPersonaSlot =
  | { readonly kind: 'pending'; readonly owner: RoundState }
  | ({ readonly kind: 'registered' } & HostPersonaSession)
  | { readonly kind: 'tombstone' }

/**
 * Persona id -> host slot. A live slot is dropped (pending) or tombstoned (registered) at its round's end with its
 * persona record; tombstones are run-scoped (one bare marker per host sign-in, disposed with the run core).
 */
export type HostPersonaSessions = Map<string, HostPersonaSlot>

type ProveSend = CodingProveHostOptions['send']

const REDACTED_SESSION = '[redacted:auth-handshake-session]'

/**
 * Shortest cookie value masked as a session secret: a shorter value is not credential-grade, and masking it would
 * rewrite unrelated evidence bytes (a masked body can only lose content, so this never admits a verdict).
 */
const SESSION_SECRET_MIN_CHARS = 8

/** Every non-empty cookie value a response sets (`Set-Cookie`, folded lines included). */
export function setCookieValuesOf(
  res: RuntimeHttpResponse,
): readonly (readonly [string, string])[] {
  const raw = headerOf(res.headers ?? {}, 'set-cookie')
  return raw === undefined ? [] : setCookiePairs(raw).filter(([, value]) => value !== '')
}

function maskSecrets(text: string, secrets: ReadonlySet<string>): string {
  let out = text
  for (const s of secrets) {
    if (s.length >= SESSION_SECRET_MIN_CHARS) out = out.split(s).join(REDACTED_SESSION)
  }
  return out
}

/**
 * A persona another live round signed in (rounds run concurrently on one run-scoped host, so its jar is torn down by
 * that round's cleanup), or a tombstone of an ended round. This round never lists, resolves or sends as it.
 */
export function isForeignRoundPersona(
  sessions: HostPersonaSessions,
  round: RoundState,
  persona: string,
): boolean {
  const session = sessions.get(persona)
  if (session === undefined) return false
  return session.kind === 'tombstone' || session.owner !== round
}

/** The run persona registry as one round sees it: every configured persona plus the round's own host sign-ins. */
export function roundPersonasOf(
  core: Pick<ProveHostCore, 'personaMap' | 'hostPersonaSessions'>,
  round: RoundState,
): readonly CodingProvePersonaInfo[] {
  return [...core.personaMap.values()].filter(
    p => !isForeignRoundPersona(core.hostPersonaSessions, round, p.id),
  )
}

/** A host-held persona response with every captured (and newly set) session value masked out of headers and body. */
function maskedSessionResponse(
  res: RuntimeHttpResponse,
  session: HostPersonaSession,
): RuntimeHttpResponse {
  for (const [, value] of setCookieValuesOf(res)) session.secrets.add(value)
  const headers = Object.fromEntries(
    Object.entries(res.headers ?? {}).map(([k, v]) => [k, maskSecrets(v, session.secrets)]),
  )
  const body = typeof res.body === 'string' ? maskSecrets(res.body, session.secrets) : res.body
  return { ...res, headers, body }
}

/**
 * The request's headers with every captured credential header installed (any same-name script header dropped); a
 * carrier-isolated ride also drops every script `Cookie` header (the carrier is its only credential).
 */
function carriedHeaders(
  req: RuntimeHttpRequest,
  session: HostPersonaSession,
  onOrigin: boolean,
): Record<string, string> {
  const isolated = session.rides.kind === 'carrier_isolated'
  const out: Record<string, string> = {}
  for (const [name, value] of Object.entries(req.headers ?? {})) {
    const lower = name.toLowerCase()
    if ((onOrigin && session.headers.has(lower)) || (isolated && lower === 'cookie')) continue
    out[name] = value
  }
  if (onOrigin) for (const [name, value] of session.headers) out[name] = value
  return out
}

/**
 * The run core's send: a host-held persona rides its own broker jar (masked); every other persona goes to the
 * transport unchanged. The transport's `byteBodies` capability is preserved.
 */
export function hostPersonaSessionSend(send: ProveSend, sessions: HostPersonaSessions): ProveSend {
  const routed: ProveSend = async (persona, req, signal, custody) => {
    const session = sessions.get(persona)
    if (session === undefined) return send(persona, req, signal, custody)
    if (session.kind === 'pending') {
      throw new Error(`host persona ${persona} is still signing in: nothing rides as it yet`)
    }
    if (session.kind === 'tombstone') {
      throw new Error(`host persona ${persona} ended with its round: it is never sendable again`)
    }
    if (session.rides.kind === 'vault_persona') {
      const hop = { ...req, session: session.jarKey }
      return maskedSessionResponse(await send(session.rides.persona, hop, signal, custody), session)
    }
    const onOrigin =
      URL.canParse(req.url, session.headerOrigin) &&
      new URL(req.url, session.headerOrigin).origin === session.headerOrigin
    const isolated = session.rides.kind === 'carrier_isolated'
    const carry = isolated || (onOrigin && session.headers.size > 0)
    const hop = {
      ...req,
      ...(carry ? { headers: carriedHeaders(req, session, onOrigin) } : {}),
      ...(isolated ? { disableAutoReauth: true } : {}),
      session: session.jarKey,
    }
    const res = await send(ANONYMOUS_PERSONA, hop, signal, custody)
    return maskedSessionResponse(res, session)
  }
  return send.byteBodies === true ? Object.assign(routed, { byteBodies: true as const }) : routed
}
