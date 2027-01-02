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
import type { BrokerWebsocketResult } from '../../boundary/transport/broker-ws.ts'
import type { RedactedWsHeaders } from '../../boundary/transport/broker-ws-redaction.ts'
import { WS_EXCHANGE_METHOD } from '../../core/http/request-method.ts'
import { assertNever } from '../../run-status.ts'
import type {
  CodingProveHostOptions,
  CodingProvePersonaInfo,
  ProveHostCore,
  ProveWebsocketPort,
} from './prove-host-core.ts'
import type { MintedBearerProvenance } from './prove-auth-jar-bearer.ts'
import type { RoundState } from './prove-round-state.ts'
import { disposableUserVisible } from './prove-disposable-pool.ts'
import { exploreRoundCustodyOf } from './prove-fork-universe.ts'
import { exploreReconPersonasOf } from './support/boot-persona-custody.ts'
import {
  attributeHostPersonaFact,
  attributeHostPersonaHop,
  HOST_PERSONA_FACT_ATTRIBUTED_COUNTER,
  HOST_PERSONA_FACT_UNATTRIBUTED_COUNTER,
} from './prove-host-persona-attribution.ts'
import type { ProveEvidenceBinding } from './prove-host-ports.ts'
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

/**
 * One host sign-in's identity as the run fact log attributes its exchanges (RSR-W0 P1 #6): the registered persona's
 * `tenant` / `role` / credential `fingerprint`, and `creationSeq` = the run fact log's high-water seq when it registered
 * (`0`: none recorded), so every exchange it rode carries a larger seq. Its round-end tombstone keeps it (an ended
 * round's facts still attribute to their real tenant, never `tenant: null`); a later sign-in re-occupying the id chains
 * it as `previous`, so each fact resolves to the incarnation that rode it ({@link hostPersonaIncarnationAt}).
 */
export interface HostPersonaIncarnation {
  readonly tenant: string | null
  readonly role: string | null
  readonly fingerprint: string | null
  readonly creationSeq: number
  readonly previous: HostPersonaIncarnation | null
  /** The recorded mint of the token a `kovo.jar({ bearer, from })` account rides; `none` for every other sign-in. */
  readonly mintedBearer: MintedBearerProvenance
}

export interface HostPersonaSession {
  readonly incarnation: HostPersonaIncarnation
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
 * (a concurrent same-label handshake takes another id; nothing rides as it yet), `registered` = its live session,
 * `tombstone` = the round that registered it ended: the id is never sendable again (every host path fails closed
 * instead of reaching the transport as an unknown static persona); only a later round's fresh sign-in re-occupies it.
 * A tombstone holds no round state, jar or secret: only the ended incarnation's attribution metadata. A `pending`
 * slot keeps the tombstoned incarnation it re-occupies (`previous`), restored if its handshake never registers.
 */
export type HostPersonaSlot =
  | {
      readonly kind: 'pending'
      readonly owner: RoundState
      readonly previous: HostPersonaIncarnation | null
    }
  | ({ readonly kind: 'registered' } & HostPersonaSession)
  | { readonly kind: 'tombstone'; readonly incarnation: HostPersonaIncarnation }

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

/** The ended incarnation a slot holds or re-occupies (`null`: the id never ended a round). */
const endedIncarnationOf = (slot: HostPersonaSlot): HostPersonaIncarnation | null =>
  slot.kind === 'pending' ? slot.previous : slot.kind === 'tombstone' ? slot.incarnation : null

/** The slot a host persona id returns to when its live or pending occupant leaves (`undefined`: none ever ended). */
export function slotAfterRelease(slot: HostPersonaSlot): HostPersonaSlot | undefined {
  const incarnation = slot.kind === 'registered' ? slot.incarnation : endedIncarnationOf(slot)
  return incarnation === null ? undefined : { kind: 'tombstone', incarnation }
}

/** The tombstoned incarnation a fresh sign-in of `persona` re-occupies (`null`: a never-ended id). */
export function reoccupiedIncarnationOf(
  sessions: HostPersonaSessions,
  persona: string,
): HostPersonaIncarnation | null {
  const slot = sessions.get(persona)
  return slot === undefined ? null : endedIncarnationOf(slot)
}

/**
 * The incarnation of host persona `persona` that rode the run fact `{ seq, fingerprint }`: the one whose frozen
 * credential fingerprint the fact's exchange-time custody attests, else the latest one created before the fact.
 * `null`: not a host sign-in id, or no incarnation existed yet (the caller keeps its configured directory).
 */
export function hostPersonaIncarnationAt(
  sessions: HostPersonaSessions,
  persona: string,
  fact: { readonly seq: number; readonly fingerprint: string | null },
): HostPersonaIncarnation | null {
  const slot = sessions.get(persona)
  if (slot === undefined) return null
  const head = slot.kind === 'registered' ? slot.incarnation : endedIncarnationOf(slot)
  const chain: HostPersonaIncarnation[] = []
  for (let inc = head; inc !== null; inc = inc.previous) chain.push(inc)
  const attested =
    fact.fingerprint === null ? undefined : chain.find(i => i.fingerprint === fact.fingerprint)
  return attested ?? chain.find(i => i.creationSeq < fact.seq) ?? null
}

/** The run persona registry as one round sees it: every configured persona plus the round's own host sign-ins. */
export function roundPersonasOf(
  core: Pick<ProveHostCore, 'personaMap' | 'hostPersonaSessions' | 'disposablePool'>,
  round: RoundState,
): readonly CodingProvePersonaInfo[] {
  return [...core.personaMap.values()].filter(
    p =>
      !isForeignRoundPersona(core.hostPersonaSessions, round, p.id) &&
      disposableUserVisible(core.disposablePool, round, p.id),
  )
}

/**
 * Which universe a persona send reaches: `round_dial` = the round's dial routes it (an auto-forked explore round's fork;
 * {@link sendablePersonasOf} widens it to every visible persona), `canonical_only` = its resolved dial is the shared live
 * target (an unforkable lab, a hop to a non-target origin), which keeps the shared recon lane in every explore round.
 */
export type PersonaSendPlane = 'round_dial' | 'canonical_only'

/**
 * The personas one round's own script may send as or list (`kovo.http` / `kovo.ws` / `kovo.browser` / `kovo.personas`):
 * a proof round's whole registry view; an explore round's shared-target view scoped to the recon lane
 * (`exploreReconPersonasOf` over the configured roster; the same lane on forkable
 * and unforkable labs, the one `personas.json` stamps `exploreSendable`) plus the pool user it drew itself. An explore hop is a run-wide fact every later tenancy proof
 * reads as `priorRunGrants`, so a prove actor's own exploratory read would veto its own prove window; host-side sweeps
 * settling in proof rounds keep {@link roundPersonasOf}.
 */
export function sendablePersonasOf(
  core: Pick<ProveHostCore, 'personaMap' | 'hostPersonaSessions' | 'disposablePool'>,
  round: RoundState,
  plane: PersonaSendPlane,
): readonly CodingProvePersonaInfo[] {
  const visible = roundPersonasOf(core, round)
  if (!round.explore) return visible
  // DJBLH S1: a send the round's dial routes reaches only the explore round's disposable `S_0` fork.
  if (plane === 'round_dial' && exploreRoundCustodyOf(round.fork.universe.plan).exploreSendableAll)
    return visible
  // One lane for every shared-target send, forkable lab or not: each such hop rides `shared_explore` custody, so the
  // local-lab judge guards a recon persona's canonical page / socket exactly as on an unforkable target.
  const lane = new Set(exploreReconPersonasOf([...core.personaMap.values()]).map(p => p.id))
  const ownSignIns = roundExternalSignInsOf(core.hostPersonaSessions, round)
  // A visible pool user is one this round holds (`disposableUserVisible`): the one round that draws it sends as it.
  return visible.filter(
    p => lane.has(p.id) || ownSignIns.has(p.id) || p.lifecycle === 'round_owned_disposable',
  )
}

/**
 * The ids of THIS round's own `external_flow` sign-ins (`user.loginAs`): a fresh identity the round created, never a
 * configured roster principal, so no prove round can ever send as it (round teardown tombstones it) and the recon
 * lane's custody filter never withholds it. A `persona_login` generation (`vault_persona` ride) inherits its vault
 * persona's custody and stays under `exploreReconPersonasOf`.
 */
export function roundExternalSignInsOf(
  sessions: HostPersonaSessions,
  round: RoundState,
): ReadonlySet<string> {
  const ids = new Set<string>()
  for (const [id, slot] of sessions) {
    if (slot.kind !== 'registered' || slot.owner !== round) continue
    switch (slot.rides.kind) {
      case 'anonymous_jar':
      case 'carrier_isolated':
        ids.add(id)
        break
      case 'vault_persona':
        break
      default:
        return assertNeverSignInRide(slot.rides)
    }
  }
  return ids
}

function assertNeverSignInRide(ride: never): never {
  throw new TypeError(`unhandled host persona ride: ${JSON.stringify(ride)}`)
}

/**
 * A host-held persona response with every captured (and newly set) session value masked out of headers, trailers and
 * body.
 */
function maskedSessionResponse(
  res: RuntimeHttpResponse,
  session: HostPersonaSession,
): RuntimeHttpResponse {
  for (const [, value] of setCookieValuesOf(res)) session.secrets.add(value)
  const mask = (fields: Readonly<Record<string, string>>): Record<string, string> =>
    Object.fromEntries(Object.entries(fields).map(([k, v]) => [k, maskSecrets(v, session.secrets)]))
  const body = typeof res.body === 'string' ? maskSecrets(res.body, session.secrets) : res.body
  return {
    ...res,
    headers: mask(res.headers ?? {}),
    ...(res.trailers ? { trailers: mask(res.trailers) } : {}),
    body,
  }
}

/**
 * The script's own headers a ride keeps: none named like a captured credential header on its origin, and for a
 * carrier-isolated ride no `Cookie` either (the carrier is its only credential).
 */
function scriptHeadersOf(
  headers: Readonly<Record<string, string>>,
  session: HostPersonaSession,
  onOrigin: boolean,
): Record<string, string> {
  const isolated = session.rides.kind === 'carrier_isolated'
  return Object.fromEntries(
    Object.entries(headers).filter(([name]) => {
      const lower = name.toLowerCase()
      return !((onOrigin && session.headers.has(lower)) || (isolated && lower === 'cookie'))
    }),
  )
}

/** `headers` with every captured credential header installed over the script's own. */
function carriedHeaders(
  headers: Readonly<Record<string, string>>,
  session: HostPersonaSession,
  onOrigin: boolean,
): Record<string, string> {
  const out = new Map(Object.entries(scriptHeadersOf(headers, session, onOrigin)))
  if (onOrigin) for (const [name, value] of session.headers) out.set(name, value)
  return Object.fromEntries(out)
}

/** The run fact-log custody the router stamps each host-persona hop's attribution into (RSR-W0 P1 #6). */
export interface HostPersonaHopCustody {
  readonly evidence: ProveEvidenceBinding
  readonly onCounter: (name: string) => void
}

/** Only a live sign-in sends: one still signing in, or ended with its round, fails closed on every transport. */
function assertRegistered(
  persona: string,
  slot: HostPersonaSlot,
): asserts slot is Extract<HostPersonaSlot, { readonly kind: 'registered' }> {
  switch (slot.kind) {
    case 'registered':
      return
    case 'pending':
      throw new Error(`host persona ${persona} is still signing in: nothing rides as it yet`)
    case 'tombstone':
      throw new Error(`host persona ${persona} ended with its round: it is never sendable again`)
    default:
      return assertNever(slot, 'HostPersonaSlot')
  }
}

/**
 * The run core's send: a host-held persona rides its own broker jar (masked); every other persona goes to the
 * transport unchanged. Each host-persona hop's recorded fact is attributed to the persona id + incarnation it rode
 * (`prove-host-persona-attribution.ts`), never left under the transport actor.
 */
export function hostPersonaSessionSend(
  send: ProveSend,
  sessions: HostPersonaSessions,
  custody: HostPersonaHopCustody,
): ProveSend {
  return async (persona, req, signal, stamper) => {
    const session = sessions.get(persona)
    if (session === undefined) return send(persona, req, signal, stamper)
    assertRegistered(persona, session)
    const attributed = (res: RuntimeHttpResponse): RuntimeHttpResponse => {
      const hit = attributeHostPersonaHop(custody.evidence, req, res, {
        persona,
        incarnation: session.incarnation,
      })
      custody.onCounter(
        hit ? HOST_PERSONA_FACT_ATTRIBUTED_COUNTER : HOST_PERSONA_FACT_UNATTRIBUTED_COUNTER,
      )
      return maskedSessionResponse(res, session)
    }
    if (session.rides.kind === 'vault_persona') {
      const hop = { ...req, session: session.jarKey }
      return attributed(await send(session.rides.persona, hop, signal, stamper))
    }
    const onOrigin =
      URL.canParse(req.url, session.headerOrigin) &&
      new URL(req.url, session.headerOrigin).origin === session.headerOrigin
    const isolated = session.rides.kind === 'carrier_isolated'
    // Named as host-sent, whatever header carries it: a proof round admits a run-observed credential only when the
    // host put it there.
    const signedIn = onOrigin ? [...session.headers.values()] : []
    const carry = isolated || (onOrigin && session.headers.size > 0)
    const hop = {
      ...req,
      ...(carry ? { headers: carriedHeaders(req.headers ?? {}, session, onOrigin) } : {}),
      ...(signedIn.length > 0
        ? { hostVaultSecrets: [...(req.hostVaultSecrets ?? []), ...signedIn] }
        : {}),
      ...(isolated ? { disableAutoReauth: true } : {}),
      session: session.jarKey,
    }
    return attributed(await send(ANONYMOUS_PERSONA, hop, signal, stamper))
  }
}

/** A conversation with every captured session value of the sign-in it rode masked out. */
function maskedSessionConversation(
  res: BrokerWebsocketResult,
  { secrets }: HostPersonaSession,
): BrokerWebsocketResult {
  const headers = (fields: RedactedWsHeaders): RedactedWsHeaders =>
    Object.fromEntries(
      Object.entries(fields).map(([k, v]) => [k, maskSecrets(v, secrets)]),
    ) as RedactedWsHeaders
  return {
    ...res,
    requestHeaders: headers(res.requestHeaders),
    upgradeHeaders: headers(res.upgradeHeaders),
    frames: res.frames.map(f => ({ ...f, data: maskSecrets(f.data, secrets) })),
    closeReason: res.closeReason === null ? null : maskSecrets(res.closeReason, secrets),
    error: res.error === null ? null : maskSecrets(res.error, secrets),
  }
}

/**
 * {@link hostPersonaSessionSend} for `kovo.ws`: a host-held persona's upgrade rides the jar its HTTP hops ride (the jar
 * key is the conversation's session key). A `vault_persona` is its vault persona on that login; any other sign-in is the
 * anonymous principal whose captured headers, if any, the broker adds itself (`personaHeaders`), on the origin that
 * minted them.
 */
export function hostPersonaSessionWs(
  port: ProveWebsocketPort,
  sessions: HostPersonaSessions,
  custody: HostPersonaHopCustody,
): ProveWebsocketPort {
  if (port.kind === 'unavailable') return port
  return {
    kind: 'bound',
    send: async (persona, req, quiesce, exchangeId, round, forkDial, caller) => {
      const session = persona === null ? undefined : sessions.get(persona)
      if (persona === null || session === undefined)
        return port.send(persona, req, quiesce, exchangeId, round, forkDial, caller)
      assertRegistered(persona, session)
      const { persona: _persona, personaHandle: _handle, ...conversation } = req
      const vaultPersona = session.rides.kind === 'vault_persona' ? session.rides.persona : null
      const onOrigin = new URL(req.origin).origin === session.headerOrigin
      const hop =
        vaultPersona !== null
          ? conversation
          : {
              ...conversation,
              headers: scriptHeadersOf(conversation.headers ?? {}, session, onOrigin),
              personaHeaders: carriedHeaders({}, session, onOrigin),
            }
      const res = await port.send(
        vaultPersona,
        ...([hop, quiesce, exchangeId, session.jarKey, forkDial, caller] as const),
      )
      const sent = { method: WS_EXCHANGE_METHOD, url: new URL(req.pathAndQuery, req.origin).href }
      const hit = attributeHostPersonaFact(custody.evidence, sent, exchangeId, {
        persona,
        incarnation: session.incarnation,
      })
      custody.onCounter(
        hit ? HOST_PERSONA_FACT_ATTRIBUTED_COUNTER : HOST_PERSONA_FACT_UNATTRIBUTED_COUNTER,
      )
      return maskedSessionConversation(res, session)
    },
  }
}
