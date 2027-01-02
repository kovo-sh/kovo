/**
 * The round bridge of `user.loginAs` / `user.secret` (`prove-auth-handshake.ts`): adapts the run
 * core + round state to the handshake port and registers every session the handshake established as a round persona.
 *
 * A registered persona rides its own host broker jar (`prove-host-persona-sessions.ts`) on every host path (script
 * sends and settlement replays alike) and is dropped, with its jar, at round end; concurrent rounds never list, resolve
 * or probe as it. The script gets the new persona's `kovo.users` view, never a cookie, token or vault value:
 *  - `persona_login` generation `<persona>#g<n>`: the vault persona's tenant / role, authenticated by the run-HMAC
 *    fingerprint of the credential THAT login minted (not the persona's shared session);
 *  - `external_flow` `auth-handshake:<label>` (`#<n>` appended while that id is live): tenant = the handshake's
 *    IdP-attributed principal (else `null`, tenant-unattributed), authenticated by the run-HMAC fingerprint of the captured credential set.
 */
import { AUTH_HANDSHAKE_PERSONA_PREFIX } from './persona-aliases.ts'
import { targetRoutingHeaders } from './prove-anon-replay-headers.ts'
import { upstreamLoginSessionKey } from '../../broker-session-isolation.ts'
import { ANONYMOUS_PERSONA } from '../../core/auth/unauthenticated-persona.ts'
import type {
  RoundlessHttpRequest,
  RuntimeHttpResponse,
} from '../../core/ports/kovo-scan-runtime.ts'
import {
  type AuthHandshakePort,
  type AuthHandshakeResult,
  generationJarKey,
  kovoSecretPlaceholder,
  openAuthHandshakeSession,
  runProveAuthHandshake,
} from './prove-auth-handshake.ts'
import {
  personaInfoOf,
  type CodingProvePersonaInfo,
  type ProveHostCore,
} from './prove-host-core.ts'
import {
  reoccupiedIncarnationOf,
  setCookieValuesOf,
  slotAfterRelease,
  type HostPersonaIncarnation,
  type HostPersonaRide,
  type HostPersonaSlot,
} from './prove-host-persona-sessions.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { watchRunSecret } from './prove-host-mints-nonauthz.ts'
import {
  disposableRotationOf,
  disposableUserVisible,
  openRoundDisposablePool,
  type DisposableAccount,
} from './prove-disposable-pool.ts'
import { projectPersonaCarrier, type FlowJarObservation } from './prove-carrier-projection.ts'
import {
  handshakeActorOf,
  handshakeHopTick,
  recordHandshakeHop,
  remaskHandshakeHops,
  type HandshakeLedgerRef,
} from './prove-handshake-ledger.ts'
import {
  bindRoundSecretCustody,
  type SecretPlaceholderCustody,
} from './prove-secret-placeholders.ts'
import { roundHopQuiesceOf } from './prove-round-quiesce.ts'
import { FRESH_JAR_GENERATION_HOP } from './prove-quiet-window.ts'
import type { RoundState } from './prove-round-state.ts'
import { NO_MINTED_BEARER } from './prove-auth-jar-bearer.ts'
import { parseAuthHandshakeSpec } from './prove-auth-handshake-spec.ts'
import { HTTP_CARRIER_HANDLES } from './prove-form-carriers.ts'
import {
  snapshotRealmInput,
  type RealmSnapshotKey,
  type RealmSnapshotPolicy,
} from './prove-realm-snapshot.ts'
import { clipUtf8, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import {
  assertCanonicalUniverse,
  forkDialWireOf,
  hopCustodyOf,
  hopDialOf,
  recordForkScope,
  ROUND_DIAL,
} from './prove-fork-universe.ts'
import { UNREAD_FORK_SESSION } from './prove-fork-round-ledger.ts'
import { assertNoLivePrincipalWrite } from './prove-live-principal-seal.ts'
import type { UserLoginTarget } from './prove-actor-surface.ts'
import { sameSignInFlow, type SignInFlows } from './prove-race-pass-sign-ins.ts'
import type { AuthHandshakeFailureReason } from './sdk-surface-types.ts'

/** Live counter: one handshake registered its session persona(s) (`scripts/recall-clinic.mts` adoption column). */
const AUTH_HANDSHAKE_SIGNED_IN_COUNTER = 'coding_prove.auth_handshake.signed_in'

/** Live counter: an `external_flow` reused the label of a live sign-in and got a persona id of its own. */
const AUTH_HANDSHAKE_LABEL_DISAMBIGUATED_COUNTER = 'coding_prove.auth_handshake.label_disambiguated'

const USAGE =
  "await anon.loginAs(owner) | anon.loginAs({ label, steps: [{ request, capture? }] }) | owner.secret('password')"

const misuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(problem, USAGE)

/**
 * A sign-in that registered no session, thrown into the script. Host errors cross the realm membrane with primitive
 * own fields only, so `code` (the closed failure reason) and `status` (the deciding wire status) are fields and the
 * external flow's masked hops (`url -> status`, then the last hop's clipped masked body) ride the message.
 */
class LoginAsError extends Error {
  readonly code: AuthHandshakeFailureReason
  readonly status: number | null
  constructor(failure: Extract<AuthHandshakeResult, { ok: false }>) {
    super(loginFailureMessage(failure))
    this.name = 'LoginAsError'
    this.code = failure.reason
    this.status = failure.status
  }
}

function loginFailureMessage(failure: Extract<AuthHandshakeResult, { ok: false }>): string {
  const head = `user.loginAs: ${failure.reason}${failure.status === null ? '' : ` (status ${failure.status})`}`
  const last = failure.hops.at(-1)
  if (last === undefined) return head
  const hops = failure.hops.map(h => `${h.url} -> ${h.status}`).join(' | ')
  const body = clipUtf8(last.body, PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes).text
  return `${head}; hops: ${hops}; last body: ${body}`
}

/** `signal`: the round call gate's effective signal; the sign-in never outlives it (nor the round teardown). */
export interface RoundAuthHandshakeApi {
  /** One host sign-in of `target`: resolves with the persona it registered for this round (else rejects). */
  readonly loginAs: (
    target: UserLoginTarget,
    signal: AbortSignal,
  ) => Promise<CodingProvePersonaInfo>
  readonly secret: (persona: unknown, slot: unknown) => string
  /** The round's `user.secret` placeholder registry + vault port (`user.newPage()` fills resolve through it). */
  readonly secretCustody: SecretPlaceholderCustody
  /** `kovo.users.disposable()`: the round's live disposable lease placeholders (`prove-disposable-pool.ts`). */
  readonly disposable: () => DisposableAccount
  /** `kovo.users.disposableUser`: the vault pool persona this round holds (`undefined`: pool empty / none). */
  readonly disposableUser: () => CodingProvePersonaInfo | undefined
}

/** Every key a script-built `loginAs` external flow may carry (anything else is a misuse, never silently dropped). */
const EXTERNAL_FLOW_KEYS: Readonly<Record<'label' | 'steps', true>> = { label: true, steps: true }

/** `steps[i].request` crosses the membrane as a `user.fetch` init does (`URLSearchParams`, `Headers` by reference). */
const FLOW_REQUEST_HANDLES: RealmSnapshotPolicy = Object.freeze({
  keepsHandle: (v: object, path: readonly RealmSnapshotKey[]) =>
    path.length === 4 &&
    path[0] === 'steps' &&
    path[2] === 'request' &&
    HTTP_CARRIER_HANDLES.keepsHandle(v, path.slice(2)),
})

/** The handshake spec of one `loginAs` target; an external flow is snapshotted off the realm first. */
function handshakeSpecOf(target: UserLoginTarget): Record<string, unknown> {
  switch (target.kind) {
    case 'persona_login':
      return { mode: 'persona_login', persona: target.persona }
    case 'external_flow': {
      const flow = snapshotRealmInput(target.flow, 'flow', FLOW_REQUEST_HANDLES, p =>
        misuse(`user.loginAs: ${p}`),
      )
      if (flow === null || typeof flow !== 'object' || Array.isArray(flow)) {
        throw misuse('user.loginAs: an external flow is a plain { label, steps } object')
      }
      const unknownKeys = Object.keys(flow).filter(k => !Object.hasOwn(EXTERNAL_FLOW_KEYS, k))
      if (unknownKeys.length > 0) {
        throw misuse(`user.loginAs: unknown external flow key(s): ${unknownKeys.join(', ')}`)
      }
      return { ...flow, mode: 'external_flow' }
    }
    default:
      return assertNever(target)
  }
}

function assertNever(value: never): never {
  throw new TypeError(`unhandled loginAs target: ${JSON.stringify(value)}`)
}

/** The run persona registry, when the host built it as a live `Map` (else no handshake persona can be registered). */
function personaRegistryOf(core: ProveHostCore): Map<string, CodingProvePersonaInfo> {
  const registry = core.personaMap
  if (!(registry instanceof Map)) {
    throw misuse('the run persona registry is not open for host-registered personas')
  }
  return registry
}

function vaultOf(core: ProveHostCore) {
  const vault = core.credentialVault
  if (vault.kind === 'unavailable') {
    throw misuse(`the host credential vault is unavailable (${vault.reason})`)
  }
  return vault
}

/** One `persona_login` generation's vault login: the persona and upstream-login session its hops ride, minted values. */
interface VaultGenerationLogin {
  readonly persona: string
  readonly sessionKey: string
  readonly minted: readonly string[]
}

const externalPersonaOf = (label: string): string => `${AUTH_HANDSHAKE_PERSONA_PREFIX}${label}`

/** `req` with the target-wide routing headers it does not set itself (none off the target origin). */
function withTargetRouting(core: ProveHostCore, req: RoundlessHttpRequest): RoundlessHttpRequest {
  const own = req.headers ?? {}
  const routing = targetRoutingHeaders(core, req.url, Object.keys(own))
  return routing.size === 0
    ? req
    : { ...req, headers: Object.fromEntries([...Object.entries(own), ...routing]) }
}

/** Whether a handshake hop's response set any cookie on its jar (a carrier-isolated ride needs a cookie-less flow). */
const hasSetCookie = (res: RuntimeHttpResponse): boolean =>
  Object.keys(res.headers ?? {}).some(name => name.toLowerCase() === 'set-cookie')

function nonEmptyString(raw: unknown, what: string): string {
  if (typeof raw !== 'string' || raw.trim() === '')
    throw misuse(`${what} must be a non-empty string`)
  return raw.trim()
}

export function openRoundAuthHandshake(
  core: ProveHostCore,
  state: RoundState,
  /** The proof call's identity (one object per proof call, shared by its rounds): FP-2 pins its disposable lease. */
  proofScope: object,
): RoundAuthHandshakeApi {
  const registry = personaRegistryOf(core)
  // Every id this round reserved (`pending`) or registered: round end drops each one it still owns.
  const registered = new Set<string>()
  const signInFlows: SignInFlows = new Map()
  // Unsuffixed external id -> the id each of this round's sign-ins of that label took, in order (`reserve`).
  const labelIds = new Map<string, string[]>()
  // Generation jar key -> its vault login: the persona + upstream-login session its hops ride, the minted values.
  const vaultLogins = new Map<string, VaultGenerationLogin>()
  // Flow jar key -> what the handshake ledger observed on it (C104a E3 carrier projection input).
  const flowJars = new Map<string, FlowJarObservation>()
  // Flow jar key -> every cookie value its hops were set: masked out of whatever the signed-in persona is later sent.
  const flowCookies = new Map<string, Set<string>>()
  // Every ledger exchange this round's handshakes recorded (re-masked once each handshake settles).
  const ledgerIds = new Set<string>()
  /** Every credential value a handshake hop may carry: substituted vault secrets, captured + minted values. */
  const handshakeSecrets = (): Set<string> => {
    const out = new Set<string>()
    // Vault slots, and every disposable lease the round registry holds (live, excluded or an earlier round's retired).
    for (const entry of session.placeholders.values()) {
      if (entry.kind === 'factor') {
        for (const code of entry.issued) out.add(code)
        continue
      }
      const value =
        entry.kind === 'vault'
          ? port.vaultSecret(entry.persona, entry.slot)
          : entry.lease.values[entry.mint]
      if (value !== null) out.add(value)
    }
    for (const headers of session.flowHeaders.values()) for (const v of headers.values()) out.add(v)
    // Captured at capture time (bare leaf, bearer value, id_token, cookie): a failed flow's captures stay masked too.
    for (const v of session.capturedSecrets) out.add(v)
    for (const login of vaultLogins.values()) for (const v of login.minted) out.add(v)
    return out
  }
  /** Send one handshake hop and record it on the round's handshake ledger (C104a E2). */
  const ledgerSend = async (
    actor: string,
    sendAs: string,
    asked: RoundlessHttpRequest,
    extraSecrets: readonly string[],
  ): Promise<{ readonly res: RuntimeHttpResponse; readonly ref: HandshakeLedgerRef }> => {
    // A hop sent as a vault persona already gets its routing headers from the broker's frame.
    const req = sendAs === ANONYMOUS_PERSONA ? withTargetRouting(core, asked) : asked
    const url = new URL(req.url)
    const { origin } = url
    // The hop's one dial: its write seal, quiesce lane, custody, socket and recorded fork scope all read it.
    const dial = await hopDialOf(core, state, origin, ROUND_DIAL)
    await assertNoLivePrincipalWrite(core, state, { dial, method: req.method ?? 'GET', url })
    const quiesce = await roundHopQuiesceOf(
      core,
      state,
      origin,
      state.signal,
      FRESH_JAR_GENERATION_HOP,
      dial,
    )
    const lease = quiesce.kind === 'round_lease' ? { leaseToken: quiesce.leaseToken } : {}
    // The hop rides its round's custody: an explore round's handshake is shared recon (never silently `isolated_prove`).
    const hopCustody = hopCustodyOf(core, state.explore, dial)
    const round = { kind: 'round', session: state.session } as const
    const hop = {
      ...req,
      round,
      caller: state.caller,
      ...lease,
      hopCustody,
      ...forkDialWireOf(dial),
      hostVaultSecrets: [...handshakeSecrets()],
    }
    const sentOrder = handshakeHopTick(state)
    const res = await core.sendFn(sendAs, hop, state.signal)
    const secrets = new Set([...handshakeSecrets(), ...extraSecrets])
    const doneOrder = handshakeHopTick(state)
    const ref = recordHandshakeHop(core, state, {
      ...{ persona: actor, req, res },
      ...{ sentOrder, doneOrder, secrets },
    })
    recordForkScope(state, ref.exchangeId, { dial }, res.forkSession ?? UNREAD_FORK_SESSION)
    ledgerIds.add(ref.exchangeId)
    return { res, ref }
  }
  const port: AuthHandshakePort = {
    targetOrigin: core.targetOrigin,
    allowedOrigins: core.allowedOrigins,
    // Host sign-ins (any live round) are never operator-declared tenants.
    declaredPersonas: () => [...registry.values()].filter(p => !core.hostPersonaSessions.has(p.id)),
    send: async (jarKey: string, req: RoundlessHttpRequest): Promise<RuntimeHttpResponse> => {
      // A sign-in into this round's own fresh jar: no per-persona mutex, no exclusive origin hold (C100 M3).
      const actor = handshakeActorOf(jarKey)
      const sent = await ledgerSend(actor, ANONYMOUS_PERSONA, { ...req, session: jarKey }, [])
      disposable.observeHop(req, sent.res.status)
      const cookiesSet = (flowJars.get(jarKey)?.cookiesSet ?? false) || hasSetCookie(sent.res)
      flowJars.set(jarKey, { lastExchangeId: sent.ref.exchangeId, cookiesSet })
      const cookies = flowCookies.get(jarKey) ?? new Set<string>()
      for (const [, value] of setCookieValuesOf(sent.res)) cookies.add(value)
      flowCookies.set(jarKey, cookies)
      return sent.res
    },
    loginPersona: async (persona, jarKey, signal) => {
      const vault = vaultOf(core)
      // A login no fork can serve pins the round live, or refuses in a forked one (the runner then replays it live).
      if (vault.personaLoginUniverse(persona) === 'canonical_only')
        assertCanonicalUniverse(state, 'user.loginAs')
      const sessionKey = upstreamLoginSessionKey(jarKey)
      const generation = jarKey.split(':auth-handshake:').at(-1) ?? jarKey
      // C104a Move 1: the declared liveness read as the anonymous control (its own fresh jar) and as the minted
      // session (broker re-auth off: a re-login would mask a dead mint), both on the handshake ledger.
      const liveness = async (url: string, mintedHeaders: Readonly<Record<string, string>>) => {
        const read = { method: 'GET', url, disableAutoReauth: true }
        const minted = Object.values(mintedHeaders).flatMap(v => [v, v.split(' ').at(-1) ?? v])
        const anonJar = `${jarKey}:liveness-anon`
        session.jars.add(anonJar)
        const anonActor = handshakeActorOf(`anon:${generation}`)
        const anonHop = { ...read, session: anonJar }
        const anon = await ledgerSend(anonActor, ANONYMOUS_PERSONA, anonHop, minted)
        const own = await ledgerSend(generation, persona, { ...read, session: sessionKey }, minted)
        return { anonControl: anon.ref, minted: own.ref }
      }
      const dial = await hopDialOf(core, state, core.targetOrigin, ROUND_DIAL)
      const { forkDial = null } = forkDialWireOf(dial)
      const login = await vault.loginPersona(
        ...([persona, sessionKey, state.caller, liveness, forkDial] as const),
        ...([state.session, signal] as const),
      )
      // A session the wire denied is released here: it never registers, so round teardown never sees it.
      if (login.kind === 'wire_auth_denied') core.wire.endSession(sessionKey)
      if (login.kind !== 'minted' && login.kind !== 'mint_unconfirmed') return login
      if (signal.aborted) {
        // Settled after the round (or its teardown) ended: release the minted session here, never record it.
        core.wire.endSession(sessionKey)
        signal.throwIfAborted()
      }
      vaultLogins.set(jarKey, { persona, sessionKey, minted: Object.values(login.headers ?? {}) })
      return login
    },
    personaLoginOrigins: persona => vaultOf(core).personaLoginOrigins(persona),
    vaultSecret: (persona, slot) =>
      core.credentialVault.kind === 'bound'
        ? core.credentialVault.vaultSecret(persona, slot)
        : null,
    stepUpFactorCode: (persona, ask) =>
      core.credentialVault.kind === 'bound'
        ? core.credentialVault.stepUpFactorCode(persona, ask)
        : null,
    bindWireValue: value => core.bindWireValue(value),
    onCounter: (name, n) => core.onCounter?.(name, n),
    now: () => Date.now(),
    jarNamespace: state.session,
    nextGenerationOrdinal: persona => core.runLedger.nextHandshakeGenerationOrdinal(persona),
  }
  const session = openAuthHandshakeSession(port)
  // RSR-W0 P1 #5 / #8: `kovo.users.disposable()` leases ride the session's placeholder registry (header / body only).
  const disposable = openRoundDisposablePool({
    run: core.disposablePool,
    placeholders: session.placeholders,
    watch: value => watchRunSecret(core, state, { secretKind: 'ephemeral_credential', value }),
    atRoundEnd: fn => state.deferred.push(fn),
    rotation: disposableRotationOf(state.retryAfter, proofScope),
    round: state,
    onCounter: name => core.onCounter?.(name),
  })
  // `kovo.http` substitutes only `stepUpFactor` handles: it refuses a hop carrying any other placeholder (zero hops).
  bindRoundSecretCustody(state, session)
  // Round end: tombstone the personas THIS round registered (never a concurrent round's: a stale handle or a replay
  // of one fails closed on every host path, never reaching the transport as an unknown static persona), drop its
  // still-pending reservations (nothing rode as them), release every handshake jar, then the session state.
  state.deferred.push(() => {
    for (const id of registered) {
      const slot = core.hostPersonaSessions.get(id)
      if (slot === undefined || slot.kind === 'tombstone' || slot.owner !== state) continue
      // RSR-W0 P1 #6: the tombstone keeps the ended incarnation's tenant / role / fingerprint / creationSeq.
      releaseSlot(id, slot)
      registry.delete(id)
    }
    registered.clear()
    for (const { sessionKey } of vaultLogins.values()) core.wire.endSession(sessionKey)
    vaultLogins.clear()
    flowCookies.clear()
    for (const jar of session.jars) core.wire.endSession(jar)
    session.dispose()
  })
  /**
   * Fail closed before registering: a host persona id is never silently overwritten (any round's, or declared). The one
   * slot this caller itself reserved (`reservedHere`) may be promoted, and an ended round's tombstone re-occupied by
   * this fresh sign-in (a tombstone carries no jar, secret or round).
   */
  const assertUnregistered = (id: string, what: string, reservedHere: boolean): void => {
    const slot = core.hostPersonaSessions.get(id)
    const ownPending = reservedHere && slot?.kind === 'pending' && slot.owner === state
    const free = slot === undefined || slot.kind === 'tombstone' || ownPending
    if (registry.has(id) || !free) {
      throw misuse(`${what}: persona ${id} is already registered`)
    }
  }
  const isFree = (id: string): boolean => {
    const slot = core.hostPersonaSessions.get(id)
    return !registry.has(id) && (slot === undefined || slot.kind === 'tombstone')
  }
  /**
   * Synchronous `pending` reservation of an id no live sign-in holds: `base`, else `base#2`, `base#3`, ... A human label
   * is never a session key, so reusing one (in this round or beside another) opens a session of its own. The n-th
   * sign-in of a label keeps its id across a race twin's re-run, and `flowKey` names that n-th sign-in whatever its id.
   */
  const reserve = (base: string): { readonly id: string; readonly flowKey: string } => {
    const ids = labelIds.get(base) ?? []
    labelIds.set(base, ids)
    const heldHere = (id: string): boolean => {
      const slot = core.hostPersonaSessions.get(id)
      return slot !== undefined && slot.kind !== 'tombstone' && slot.owner === state
    }
    const vacant = ids.findIndex(id => !heldHere(id))
    const nth = vacant === -1 ? ids.length : vacant
    let id = ids[nth] ?? base
    for (let n = 2; !isFree(id); n += 1) id = `${base}#${n}`
    ids[nth] = id
    if (id !== base) core.onCounter?.(AUTH_HANDSHAKE_LABEL_DISAMBIGUATED_COUNTER)
    const previous = reoccupiedIncarnationOf(core.hostPersonaSessions, id)
    core.hostPersonaSessions.set(id, { kind: 'pending', owner: state, previous })
    registered.add(id)
    return { id, flowKey: `${base}\n${nth}` }
  }
  /** A live or pending slot leaves: back to the tombstone of its latest ended incarnation (else no slot). */
  const releaseSlot = (id: string, slot: HostPersonaSlot): void => {
    const after = slotAfterRelease(slot)
    if (after === undefined) core.hostPersonaSessions.delete(id)
    else core.hostPersonaSessions.set(id, after)
  }
  /** Releases this round's still-`pending` reservation of `id` (a failed or aborted handshake). */
  const release = (id: string): void => {
    const slot = core.hostPersonaSessions.get(id)
    if (slot?.kind !== 'pending' || slot.owner !== state) return
    releaseSlot(id, slot)
    registered.delete(id)
  }
  const register = (
    info: CodingProvePersonaInfo,
    rides: HostPersonaRide,
    jarKey: string,
    headers: ReadonlyMap<string, string>,
    custody: readonly string[],
    reservedHere: boolean,
  ) => {
    assertUnregistered(info.id, 'user.loginAs', reservedHere)
    const incarnation: HostPersonaIncarnation = Object.freeze({
      tenant: info.tenant,
      role: info.role,
      fingerprint: info.credentialFingerprint ?? null,
      creationSeq: evidenceFactLog(core.evidence)?.orderedExchanges().at(-1)?.seq ?? 0,
      previous: reoccupiedIncarnationOf(core.hostPersonaSessions, info.id),
      mintedBearer: NO_MINTED_BEARER,
    })
    registry.set(info.id, info)
    core.hostPersonaSessions.set(info.id, {
      kind: 'registered',
      incarnation,
      rides,
      jarKey,
      headerOrigin: core.targetOrigin,
      headers,
      // Each custody value and its bare credential (an echoed token without its auth scheme).
      secrets: new Set(custody.flatMap(v => [v, v.split(' ').at(-1) ?? v])),
      owner: state,
    })
    registered.add(info.id)
  }

  const loginAs = async (
    target: UserLoginTarget,
    signal: AbortSignal,
  ): Promise<CodingProvePersonaInfo> => {
    // A vault pool user another round holds (or one retired) never signs in here: zero hops.
    if (
      target.kind === 'persona_login' &&
      !disposableUserVisible(core.disposablePool, state, target.persona)
    )
      throw misuse(`user.loginAs: ${target.persona} is not this round's disposable user`)
    const raw = handshakeSpecOf(target)
    // Read whole before anything is reserved or sent; race twins compare this encoded form, never a live carrier handle.
    const spec = parseAuthHandshakeSpec(raw)
    // Reserved synchronously, BEFORE the first await: a concurrent same-label handshake gets another id.
    const reserved = spec.mode === 'external_flow' ? reserve(externalPersonaOf(spec.label)) : null
    let result: AuthHandshakeResult
    try {
      result = await runProveAuthHandshake(session, raw, signal)
      // A handshake settling after the round's abort or teardown registers nothing (its jars are released there).
      signal.throwIfAborted()
      session.closed.throwIfAborted()
    } catch (err) {
      if (reserved !== null) release(reserved.id)
      throw err
    } finally {
      remaskHandshakeHops(state, ledgerIds, handshakeSecrets())
    }
    if (!result.ok) {
      if (reserved !== null) release(reserved.id)
      throw new LoginAsError(result)
    }
    core.onCounter?.(AUTH_HANDSHAKE_SIGNED_IN_COUNTER)
    if (result.mode === 'persona_login') {
      const { generation } = result
      assertUnregistered(generation, 'user.loginAs', false)
      const base = personaInfoOf(core, generation.slice(0, generation.lastIndexOf('#g')))
      const login = vaultLogins.get(generationJarKey(session, generation))
      if (login === undefined) throw new Error(`auth handshake: ${generation} has no vault login`)
      const info: CodingProvePersonaInfo = {
        ...base,
        id: generation,
        authenticated: true,
        credentialFingerprint: result.mintedCredentialFingerprint,
      }
      register(
        info,
        { kind: 'vault_persona', persona: login.persona },
        login.sessionKey,
        new Map(),
        login.minted,
        false,
      )
      return info
    }
    if (reserved === null) throw misuse('label must be a non-empty string')
    const persona = reserved.id
    if (!sameSignInFlow(signInFlows, reserved.flowKey, spec)) {
      release(persona)
      throw misuse(
        `user.loginAs: ${persona} re-signed in with other steps: race twins sign in alike`,
      )
    }
    const flowHeaders = session.flowHeaders.get(result.jarKey) ?? new Map<string, string>()
    const carrier = projectPersonaCarrier({
      ...{ persona, flowJarKey: result.jarKey, flowHeaders },
      observed: flowJars.get(result.jarKey),
      onCounter: name => core.onCounter?.(name),
    })
    if (carrier.jarKey !== result.jarKey) session.jars.add(carrier.jarKey)
    const info: CodingProvePersonaInfo = {
      id: persona,
      tenant: result.principal,
      role: null,
      authenticated: true,
      credentialFingerprint: result.credentialFingerprint,
      label: null,
      routingHeaders: {},
    }
    const custody = [...flowHeaders.values(), ...(flowCookies.get(result.jarKey) ?? [])]
    register(info, carrier.rides, carrier.jarKey, flowHeaders, custody, true)
    return info
  }

  return Object.freeze({
    loginAs,
    secretCustody: session,
    disposable: disposable.account,
    disposableUser: () => {
      const id = disposable.vaultUser()
      return id === undefined ? undefined : personaInfoOf(core, id)
    },
    secret: (persona: unknown, slot: unknown) => {
      vaultOf(core)
      return kovoSecretPlaceholder(
        session,
        nonEmptyString(persona, 'user.secret: persona'),
        nonEmptyString(slot, 'user.secret: slot'),
      )
    },
  })
}
