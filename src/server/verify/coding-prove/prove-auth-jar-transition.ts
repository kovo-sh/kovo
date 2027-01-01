/**
 * Host-custodied auth jar (`kovo.jar()`) and fail-closed `AuthCredentialTransitionFact` sealing (`layer: verify`).
 *
 * Each `kovo.jar()` call opens one fresh, isolated, signed-out broker session jar scoped to the round (`jar-1`, ...),
 * disposed deterministically in `state.deferred` at round end. `jar.fetch(url, init?)` routes through the round's
 * normal `prepareExchange` -> `dispatchPreparedExchange` pipeline, `anonymous` on the wire, on that isolated session key with
 * `disableAutoReauth: true` and refuses any script-injected cookies or principal credential headers (`CREDENTIAL_HEADERS`)
 * as well as `redirect: 'follow'`: every credential riding the jar must originate from a wire `Set-Cookie` transition, or
 * from the JSON response leaf `kovo.jar({ bearer })` names (`prove-auth-jar-bearer.ts`: the host holds, masks and sends it).
 * A login replay may carry the persona's vault values through `user.secret(slot)` placeholders in its headers / body:
 * the host substitutes them on the wire only (`prepareJarExchange`; the round records the labeled form) and the ledger
 * marks the hop, so a vault value never rides `beforeRead` or `afterRead` of a sealed transition.
 *
 * Hops are recorded as `anonymous` until the target proves the jar signed in, then as the jar's own account persona
 * (`prove-auth-jar-account.ts`).
 *
 * `jar.fetch` calls of one jar are sent one at a time in call order (a per-jar FIFO queue), so each hop presents exactly
 * the cookies the hops before it left.
 *
 * `sealAuthJarTransition` proves from the host fact log's broker-projected `wireAuthCustody` (run-scoped HMAC atoms,
 * never script claims) that `before -> ceremony (1..N hops) -> after` rode ONE `kovo.jar()` instance in ONE universe (the
 * live target or one fork), each hop answered before the next was sent on the host's `[sentOrder, doneOrder]` stamps,
 * with every jar hop between `before` and `after` declared as a ceremony hop. The cookies each hop carried are explained
 * by a path-aware replay (`prove-auth-jar-atom-algebra.ts`): `after` carries >= 1 strictly new ceremony-minted credential,
 * never seen earlier in the round, and no vault persona binding or host-substituted vault value. A ceremony hop MAY carry
 * a vault value (a login replay); the fact says so (`ceremonyCarriedVaultSecret`). Any gap, a missing order stamp or an
 * unobserved cookie path included, fails closed (`kind: 'unattested'`).
 *
 * `kovo.jar({ bearer, from })` starts from a token a recorded response of the round minted, as any user
 * (`prove-auth-jar-mint-source.ts`): the jar is that token's account from its first hop, so no transition seals on it.
 *
 * A `csrf: { from, to }` binding reads its token on the jar itself, as one more recorded hop just before its request. That
 * read is no ceremony hop, so a ceremony request that declares one leaves the transition unsealed.
 */
import { normalizeCookiePath } from '../../boundary/transport/broker-jar-cookies.ts'
import { custodySetCookieLines } from '../../boundary/custody/set-cookie-lines.ts'
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { setCookieAttributes } from '../../core/http/html-wire-codec.ts'
import type { SetCookieTransition, WireBindingHmac } from '../../core/ports/kernel-host-ports.ts'
import {
  hopCarriesPersonaSecret,
  JarAccountCustody,
  jarAccountPersonaOf,
} from './prove-auth-jar-account.ts'
import {
  sealJarAtomAlgebra,
  wireAtomsFingerprint,
  type JarAtomAlgebraGap,
  type JarBearerTransition,
  type JarCeremony,
  type JarCookieTransition,
  type JarWireHop,
} from './prove-auth-jar-atom-algebra.ts'
import {
  JarBearerCustody,
  NO_JAR_BEARER,
  jarBearerHeaderSpecOf,
  type HopJarBearer,
  type JarBearerGap,
  type MintedBearerProvenance,
} from './prove-auth-jar-bearer.ts'
import { adoptMintedBearer, JAR_OPTION_HANDLES } from './prove-auth-jar-mint-source.ts'
import type { ProofCleanupWarning } from '../../core/ports/kovo-scan-runtime.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { parseProveJsonPath } from './oracle-spec-registry.ts'
import { postVerdictSubRound } from './choreography/spine.ts'
import { armerCounterSinkOf } from './support/prove-armer-helpers.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { assertNoPostSyncSerialTwin } from './prove-actor-surface.ts'
import { bindCsrfRequest, type CsrfProofMode } from './prove-csrf-binding.ts'
import { noteMaskedCsrfBinding } from './prove-csrf-binding-note.ts'
import { refuseRedirectResponse } from './prove-fetch-init.ts'
import { forkFreshStateOf } from './prove-fork-universe.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { dispatchPreparedExchange, prepareJarExchange } from './prove-host-dispatch.ts'
import { sealedRoundFactOf } from './prove-handshake-ledger.ts'
import { roundHostOrder } from './prove-host-order.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import type { PreparedExchange } from './prove-prepared-exchange.ts'
import { urlArgumentOf } from './prove-realm-shim-bridge.ts'
import { NO_REALM_HANDLES, snapshotRealmInput } from './prove-realm-snapshot.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { inAfterEachCleanup } from './prove-round-lifecycle.ts'
import { scrubMintedSecretsFromBody, type RoundState } from './prove-round-state.ts'
import type { normalizeUserFetchCall, ProveHttpRequest } from './prove-sandbox-api.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-misuse.ts'

type NormalizedUserFetchCall = ReturnType<typeof normalizeUserFetchCall>
import {
  captureScriptCall,
  stampScriptCall,
  type ScriptCallCapture,
} from './unsat-callsite-table.ts'

const JAR_USAGE =
  "const jar = kovo.jar(); await jar.fetch(url, init?) // JSON token login: kovo.jar({ bearer: '/access_token' }); " +
  "a token this round's POST minted: kovo.jar({ bearer: '/token', from: mint })"

/** Every field rests on host fact-log wire custody (run-scoped broker HMACs, never script claims). */
interface TransitionCore {
  /** Host-allocated identifier of the round-scoped `kovo.jar()` instance (`jar-1`, `jar-2`, ...). */
  readonly jarId: string
  /** Broker session key backing this isolated jar (`${state.session}:auth-jar:${jarId}`). */
  readonly sessionKey: string
  /** Pre-probe unauthenticated read exchange id on this jar. */
  readonly beforeExchangeId: string
  /** The 1..N login / step-up exchange ids on this jar, in host order, whose responses minted the credential. */
  readonly ceremonyExchangeIds: JarCeremony<string>
  /** Whether a ceremony hop carried a host-substituted `user.secret` value (a login replay with a real credential). */
  readonly ceremonyCarriedVaultSecret: boolean
  /** Post-ceremony readback exchange id on this same jar carrying the ceremony-minted credential. */
  readonly afterExchangeId: string
  /** Sorted run-scoped broker HMACs minted by the ceremony and carried by `afterExchangeId`. */
  readonly carriedMintedHmacs: readonly WireBindingHmac[]
  /**
   * The {@link wireAtomsFingerprint} of `afterExchangeId`: it equals another hop's exactly when both presented the same
   * credentials, cookie or bearer.
   */
  readonly elevatedCredentialFingerprint: string
  /**
   * Whom the minted credential signs in. The jar alone never says (`unattributed`); only a settlement that read the
   * principal's own id on the wire may bind one.
   */
  readonly principal:
    | {
        readonly kind: 'wire_bound'
        readonly personaId: string
        readonly identityPath: readonly string[]
      }
    | { readonly kind: 'unattributed' }
}

/** Host-attested credential transition on one isolated `kovo.jar()` instance, by the credential `after` newly carried. */
export type AuthCredentialTransitionFact =
  | (TransitionCore & {
      readonly kind: 'cookie_jar'
      /** Sorted cookie names transitioned from absent (before) to minted (ceremony) to carried (after). */
      readonly transitionedCookies: readonly [string, ...string[]]
    })
  | (TransitionCore & {
      readonly kind: 'minted_bearer'
      /** The response leaf the jar's token was read at. */
      readonly credentialPath: readonly string[]
      /** The ceremony hop whose response minted the token `after` carried. */
      readonly mintExchangeId: string
      /** New cookies that rode beside the token. */
      readonly transitionedCookies: readonly string[]
    })

/** Closed set of host-custody gaps why `(before, ceremony, after)` arms do not seal an auth jar transition. */
export type AuthJarTransitionGapReason =
  | 'no_auth_jar_opened'
  | 'arms_not_on_same_jar'
  | 'host_order_unstamped'
  | 'jar_order_invalid'
  | 'intervening_jar_exchange'
  | 'jar_universe_split'
  | 'wire_auth_custody_unprojected'
  | 'cookie_path_unobserved'
  | 'minted_bearer_universe_split'
  | JarBearerGap
  | JarAtomAlgebraGap
  | 'minted_credential_not_fresh'
  | 'after_bound_to_vault_persona'

/** Result of sealing a `(before, ceremony, after)` transition on a round's `kovo.jar()` ledger. */
export type AuthJarTransitionSeal =
  | { readonly kind: 'attested'; readonly fact: AuthCredentialTransitionFact }
  | {
      readonly kind: 'unattested'
      readonly reason: AuthJarTransitionGapReason
      readonly detail: string
    }

/** Sandbox-facing `kovo.jar()` handle (frozen; never exposes jar secrets or session keys). */
export interface SandboxAuthJar {
  readonly id: string
  readonly fetch: (url: unknown, init?: unknown) => Promise<unknown>
}

/** The jar's JSON bearer: none declared, or its host custody. */
type JarBearer =
  | { readonly kind: 'cookies_only' }
  | { readonly kind: 'declared'; readonly custody: JarBearerCustody }

interface JarRecord {
  readonly jarId: string
  readonly sessionKey: string
  readonly exchangeIds: string[]
  /** Its answered exchanges, oldest first: where a `cookie` token binding is read. */
  readonly answered: RecordedProveExchange[]
  /** Exchanges whose request carried >= 1 host-substituted `user.secret` vault value (a login replay). */
  readonly vaultSecretExchangeIds: Set<string>
  /** Exchanges whose request carried a persona's own secret (a vault value or factor code, never a lease's mint). */
  readonly personaSecretExchangeIds: Set<string>
  readonly bearer: JarBearer
  /** Whom the jar is signed in as, once the target proved it. */
  readonly account: JarAccountCustody
  /** Settles (never rejects) once every request queued on the jar so far is answered or failed. */
  tail: Promise<void>
}

interface RoundAuthJarLedger {
  nextId: number
  readonly jars: Map<string, JarRecord>
  readonly byExchangeId: Map<string, JarRecord>
}

/** Round-scoped auth jar ledger, released deterministically by `state.deferred` at round end. */
const ROUND_AUTH_JARS = new WeakMap<RoundState, RoundAuthJarLedger>()

/** Host-owned jar lineage of a recorded round exchange; an untracked hop has no jar. */
export function roundAuthJarIdOf(state: RoundState, exchangeId: string): string | null {
  return ROUND_AUTH_JARS.get(state)?.byExchangeId.get(exchangeId)?.jarId ?? null
}

/** The bearer token one recorded jar hop's answer minted, and whether any exchange outside its jar shows it. */
export interface RoundJarBearerMint {
  readonly valueHmac: WireBindingHmac
  readonly credentialPath: readonly string[]
  readonly freshAcrossRun: boolean
}

/**
 * What {@link sealAuthJarTransition} seals of a mint, for a round whose jar sent no read before it (`null`: the hop minted
 * no bearer the host holds). `run` is every exchange of the run.
 */
export function roundJarBearerMintOf(
  state: RoundState,
  exchangeId: string,
  run: readonly HostExchangeFact[],
): RoundJarBearerMint | null {
  const jar = ROUND_AUTH_JARS.get(state)?.byExchangeId.get(exchangeId)
  if (jar?.bearer.kind !== 'declared') return null
  const { custody } = jar.bearer
  const outcome = custody.outcomeOf(exchangeId)
  if (outcome?.kind !== 'minted') return null
  const { valueHmac } = outcome
  const outside = run.filter(f => !jar.exchangeIds.includes(f.exchangeId))
  const freshAcrossRun = !custody.isSeenOn(outside, valueHmac)
  return { valueHmac, credentialPath: custody.credentialPath, freshAcrossRun }
}

/** Where the token `value` was minted, when jar hop `exchangeId` rode a `kovo.jar({ bearer, from })` jar that holds it. */
export function roundJarTokenMintOf(
  state: RoundState,
  exchangeId: string,
  value: string,
): Extract<MintedBearerProvenance, { readonly kind: 'minted_bearer' }> | null {
  const bearer = ROUND_AUTH_JARS.get(state)?.byExchangeId.get(exchangeId)?.bearer
  if (bearer?.kind !== 'declared' || !bearer.custody.holds(value)) return null
  const { provenance } = bearer.custody
  return provenance.kind === 'minted_bearer' ? provenance : null
}

const jarMisuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`kovo.jar: ${problem}`, JAR_USAGE)

/** Run `send` once every request queued on `jar` before it has settled (FIFO; a failed one never blocks the next). */
function inJarOrder<T>(jar: JarRecord, send: () => Promise<T>): Promise<T> {
  const turn = jar.tail.then(send)
  const settled = (): void => undefined
  jar.tail = turn.then(settled, settled)
  return turn
}

/** Dependencies injected by `openRoundSandbox` to bind `kovo.jar()` to the round's real wire & frame spine. */
export interface RoundAuthJarsDeps {
  readonly core: ProveHostCore
  readonly state: RoundState
  readonly scriptFile: string
  readonly normalizeScoped: (...args: unknown[]) => NormalizedUserFetchCall
  /** Read at the call: whether a declared `csrf` binding may add its token to a request sent now. */
  readonly csrfProofMode: () => CsrfProofMode
  readonly frameAt: (site: ScriptCallCapture) => (recorded: RecordedProveExchange) => unknown
  readonly gate: <T>(op: () => Promise<T>) => Promise<T>
  readonly cleanupWarnings: ProofCleanupWarning[]
}

/** `kovo.jar()` options. */
interface KovoAuthJarOptions {
  /** JSON Pointer to the response leaf that holds the token. */
  readonly bearer?: unknown
  /** The response of this round that minted it; absent: a login the jar itself sends. */
  readonly from?: unknown
  /** The header the token rides in, and the auth-scheme before it (`JarBearerHeaderSpec`). */
  readonly header?: unknown
  readonly scheme?: unknown
}

/** The host-owned copy of the options one `kovo.jar(...)` call passed. */
function jarOptionsOf(args: readonly unknown[]): KovoAuthJarOptions {
  if (args.length > 1) throw jarMisuse('kovo.jar() takes one options object')
  if (args[0] === undefined) return {}
  const opts = snapshotRealmInput(args[0], 'options', JAR_OPTION_HANDLES, jarMisuse)
  if (opts === null || typeof opts !== 'object' || Array.isArray(opts))
    throw jarMisuse("kovo.jar() options must be an object such as { bearer: '/access_token' }")
  const { bearer, from, header, scheme, ...others }: KovoAuthJarOptions = opts
  const [unknown] = Object.keys(others)
  if (unknown !== undefined) throw jarMisuse(`unknown kovo.jar() option "${unknown}"`)
  return { bearer, from, header, scheme }
}

/** The jar's bearer custody. */
function jarBearerOf(
  jarId: string,
  { bearer, from, header, scheme }: KovoAuthJarOptions,
): JarBearer {
  if (bearer === undefined) {
    if (from !== undefined)
      throw jarMisuse(
        "from needs bearer: the JSON Pointer to the token in that response ('/token')",
      )
    if (header !== undefined || scheme !== undefined)
      throw jarMisuse("header and scheme need bearer: the JSON Pointer to the token ('/token')")
    return { kind: 'cookies_only' }
  }
  if (typeof bearer !== 'string')
    throw jarMisuse('bearer must be a JSON Pointer string to the response leaf holding the token')
  const spec = jarBearerHeaderSpecOf(header, scheme, jarMisuse)
  try {
    const path = parseProveJsonPath(bearer)
    return { kind: 'declared', custody: new JarBearerCustody(jarId, path, spec) }
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
    throw jarMisuse(`bearer is no JSON Pointer (${err.message})`)
  }
}

/** The bearer custody one prepared hop of `jar` runs under; a hop to another copy of the target is refused unsent. */
function hopBearerOf({ bearer }: JarRecord, prepared: PreparedExchange): HopJarBearer {
  if (bearer.kind === 'cookies_only') return NO_JAR_BEARER
  const ride = bearer.custody.rideTo(prepared)
  if (ride === 'split')
    throw jarMisuse(
      'minted_bearer_universe_split: this hop runs on another copy of the target than the one that minted the ' +
        "jar's bearer; sign in and read on one copy",
    )
  return { kind: 'jar', custody: bearer.custody, rides: ride === 'ride' }
}

/** Reject `cookies` / `redirect: 'follow'` / principal credential headers so jar custody comes solely from the wire. */
function assertHostCustodiedJarInit(init: unknown, call: NormalizedUserFetchCall): void {
  if (init !== undefined) {
    const snapped = snapshotRealmInput(init, 'init', NO_REALM_HANDLES, jarMisuse)
    if (
      snapped !== null &&
      typeof snapped === 'object' &&
      !Array.isArray(snapped) &&
      Object.hasOwn(snapped, 'cookies')
    ) {
      throw jarMisuse('fetch refuses manual cookies; kovo.jar() cookies are host-custodied')
    }
  }
  if (call.redirect === 'follow') {
    throw jarMisuse(
      "fetch refuses redirect: 'follow'; send each hop yourself to keep hop custody: " +
        "const res = await jar.fetch(url, { redirect: 'manual' }); const location = res.headers.get('location'); " +
        'if (location) await jar.fetch(new URL(location, res.url))',
    )
  }
  const bound =
    typeof call.csrf === 'object' && call.csrf.to.kind === 'header' ? [call.csrf.to.name] : []
  for (const name of [...Object.keys(call.req.headers ?? {}), ...bound]) {
    if (CREDENTIAL_HEADERS.has(name.trim().toLowerCase())) {
      throw jarMisuse(
        `fetch refuses credential header "${name}"; kovo.jar() credentials must come from wire transitions`,
      )
    }
  }
}

/** A fresh signed-out jar `jarId` on the round's ledger, released with it. */
function addJar(
  core: ProveHostCore,
  state: RoundState,
  ledger: RoundAuthJarLedger,
  jarId: string,
  bearer: JarBearer,
): JarRecord {
  ledger.nextId += 1
  const sessionKey = `${state.session}:auth-jar:${jarId}`
  const record: JarRecord = {
    jarId,
    sessionKey,
    exchangeIds: [],
    answered: [],
    vaultSecretExchangeIds: new Set(),
    personaSecretExchangeIds: new Set(),
    bearer,
    account: new JarAccountCustody(
      ...([core, state, sessionKey] as const),
      () => (bearer.kind === 'declared' ? bearer.custody.heldHeaders() : new Map()),
      bearer.kind === 'declared' ? { header: bearer.custody.headerName } : {},
    ),
    tail: Promise.resolve(),
  }
  ledger.jars.set(jarId, record)
  return record
}

/** Send one hop of `record`, recorded on `on`: a hop of the jar's own round (`owner`) also joins the jar's custody. */
async function sendJarHop(
  core: ProveHostCore,
  on: RoundState,
  owner: RoundState,
  ledger: RoundAuthJarLedger,
  record: JarRecord,
  req: ProveHttpRequest,
): Promise<RecordedProveExchange> {
  const { bearer } = record
  const prepared = await prepareJarExchange(core, on, owner, record.jarId, record.account, req)
  const recorded = await dispatchPreparedExchange(core, on, {
    ...prepared,
    jarBearer: hopBearerOf(record, prepared),
    sessionKey: record.sessionKey,
    disableAutoReauth: true,
  })
  record.answered.push(recorded)
  if (on !== owner) return recorded
  record.exchangeIds.push(recorded.exchangeId)
  if (prepared.secrets.kind === 'carried') record.vaultSecretExchangeIds.add(recorded.exchangeId)
  ledger.byExchangeId.set(recorded.exchangeId, record)
  if (bearer.kind === 'declared')
    bearer.custody.settle(core, owner.session, recorded.exchangeId, prepared)
  const personaSecret = hopCarriesPersonaSecret(owner, prepared)
  if (personaSecret) record.personaSecretExchangeIds.add(recorded.exchangeId)
  record.account.settle({
    exchange: recorded,
    personaSecret,
    bearer: bearerOutcomeOf(record, recorded.exchangeId),
  })
  return recorded
}

/**
 * The host's own fresh jar for replaying the login `sourceId` a script jar sent: signed out, and reading its bearer (if
 * any) at the same response leaf. Returns the jar's send, one hop at a time (`null`: no jar of the round sent `sourceId`).
 */
export function openHostReplayJar(
  core: ProveHostCore,
  state: RoundState,
  sourceId: string,
): ((req: ProveHttpRequest) => Promise<RecordedProveExchange>) | null {
  const ledger = ROUND_AUTH_JARS.get(state)
  const source = ledger?.byExchangeId.get(sourceId)
  if (ledger === undefined || source === undefined) return null
  const jarId = `jar-${ledger.nextId + 1}`
  const bearer: JarBearer =
    source.bearer.kind === 'declared'
      ? {
          kind: 'declared',
          custody: source.bearer.custody.freshFor(jarId),
        }
      : source.bearer
  const record = addJar(core, state, ledger, jarId, bearer)
  return req => inJarOrder(record, () => sendJarHop(core, state, state, ledger, record, req))
}

/** Open the round's `kovo.jar()` factory, wired into the round's isolated broker jars and deterministic teardown. */
export function openRoundAuthJars(deps: RoundAuthJarsDeps): (...args: unknown[]) => SandboxAuthJar {
  const { core, state, scriptFile, normalizeScoped, frameAt, gate, cleanupWarnings } = deps
  const ledger: RoundAuthJarLedger = {
    nextId: 0,
    jars: new Map(),
    byExchangeId: new Map(),
  }
  ROUND_AUTH_JARS.set(state, ledger)
  let afterEachRound: RoundState | null = null
  state.deferred.push(() => {
    for (const jar of ledger.jars.values()) {
      jar.account.close()
      core.wire.endSession(jar.sessionKey)
    }
    ledger.jars.clear()
    ledger.byExchangeId.clear()
    ROUND_AUTH_JARS.delete(state)
  })

  return (...args: unknown[]): SandboxAuthJar => {
    const jarId = `jar-${ledger.nextId + 1}`
    const options = jarOptionsOf(args)
    const bearer = jarBearerOf(jarId, options)
    const mintOrigin =
      bearer.kind === 'declared' && options.from !== undefined
        ? adoptMintedBearer(
            core,
            state,
            bearer.custody,
            options.from,
            id => ledger.byExchangeId.get(id),
            jarMisuse,
          )
        : null
    const record = addJar(core, state, ledger, jarId, bearer)
    core.onCounter?.('coding_prove.auth_jar.opened')
    if (mintOrigin !== null && bearer.kind === 'declared') {
      const { provenance } = bearer.custody
      if (provenance.kind === 'minted_bearer') record.account.adopt(mintOrigin, provenance)
    }

    const fetch = (input: unknown, init?: unknown): Promise<unknown> => {
      const url = urlArgumentOf(input) // read at the call: the gate normalizes later
      const framed = frameAt(captureScriptCall(fetch, scriptFile, 'kovo.jar.fetch'))
      const cleanup = inAfterEachCleanup()
      const proofMode = deps.csrfProofMode()
      return gate(async () => {
        const call =
          init === undefined
            ? normalizeScoped(ANONYMOUS_PERSONA, url)
            : normalizeScoped(ANONYMOUS_PERSONA, url, init)
        assertHostCustodiedJarInit(init, call)
        assertNoPostSyncSerialTwin(state, call)
        const on = cleanup
          ? (afterEachRound ??= postVerdictSubRound(state, armerCounterSinkOf(core)))
          : state
        const send = async (req: ProveHttpRequest) => {
          const recorded = await sendJarHop(core, on, state, ledger, record, req)
          if (cleanup && (recorded.status < 200 || recorded.status > 299)) {
            cleanupWarnings.push({
              kind: 'non_2xx',
              round: state.round,
              method: recorded.method,
              path: scrubMintedSecretsFromBody(recorded.path, state),
              status: recorded.status,
            })
          }
          return { recorded, res: framed(recorded) }
        }
        // One turn of the jar's queue: no other request of the jar comes between a token read and its request.
        return inJarOrder(record, async () => {
          const base = new URL(call.req.url, core.targetOrigin)
          const bound = await bindCsrfRequest(proofMode, call.csrf, call.req, {
            read: async path =>
              (await send({ method: 'GET', url: new URL(path, base).href })).recorded,
            issued: () => record.answered.filter(e => e.origin === base.origin),
          })
          const { recorded, res } = await send(bound.req)
          noteMaskedCsrfBinding(state.notes, bound, recorded)
          refuseRedirectResponse(call.redirect, recorded.status)
          return res
        })
      })
    }

    return Object.freeze({ id: jarId, fetch })
  }
}

const unattested = (
  reason: AuthJarTransitionGapReason,
  detail: string,
): Extract<AuthJarTransitionSeal, { kind: 'unattested' }> => ({
  kind: 'unattested',
  reason,
  detail,
})

/**
 * The hop's `Set-Cookie` transitions with the path each one stores or clears, or `null` when the recorded response
 * header no longer shows the same cookies in the same order (cut by the broker, or an ambiguous fold): fail closed.
 */
function cookieTransitionsOf(
  fact: HostExchangeFact,
  transitions: readonly SetCookieTransition[],
  requestPath: string,
): JarCookieTransition[] | null {
  if (transitions.length === 0) return []
  if (fact.responseSetCookieHeaderTruncated === true) return null
  const cookies = custodySetCookieLines(headerCI(fact.responseHeaders, 'set-cookie')).flatMap(
    line => setCookieAttributes(line) ?? [],
  )
  if (cookies.length !== transitions.length) return null
  const out: JarCookieTransition[] = []
  for (const [i, t] of transitions.entries()) {
    const cookie = cookies[i]
    if (cookie?.name !== t.name) return null
    out.push({ ...t, path: normalizeCookiePath(cookie.attributes.get('path'), requestPath) })
  }
  return out
}

const bearerOutcomeOf = ({ bearer }: JarRecord, exchangeId: string) =>
  bearer.kind === 'declared' ? bearer.custody.outcomeOf(exchangeId) : undefined

/** The token hop `exchangeId` minted on `jar`, as the atom algebra reads it (empty: none). */
function bearerTransitionsOf({ bearer }: JarRecord, exchangeId: string): JarBearerTransition[] {
  if (bearer.kind !== 'declared') return []
  const minted = bearer.custody.outcomeOf(exchangeId)
  return minted?.kind === 'minted'
    ? [{ kind: 'bearer_minted', header: bearer.custody.headerName, valueHmac: minted.valueHmac }]
    : []
}

/** One jar exchange as the atom algebra reads it, or the gap that leaves its wire custody unread. */
function jarHopOf(
  fact: HostExchangeFact | undefined,
  jar: JarRecord,
  exchangeId: string,
):
  | { readonly kind: 'read'; readonly hop: JarWireHop; readonly personaBound: boolean }
  | Extract<AuthJarTransitionSeal, { kind: 'unattested' }> {
  const wire = fact?.wireAuthCustody
  if (!fact || !wire) {
    return unattested(
      'wire_auth_custody_unprojected',
      `jar ${jar.jarId} exchange ${exchangeId} lacks projected broker wireAuthCustody`,
    )
  }
  const requestPath = URL.canParse(fact.url) ? new URL(fact.url).pathname : null
  const transitions =
    requestPath === null ? null : cookieTransitionsOf(fact, wire.setCookieTransitions, requestPath)
  if (requestPath === null || transitions === null) {
    return unattested(
      'cookie_path_unobserved',
      `jar ${jar.jarId} exchange ${exchangeId} recorded no readable path for every cookie it set`,
    )
  }
  const personaBound = wire.hostPersonaBinding.kind !== 'unbound'
  const vaultReplay = jar.vaultSecretExchangeIds.has(exchangeId) || personaBound
  return {
    kind: 'read',
    hop: {
      ...{ requestPath, presented: wire.wireCredentialAtoms, vaultReplay },
      transitions: [...transitions, ...bearerTransitionsOf(jar, exchangeId)],
    },
    personaBound,
  }
}

/** A stamped exchange's host order span, `null` when either stamp is absent (never a completion-`seq` guess). */
function hostSpanOf(
  state: RoundState,
  exchangeId: string,
): { readonly sent: number; readonly done: number } | null {
  const { sentOrder, doneOrder } = roundHostOrder(state, exchangeId)
  return sentOrder === null || doneOrder === null ? null : { sent: sentOrder, done: doneOrder }
}

/**
 * Seal a host-attested `AuthCredentialTransitionFact` for `(before, ceremony, after)` from the round's `kovo.jar()` ledger
 * and the host fact log's broker-projected `wireAuthCustody`. Fails closed on any missing or unverified custody fact.
 */
export function sealAuthJarTransition(
  core: ProveHostCore,
  state: RoundState,
  arms: {
    readonly before: RecordedProveExchange
    readonly ceremony: JarCeremony<RecordedProveExchange>
    readonly after: RecordedProveExchange
  },
): AuthJarTransitionSeal {
  const ledger = ROUND_AUTH_JARS.get(state)
  if (!ledger || ledger.jars.size === 0) {
    return unattested(
      'no_auth_jar_opened',
      'no kovo.jar() was opened in this round (record beforeRead -> probe -> afterRead on one kovo.jar())',
    )
  }
  const [firstHop, ...laterHops] = arms.ceremony
  const ceremonyIds: JarCeremony<string> = [
    firstHop.exchangeId,
    ...laterHops.map(ex => ex.exchangeId),
  ]
  const beforeId = arms.before.exchangeId
  const afterId = arms.after.exchangeId
  const jar = ledger.byExchangeId.get(beforeId)
  if (!jar || [...ceremonyIds, afterId].some(id => ledger.byExchangeId.get(id) !== jar)) {
    return unattested(
      'arms_not_on_same_jar',
      'beforeRead, probe, and afterRead must all run on the same kovo.jar() instance (never a vault persona session)',
    )
  }
  // Every jar hop up to `after`: cookies any of them left behind can ride a later one.
  const chain = jar.exchangeIds.slice(0, jar.exchangeIds.indexOf(afterId) + 1)
  const spans = new Map<string, { readonly sent: number; readonly done: number }>()
  for (const id of new Set([...chain, beforeId, ...ceremonyIds])) {
    const span = hostSpanOf(state, id)
    if (!span) {
      return unattested(
        'host_order_unstamped',
        `jar ${jar.jarId} exchange ${id} has no host sentOrder / doneOrder stamps`,
      )
    }
    spans.set(id, span)
  }
  const answeredInOrder = (ids: readonly string[]): boolean =>
    ids.every((id, i) => {
      const span = spans.get(id)
      const next = i + 1 < ids.length ? spans.get(ids[i + 1]!) : null
      return (
        span !== undefined &&
        span.sent < span.done &&
        (next === null || (next !== undefined && span.done < next.sent))
      )
    })
  if (!answeredInOrder(chain) || !answeredInOrder([beforeId, ...ceremonyIds, afterId])) {
    return unattested(
      'jar_order_invalid',
      `jar ${jar.jarId} exchanges are not in strict host order beforeRead < probe < afterRead`,
    )
  }
  const beforeAt = chain.indexOf(beforeId)
  const declared = new Set<string>(ceremonyIds)
  const undeclared = chain.slice(beforeAt + 1, -1).find(id => !declared.has(id))
  if (undeclared !== undefined) {
    return unattested(
      'intervening_jar_exchange',
      `jar ${jar.jarId} recorded exchange ${undeclared} inside beforeRead -> probe -> afterRead that is no ceremony hop`,
    )
  }
  // A host replay as the jar's account rides the same cookies without a turn of the jar's queue.
  const persona = jarAccountPersonaOf(jar.sessionKey)
  const windowOpens = spans.get(beforeId)!.sent
  const windowCloses = spans.get(afterId)!.done
  const replay = state.exchanges.find(ex => {
    if (ex.actorPersona !== persona || ledger.byExchangeId.has(ex.exchangeId)) return false
    const span = hostSpanOf(state, ex.exchangeId)
    return span === null || (span.sent < windowCloses && span.done > windowOpens)
  })
  if (replay !== undefined) {
    return unattested(
      'intervening_jar_exchange',
      `jar ${jar.jarId} was also ridden by exchange ${replay.exchangeId} inside beforeRead -> probe -> afterRead`,
    )
  }
  if (
    forkFreshStateOf(
      state.fork.scopes,
      chain.map(exchangeId => ({ exchangeId })),
    ).kind === 'split'
  ) {
    return unattested(
      jar.bearer.kind === 'declared' ? 'minted_bearer_universe_split' : 'jar_universe_split',
      `jar ${jar.jarId} exchanges did not all run on the live target or on one fork`,
    )
  }
  for (const id of ceremonyIds) {
    const outcome = bearerOutcomeOf(jar, id)
    if (outcome?.kind === 'refused')
      return unattested(
        outcome.reason,
        `jar ${jar.jarId} never held the token exchange ${id} served at its bearer path`,
      )
  }
  // A host-substituted vault value is persona custody the broker never projects as a wire atom (any header / body
  // carrier): `beforeRead` must start credential-free and `afterRead` may ride ONLY the ceremony-minted credential.
  if (jar.vaultSecretExchangeIds.has(beforeId)) {
    return unattested(
      'pre_probe_jar_not_credential_free',
      `beforeRead ${beforeId} carried a user.secret() vault value on jar ${jar.jarId}`,
    )
  }
  if (jar.vaultSecretExchangeIds.has(afterId)) {
    return unattested(
      'after_carries_non_probe_credential',
      `afterRead ${afterId} carried a user.secret() vault value on jar ${jar.jarId}`,
    )
  }
  const factLog = evidenceFactLog(core.evidence)
  const hops: JarWireHop[] = []
  for (const [i, id] of chain.entries()) {
    const read = jarHopOf(factLog?.getExchange(id), jar, id)
    if (read.kind === 'unattested') return read
    if (i >= beforeAt && read.personaBound) {
      return unattested(
        'after_bound_to_vault_persona',
        `jar ${jar.jarId} carried a vault persona binding instead of an isolated anonymous transition`,
      )
    }
    hops.push(read.hop)
  }
  const [before, firstCeremonyHop, ...rest] = hops.slice(beforeAt)
  const after = rest.pop()
  if (!before || !firstCeremonyHop || !after)
    throw new TypeError('kovo.jar: an ordered before -> ceremony -> after chain holds >= 3 hops')
  const algebra = sealJarAtomAlgebra({
    priorHops: hops.slice(0, beforeAt),
    before,
    ceremony: [firstCeremonyHop, ...rest],
    after,
  })
  if (algebra.kind === 'unattested') {
    return unattested(algebra.reason, `jar ${jar.jarId}: ${algebra.detail}`)
  }
  const carriedMinted = algebra.carriedMinted
  // Freshness: no carried minted HMAC may appear in a round exchange sent before the ceremony was fully answered.
  const ceremonyDone = spans.get(ceremonyIds.at(-1)!)!.done
  const priorHmacs = new Set<string>()
  for (const ex of state.exchanges) {
    if (declared.has(ex.exchangeId)) continue
    const span = hostSpanOf(state, ex.exchangeId)
    if (!span) {
      return unattested(
        'host_order_unstamped',
        `round exchange ${ex.exchangeId} has no host sentOrder / doneOrder stamps`,
      )
    }
    if (ceremonyDone < span.sent) continue
    const priorWire = factLog && sealedRoundFactOf(ex, factLog)?.wireAuthCustody
    if (!priorWire) {
      return unattested(
        'wire_auth_custody_unprojected',
        `prior exchange ${ex.exchangeId} lacks projected wireAuthCustody`,
      )
    }
    for (const a of priorWire.wireCredentialAtoms) priorHmacs.add(a.valueHmac)
    for (const t of priorWire.setCookieTransitions) {
      if (t.kind === 'minted') priorHmacs.add(t.valueHmac)
    }
  }
  const carriedMintedHmacs = [...new Set(carriedMinted.map(a => a.valueHmac))].sort()
  if (carriedMintedHmacs.some(h => priorHmacs.has(h))) {
    return unattested(
      'minted_credential_not_fresh',
      `credential carried on afterRead ${afterId} was already observed before the ceremony on jar ${jar.jarId} minted it`,
    )
  }
  const transitionedCookies = [
    ...new Set(carriedMinted.flatMap(a => (a.carrier === 'cookie' ? [a.name] : []))),
  ].sort()
  const sealedCore: TransitionCore = {
    jarId: jar.jarId,
    sessionKey: jar.sessionKey,
    beforeExchangeId: beforeId,
    ceremonyExchangeIds: Object.freeze(ceremonyIds),
    ceremonyCarriedVaultSecret: ceremonyIds.some(id => jar.vaultSecretExchangeIds.has(id)),
    afterExchangeId: afterId,
    carriedMintedHmacs: Object.freeze(carriedMintedHmacs),
    elevatedCredentialFingerprint: wireAtomsFingerprint(after.presented),
    principal: { kind: 'unattributed' },
  }
  core.onCounter?.('coding_prove.auth_jar.ceremony_sealed')
  const carriedBearer = carriedMinted.find(a => a.carrier === 'header')
  if (carriedBearer !== undefined && jar.bearer.kind === 'declared') {
    const mintExchangeId = ceremonyIds.findLast(id => {
      const outcome = bearerOutcomeOf(jar, id)
      return outcome?.kind === 'minted' && outcome.valueHmac === carriedBearer.valueHmac
    })
    if (mintExchangeId === undefined)
      throw new TypeError('kovo.jar: a carried ceremony bearer has no ceremony hop that minted it')
    const { credentialPath } = jar.bearer.custody
    return {
      kind: 'attested',
      fact: Object.freeze({
        ...{ ...sealedCore, kind: 'minted_bearer', credentialPath, mintExchangeId },
        transitionedCookies: Object.freeze(transitionedCookies),
      }),
    }
  }
  const [firstCookie, ...otherCookies] = transitionedCookies
  if (firstCookie === undefined)
    throw new TypeError('kovo.jar: a sealed transition carries neither a new cookie nor a bearer')
  return {
    kind: 'attested',
    fact: Object.freeze({
      ...{ ...sealedCore, kind: 'cookie_jar' },
      transitionedCookies: Object.freeze([firstCookie, ...otherCookies] as const),
    }),
  }
}
