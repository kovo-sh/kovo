/**
 * Unified actor surface (`layer: verify`): `kovo.users` and the explicit `kovo.sync` release barrier.
 *
 * `kovo.users` — `const { owner, outsider, peer, admin, anon, all } = kovo.users`. Every entry is the round's full
 * `SandboxPersonaView` (`id`, `rank`, `tenant`, `role`, `authenticated`, `label`) plus `fetch(url, init?)` (the round's
 * brokered send as that persona, Web-`fetch`-shaped, no `role` tag: the phase blocks attribute arms) and
 * `secret(slot)` (the host-custodied vault-value placeholder, substituted only on its allowed login hops). Slots
 * are chosen from the configured topology alone (tenant + declared role rank, never names or vocabulary), in
 * `kovo.personas` order:
 *   - `owner`    — the first authenticated persona below `ADMIN_RANK` that shares its tenant with an `admin`, else the
 *                  first below it with a `peer`, else the first below it, else the first authenticated persona;
 *   - `outsider` — the first authenticated persona in a different (configured) tenant than `owner`;
 *   - `peer`     — another authenticated persona of `owner`'s tenant with the same declared rank;
 *   - `admin`    — an authenticated persona of `owner`'s tenant whose declared rank outranks `owner`'s AND sits at the
 *                  administrative tier (`>= ADMIN_RANK`): a mid-tier lead is never bound as `admin`;
 *   - `anon`     — the unauthenticated `kovo.personas` entry: ALWAYS present (`sandboxPersonaViews` appends it to
 *                  every run), so it is typed non-optional; a persona list without one fails closed.
 * Any other slot the topology cannot fill is `undefined` (so `kovo.users.admin ?? owner` reads cleanly); `all`
 * lists every user in `kovo.personas` order; `disposable()` is the round's round-owned disposable account
 * (`{ email, password }` placeholders of a fresh host-minted identity, rotated every round except a rate-limit proof's,
 * which keeps one identity for both rounds: `prove-disposable-pool.ts`). `disposableUser` is the round's vault pool user
(a closed-registration target's operator pre-provisioned `round_owned_disposable` persona, vault-custodied like every
persona): a full `kovo.users` entry no other round ever holds (round 2 rotates to the next pool user, a rate-limit proof
keeps round 1's), never in `kovo.personas` / `all` / the slots; `undefined` when the pool is empty or none is configured.
 * `kovo.user(id)` is the same user looked up by its `kovo.personas` id (for a topology the slots do not name), as is
 * `kovo.users.<id>` for an id no member or built-in name takes (`bindsAsUsersKey`); an
 * unknown id fails fast with the known ids, and a roster id an explore round reserves for prove rounds fails fast as
 * `persona_reserved_for_prove`. Every user also drives live Playwright pages bound to its host-custodied jar
 * (`prove-playwright-page.ts`): `newPage(options?)`, `pages()` and `waitForEvent('page', options?)`.
 *
 * `user.loginAs(target | externalFlow)` — a fresh host sign-in, resolved as a NEW user bound to the persona the host
 * registered for it (`prove-auth-handshake-round.ts`): `target` = a `kovo.users` entry replays that persona's vault
 * login (a frozen generation `<id>#g<n>`); `externalFlow` = `{ label, steps }`, script-built OAuth / OIDC / SSO /
 * magic-link steps (persona `auth-handshake:<label>`). The sign-in rides its own fresh jar, never the caller's; a
 * failed sign-in rejects with its closed `code` (`login_rejected`, `capture_missing`, ...); its message lists the masked hops.
 *
 * `user.freshSession()` — `user.loginAs(user)` whose session the host never re-mints: once the target ends it, its requests
 * return the target's own 401, and the persona's shared session is untouched.
 *
 * `kovo.sync([() => req1, () => req2, ...])` — the explicit, host-attested release barrier. Each thunk runs in its own
 * capture slot and must issue exactly ONE request (`user.fetch`) synchronously-or-after
 * non-network awaits; that request is captured (normalized, not sent). Only when EVERY arm is captured does the host
 * prepare them, require the round's exclusive `round_lease` quiesce admission (`burst_not_quiesced` otherwise), and
 * release all sends on one host order tick (`BurstRelease`). A thunk that returns or throws without a request fails
 * the whole barrier closed (`burst_partial_arms`); more arms than the broker's in-flight ceiling fail closed
 * (`burst_over_ceiling`); a `5xx` / `429` arm voids the barrier (`burst_arm_unstable`). After a release, replaying one
 * of its state-changing arms serially in the same round (a post-burst serial twin on the mutated object) fails closed
 * (`burst_serial_twin_after_release`): run the serial twin BEFORE `kovo.sync`, or on an independently seeded object.
 * Inside the serial twin of a raced `kovo.probe` (host-only {@link SyncTwinMode}, never script-set) the same barrier
 * awaits its arms one by one, in thunk order or reversed, on that twin's own fresh fork of `S_0`.
 * `Promise.all` stays the untouched language intrinsic.
 */
import type { ProveSandboxMisuseCode } from '../leads/reject-lattice.ts'
import { AsyncLocalStorage } from 'node:async_hooks'
import { ADMIN_RANK } from '../../core/auth/declared-role-rank.ts'
import { canonicalMethod, isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { SandboxPersonaView } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { RealmEventSourceSpec } from './prove-realm-event-source.ts'
import { KOVO_HTTP_USAGE, normalizeFetchInit, refuseRedirectResponse } from './prove-fetch-init.ts'
import { BURST_ARM_CEILING, type ProveBurstArm } from './prove-burst.ts'
import type { KovoPage, UserPagesPort } from './prove-playwright-page.ts'
import { enrolDiffArmPage } from './prove-diff.ts'
import {
  bindsAsUsersKey,
  registerUsersSlotMap,
  type UsersMember,
} from './prove-users-slot-guard.ts'
import { isPageRequestReplayInput } from './prove-page-request-replay.ts'
import type { DisposableAccount } from './prove-disposable-pool.ts'

const KOVO_SYNC_USAGE =
  'await kovo.sync([() => userA.fetch(urlA, initA), () => userB.fetch(urlB, initB), ...]) -> responses in index ' +
  `order; each thunk issues exactly one request; 2..${BURST_ARM_CEILING} arms`

/** One host-custodied jar: Web-`fetch`-shaped brokered sends as its persona (the causal slot resolver's lineage). */
export interface SandboxJar {
  readonly fetch: (url: unknown, init?: unknown) => Promise<unknown>
}

/** One `kovo.users` entry: the persona view plus its brokered request and secret capabilities. */
export interface SandboxUser extends SandboxPersonaView, SandboxJar {
  readonly secret: (slot: unknown) => unknown
  /** A live Playwright page as this persona; tracked and closed on round exit. */
  readonly newPage: (options?: unknown) => Promise<KovoPage>
  /** This persona's open pages (`newPage` pages and the popups they opened). */
  readonly pages: () => readonly KovoPage[]
  /** Resolves with this persona's next opened page (`'page'` only). */
  readonly waitForEvent: (event: unknown, options?: unknown) => Promise<KovoPage>
  /** A fresh host sign-in (`target`'s vault login or a script-built external flow) as a new user. */
  readonly loginAs: (target: unknown) => Promise<SandboxUser>
  /** This persona's own vault login again, as a new user the host never signs in a second time. */
  readonly freshSession: () => Promise<SandboxUser>
  /** A standard `EventSource` constructor over this persona's brokered `fetch` (a realm class at the membrane). */
  readonly EventSource: RealmEventSourceSpec
}

/** What `user.loginAs` signs in: a `kovo.users` entry's vault persona login, or a script-built external flow. */
export type UserLoginTarget =
  | { readonly kind: 'persona_login'; readonly persona: string }
  | { readonly kind: 'external_flow'; readonly flow: unknown }

export type UserSlot = 'owner' | 'outsider' | 'peer' | 'admin' | 'anon'

export interface KovoUsers {
  readonly owner: SandboxUser | undefined
  readonly outsider: SandboxUser | undefined
  readonly peer: SandboxUser | undefined
  readonly admin: SandboxUser | undefined
  readonly anon: SandboxUser
  readonly all: readonly SandboxUser[]
  /** The round's round-owned disposable account placeholders (`prove-disposable-pool.ts`). */
  readonly disposable: () => DisposableAccount
  /** The round's vault pool user (`prove-disposable-pool.ts`); `undefined` when the pool is empty or unconfigured. */
  readonly disposableUser: SandboxUser | undefined
}

export interface KovoUsersDeps {
  /** The round's persona views, in `kovo.personas` order. */
  readonly personas: readonly SandboxPersonaView[]
  /** The round's own brokered send. */
  readonly http: (...args: unknown[]) => Promise<unknown>
  /** The target origin a relative `user.EventSource` URL resolves against. */
  readonly origin: string
  /** The round's vault-value placeholder of `persona`'s `slot` (`user.secret`). */
  readonly secret: (persona: unknown, slot: unknown) => unknown
  /** The round's live browser pages (required: an unbound run browser rejects `browser_unavailable`). */
  readonly pages: UserPagesPort
  /** The round's host sign-in: resolves with the view of the persona it registered (round-scoped). */
  readonly loginAs: (target: UserLoginTarget) => Promise<SandboxPersonaView>
  /** `loginAs` of `persona`'s own vault login, with broker re-auth off for the new persona (`roundPlanHopAutoReauth`). */
  readonly freshSession: (persona: string) => Promise<SandboxPersonaView>
  /** The round's live disposable lease (`kovo.users.disposable()`). */
  readonly disposable: () => DisposableAccount
  /** The vault pool persona view (`kovo.users.disposableUser`), allocated on first call; `undefined`: none held. */
  readonly disposableUser: () => SandboxPersonaView | undefined
}

const LOGIN_AS_USAGE =
  'const fresh = await anon.loginAs(owner) (a kovo.users entry: its vault login) | ' +
  "await anon.loginAs({ label: 'sso', steps: [{ request, capture? }] }) (external flow)"

const sameRank = (a: SandboxPersonaView, b: SandboxPersonaView): boolean => a.rank === b.rank
const outranks = (a: SandboxPersonaView, b: SandboxPersonaView): boolean =>
  a.rank !== null && b.rank !== null && a.rank > b.rank
/** `admin` slot: outranks `owner` at the administrative tier (a mid-tier lead outranks a member but is no admin). */
const adminOver = (a: SandboxPersonaView, owner: SandboxPersonaView): boolean =>
  outranks(a, owner) && a.rank !== null && a.rank >= ADMIN_RANK

/** The `owner` slot: a sub-admin persona whose own tenant fills the most telling slots, whatever the roster order. */
function ownerOf<P extends SandboxPersonaView>(authed: readonly P[]): P | undefined {
  const members = authed.filter(p => p.rank === null || p.rank < ADMIN_RANK)
  const hasMate = (p: P, fits: (mate: P, owner: P) => boolean): boolean =>
    p.tenant !== null && authed.some(m => m.id !== p.id && m.tenant === p.tenant && fits(m, p))
  return (
    members.find(p => hasMate(p, adminOver)) ??
    members.find(p => hasMate(p, sameRank)) ??
    members[0] ??
    authed[0]
  )
}

/** The structural slot assignment over `kovo.personas` (see the module doc). */
export function userSlotsOf<P extends SandboxPersonaView>(
  personas: readonly P[],
): Readonly<Record<Exclude<UserSlot, 'anon'>, P | undefined> & { readonly anon: P }> {
  const anon = personas.find(p => !p.authenticated)
  if (anon === undefined) {
    // Host invariant: `sandboxPersonaViews` appends the unauthenticated `anonymous` entry to every run.
    throw new Error(
      'kovo.users: the persona views carry no unauthenticated entry (anon is required)',
    )
  }
  const authed = personas.filter(p => p.authenticated)
  const owner = ownerOf(authed)
  const tenant = owner?.tenant ?? null
  const tenantMates =
    owner === undefined || tenant === null
      ? []
      : authed.filter(p => p.id !== owner.id && p.tenant === tenant)
  return {
    owner,
    outsider:
      tenant === null ? undefined : authed.find(p => p.tenant !== null && p.tenant !== tenant),
    peer: owner === undefined ? undefined : tenantMates.find(p => sameRank(p, owner)),
    admin: owner === undefined ? undefined : tenantMates.find(p => adminOver(p, owner)),
    anon,
  }
}

const userFetchMisuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`user.fetch: ${problem}`, KOVO_HTTP_USAGE)

/**
 * `user.fetch` as `persona`: one brokered send. The init is normalized at the call (a misuse throws synchronously,
 * so `kovo.sync` captures stay one request per thunk). A request a live page captured (`page.waitForRequest`) replays
 * its host custody as `persona` (`prove-page-request-replay.ts`).
 */
function userFetch(
  deps: Pick<KovoUsersDeps, 'http' | 'pages'>,
  persona: string,
  url: unknown,
  init: unknown,
): Promise<unknown> {
  if (isPageRequestReplayInput(url)) {
    const redirect = (init as { readonly redirect?: unknown } | undefined)?.redirect
    const replay = { ...deps.pages.replayRequest(persona, url, init), redirect }
    return deps.http(persona, normalizeFetchInit(replay, userFetchMisuse))
  }
  if (init === undefined) return deps.http(persona, url)
  const plain = init !== null && typeof init === 'object' && !Array.isArray(init)
  return deps.http(
    persona,
    url,
    plain ? normalizeFetchInit(init as Record<string, unknown>, userFetchMisuse) : init,
  )
}

/** What a `KovoUser` adds to its persona view. */
type UserCapabilities = Omit<SandboxUser, keyof SandboxPersonaView>

/**
 * `data` with `members` as non-enumerable properties (class-instance shape): keys, spread and JSON see the persona view
 * alone, so `JSON.stringify(kovo.personas)` stays the `/kovo-shared/personas.json` projection.
 */
function withHiddenMembers<D extends object, M extends object>(data: D, members: M): D & M {
  const hidden = Object.entries(members).map(([k, value]) => [k, { value }] as const)
  return Object.defineProperties(data, Object.fromEntries(hidden)) as D & M
}

/** `kovo.users` over the round's persona views (every entry a frozen view + bound capabilities). */
export function kovoUsersApi(deps: KovoUsersDeps): KovoUsers {
  // Every user id this surface built (`kovo.users` entries and `loginAs` results). A target arrives as the membrane's
  // host-owned copy (never the frozen original), so a user is recognized by its `id`; an object with `steps` is a flow.
  const userIds = new Set<string>()
  const loginTargetOf = (target: unknown): UserLoginTarget => {
    if (target !== null && typeof target === 'object' && !Array.isArray(target)) {
      if (Object.hasOwn(target, 'steps')) return { kind: 'external_flow', flow: target }
      const id = (target as { readonly id?: unknown }).id
      if (typeof id === 'string' && userIds.has(id)) return { kind: 'persona_login', persona: id }
    }
    throw new ProveSandboxApiMisuseError(
      'user.loginAs takes a kovo.users entry or an external flow { label, steps }',
      LOGIN_AS_USAGE,
    )
  }
  const userOf = (view: SandboxPersonaView): SandboxUser => {
    const data: SandboxPersonaView = {
      id: view.id,
      tenant: view.tenant,
      role: view.role,
      authenticated: view.authenticated,
      rank: view.rank,
      label: view.label,
      custody: view.custody,
      exploreSendable: view.exploreSendable,
      plantedRowCount: view.plantedRowCount,
    }
    const capabilities: UserCapabilities = {
      fetch: (url: unknown, init?: unknown) => userFetch(deps, view.id, url, init),
      secret: (slot: unknown) => deps.secret(view.id, slot),
      newPage: async (options?: unknown) =>
        enrolDiffArmPage(await deps.pages.newPage(view.id, options)),
      pages: () => deps.pages.pages(view.id),
      waitForEvent: async (event: unknown, options?: unknown) => {
        if (event !== 'page') {
          throw new ProveSandboxApiMisuseError(
            `user.waitForEvent supports 'page' only, got ${typeof event === 'string' ? event : typeof event}`,
            "await user.waitForEvent('page', { timeout? })",
          )
        }
        return deps.pages.waitForPage(view.id, options)
      },
      loginAs: async (target: unknown) => userOf(await deps.loginAs(loginTargetOf(target))),
      freshSession: async () => {
        if (!view.authenticated)
          throw new ProveSandboxApiMisuseError(
            `user.freshSession: ${view.id} has no login to repeat`,
            'const victim = await owner.freshSession()',
          )
        return userOf(await deps.freshSession(view.id))
      },
      EventSource: new RealmEventSourceSpec(
        (url, init) => deps.http(view.id, url, init),
        deps.origin,
      ),
    }
    const user = Object.freeze(withHiddenMembers(data, capabilities))
    userIds.add(view.id)
    return user
  }
  const users = deps.personas.map(userOf)
  const slots = userSlotsOf(users)
  // Never a roster entry (`all`, slots, `kovo.user(id)`): only this handle reaches the round's pool user.
  // A lazy getter: only a script that reads it claims a pool slot (`prove-disposable-pool.ts`).
  let disposableUser: { readonly user: SandboxUser | undefined } | null = null
  const members: Pick<KovoUsers, UsersMember> = {
    ...slots,
    all: Object.freeze(users),
    disposable: () => deps.disposable(),
    get disposableUser(): SandboxUser | undefined {
      if (disposableUser === null) {
        const view = deps.disposableUser()
        disposableUser = { user: view === undefined ? undefined : userOf(view) }
      }
      return disposableUser.user
    },
  }
  // `kovo.users.<personaId>`: the same user `kovo.user(id)` returns, hidden so the map still enumerates its members only.
  for (const user of users)
    if (bindsAsUsersKey(user.id)) Object.defineProperty(members, user.id, { value: user })
  // The realm copy fails fast on a read of any other name (`kovo.users.find`, an unknown id).
  const map: KovoUsers = Object.freeze(members)
  return registerUsersSlotMap(
    map,
    users.map(u => u.id),
  )
}

/** The closed slot names `kovo.user(slot)` resolves (`disposableUser` is no slot: reading it claims a pool user). */
const USER_SLOTS = {
  owner: true,
  outsider: true,
  peer: true,
  admin: true,
  anon: true,
} as const satisfies Record<UserSlot, true>
const isUserSlot = (id: unknown): id is UserSlot =>
  typeof id === 'string' && Object.hasOwn(USER_SLOTS, id)

/** A `KovoUserSlot` reference as its persona id, an id of the same spelling first; anything else passes unchanged. */
export function slotPersonaIdOf(users: KovoUsers, ref: unknown): unknown {
  if (!isUserSlot(ref) || users.all.some(u => u.id === ref)) return ref
  return users[ref]?.id ?? ref
}

const USER_USAGE =
  "const user = kovo.user(kovo.personas[i].id) | kovo.user('owner' | 'outsider' | 'peer' | 'admin' | 'anon')"

/** The counter both reserved-persona refusals record (`kovo.user` here, the dispatch gate in `prove-host-core.ts`). */
const RESERVED_PERSONA_REFUSED_COUNTER = 'coding_prove.explore.reserved_persona_refused'

/**
 * `kovo.user(ref)`: the `kovo.users` entry of a `kovo.personas` id or of a closed slot name (an id wins over a slot of
 * the same spelling; a slot the topology left unfilled fails fast). A `reserved` id (a configured roster persona this
 * explore round withholds for prove rounds; empty in a proof round) fails fast as `persona_reserved_for_prove` naming
 * the sendable ids (counted as `RESERVED_PERSONA_REFUSED_COUNTER`, exactly like the dispatch gate's refusal); any other
 * unknown id fails fast with the known ids, the filled slots and a `kovo.user(<real id>)` example.
 */
export function kovoUserApi(
  users: KovoUsers,
  reserved: ReadonlySet<string>,
  counter: (name: string) => void,
): (id: unknown) => SandboxUser {
  const byId = new Map(users.all.map(u => [u.id, u]))
  const knownIds = [...byId.keys()].join(', ') || '(none)'
  const [exampleId] = byId.keys()
  const usage =
    exampleId === undefined
      ? USER_USAGE
      : `const user = kovo.user(${JSON.stringify(exampleId)}); ${USER_USAGE}`
  const filledSlots = (): string =>
    Object.keys(USER_SLOTS)
      .filter(isUserSlot)
      .flatMap(slot => {
        const filler = users[slot]
        return filler === undefined ? [] : [`${slot} = ${JSON.stringify(filler.id)}`]
      })
      .join(', ') || '(none)'
  return id => {
    const user = typeof id === 'string' ? byId.get(id) : undefined
    if (user !== undefined) return user
    if (typeof id === 'string' && reserved.has(id)) {
      counter(RESERVED_PERSONA_REFUSED_COUNTER)
      throw new ProveSandboxApiMisuseError(
        `kovo.user: persona ${id} is reserved for prove rounds (excluded in explore); use a sendable explore ` +
          `persona: ${knownIds}`,
        `${USER_USAGE}; or wrap the ${JSON.stringify(id)} send in kovo.probe(() => ...): kovo-run ` +
          'runs a kovo.probe(...) script as a proof round (no --prove flag needed)',
        'persona_reserved_for_prove',
      )
    }
    if (isUserSlot(id)) {
      const slotUser = users[id]
      if (slotUser !== undefined) return slotUser
      throw new ProveSandboxApiMisuseError(
        `kovo.user: no persona of this run fills slot ${id} (got ${JSON.stringify(id)}); known ids: ${knownIds}; ` +
          `filled slots: ${filledSlots()}`,
        usage,
      )
    }
    throw new ProveSandboxApiMisuseError(
      `kovo.user: unknown persona id ${typeof id === 'string' ? JSON.stringify(id) : typeof id}; ` +
        `known ids: ${knownIds}; filled slots: ${filledSlots()}`,
      usage,
    )
  }
}

const syncMisuse = (
  problem: string,
  code: ProveSandboxMisuseCode = 'sandbox_api_misuse',
): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`kovo.sync: ${problem}`, KOVO_SYNC_USAGE, code)

/** One thunk's capture slot: `capturing` until its one request is captured, then `released` (requests run live). */
interface SyncSlot {
  phase: 'capturing' | 'captured' | 'released'
  readonly index: number
  arm: ProveBurstArm | null
  readonly captured: PromiseWithResolvers<void>
  readonly response: PromiseWithResolvers<unknown>
}

const syncSlotStore = new AsyncLocalStorage<SyncSlot>()

/**
 * The `user.fetch` capture seam: inside a capturing `kovo.sync` thunk, the request is normalized and captured (its
 * response promise resolves at the barrier release); anywhere else `null` (the caller sends live).
 */
export function captureSyncArm(arm: () => ProveBurstArm): Promise<unknown> | null {
  const slot = syncSlotStore.getStore()
  if (slot === undefined || slot.phase === 'released') return null
  if (slot.phase === 'captured') {
    throw syncMisuse(`thunk ${slot.index} issued a second request before the release`)
  }
  const captured = arm()
  if (captured.redirect === 'follow')
    throw syncMisuse(
      `thunk ${slot.index}: redirect: 'follow' is not allowed in a barrier arm (an arm is exactly one request); ` +
        "pass redirect: 'manual' and send any follow-up hop from res.headers.get('location') after kovo.sync resolves",
    )
  slot.arm = captured
  slot.phase = 'captured'
  slot.captured.resolve()
  if (captured.redirect !== 'error') return slot.response.promise
  return slot.response.promise.then(res => {
    refuseRedirectResponse('error', (res as { readonly status: number }).status)
    return res
  })
}

/** Any other host capability inside a capturing thunk fails closed (an arm is exactly one request). */
export function assertNoSyncCapture(capability: string): void {
  const slot = syncSlotStore.getStore()
  if (slot !== undefined && slot.phase !== 'released') {
    throw syncMisuse(
      `thunk ${slot.index} called ${capability}; a barrier arm is exactly one request`,
    )
  }
}

/** Released state-changing arms per round (`method url`): a later serial replay of one fails closed. */
const releasedArmsByRound = new WeakMap<RoundState, Set<string>>()
const armKeyOf = (arm: ProveBurstArm): string | null => {
  const method = canonicalMethod(arm.req.method ?? 'GET')
  return isReplaySafeReadMethod(method) ? null : `${method} ${arm.req.url}`
}

/** Fail closed on a post-release serial twin: the same state-changing request after a `kovo.sync` release. */
export function assertNoPostSyncSerialTwin(state: RoundState, arm: ProveBurstArm): void {
  const key = armKeyOf(arm)
  if (key === null || !releasedArmsByRound.get(state)?.has(key)) return
  throw syncMisuse(
    `${key} replays a released barrier arm serially; the burst already mutated the object, so a post-burst ` +
      'serial twin compares against a changed state. Run the serial twin before kovo.sync, or on an ' +
      'independently seeded equal-state object',
    'burst_serial_twin_after_release',
  )
}

/**
 * How `kovo.sync` releases its arms inside one race twin of a `kovo.probe`: `barrier` (one host release, the burst
 * twin) or `serial` (each arm awaited before the next, in thunk order or reversed: the sequential twins).
 */
export type SyncTwinMode =
  | { readonly kind: 'barrier' }
  | { readonly kind: 'serial'; readonly order: 'forward' | 'reverse' }

/**
 * What precedes a twin's first race arm on the wire: nothing, or the host's own `before` readback of the target that arm
 * names (`prove-twin-race.ts`), sent once the arm is known and still unsent; `read` resolves to its exchange id.
 */
export type RaceFirstArm =
  | { readonly kind: 'none' }
  | { readonly kind: 'host_read'; readonly read: (arm: ProveBurstArm) => Promise<string> }

interface ActiveTwin {
  readonly mode: SyncTwinMode
  readonly firstArm: RaceFirstArm
  /** `idle` until the twin's `kovo.sync` runs, `due` until its first arm is known, then the readback's exchange id. */
  read:
    | { readonly kind: 'idle' }
    | { readonly kind: 'due' }
    | { readonly kind: 'sent'; readonly id: string }
}

/** Round-scoped: the active twin (absent outside a twin: a plain barrier). */
const activeTwinByRound = new WeakMap<RoundState, ActiveTwin>()

/** The twin's host `before` readback, sent ahead of its first race arm (a no-op outside a twin's `kovo.sync`). */
export async function readBeforeFirstArm(state: RoundState, arm: ProveBurstArm): Promise<void> {
  const twin = activeTwinByRound.get(state)
  if (twin === undefined || twin.firstArm.kind === 'none' || twin.read.kind !== 'due') return
  // Spent before the send: the readback itself is never a race arm.
  twin.read = { kind: 'idle' }
  twin.read = { kind: 'sent', id: await twin.firstArm.read(arm) }
}

/**
 * Run one twin's `body` under `mode`. A twin dials its own fresh fork of `S_0` that no earlier barrier reached, so the
 * round's released-arm ledger restarts with it (a serial twin's arm is never a post-burst replay on a mutated object).
 */
export async function withSyncTwinMode<T>(
  state: RoundState,
  mode: SyncTwinMode,
  firstArm: RaceFirstArm,
  body: () => Promise<T>,
): Promise<T> {
  releasedArmsByRound.delete(state)
  activeTwinByRound.set(state, { mode, firstArm, read: { kind: 'idle' } })
  try {
    return await body()
  } finally {
    activeTwinByRound.delete(state)
    releasedArmsByRound.delete(state)
  }
}

/** A serial twin's barrier: every arm awaited one by one (exactly one recorded request each), results in thunk order. */
async function runSerialTwinSync(
  thunks: readonly unknown[],
  order: 'forward' | 'reverse',
  deps: KovoSyncDeps,
  twin: ActiveTwin,
): Promise<readonly unknown[]> {
  const indexes = thunks.map((_t, i) => i)
  if (order === 'reverse') indexes.reverse()
  const out: unknown[] = new Array(thunks.length)
  for (const i of indexes) {
    const from = deps.state.exchanges.length
    out[i] = await deps.callScript(thunks[i] as (...a: unknown[]) => unknown, [])
    const { read } = twin
    const sent = deps.state.exchanges
      .slice(from)
      .filter(e => read.kind !== 'sent' || e.exchangeId !== read.id).length
    if (sent !== 1)
      throw syncMisuse(
        `serial twin arm ${i} recorded ${sent} requests; every arm issues exactly one request`,
        'burst_partial_arms',
      )
  }
  deps.onCounter?.('coding_prove.sync.serial_twin')
  return Object.freeze(out)
}

export interface KovoSyncDeps {
  readonly state: RoundState
  /** Run one realm thunk (watchdog-bounded `scope.call`); rejects with the thunk's own error. */
  readonly callScript: (
    fn: (...a: unknown[]) => unknown,
    args: readonly unknown[],
  ) => Promise<unknown>
  /** Dispatch the captured arms as one round-lease-admitted barrier (`dispatchBurst` in `sync` mode). */
  readonly release: (arms: readonly ProveBurstArm[]) => Promise<readonly RecordedProveExchange[]>
  readonly frame: (recorded: RecordedProveExchange) => unknown
  readonly onCounter: ((name: string, delta?: number) => void) | undefined
}

/** `kovo.sync(thunks)`: capture one request per thunk, then release them together (see the module doc). */
export async function runKovoSync(
  thunks: unknown,
  deps: KovoSyncDeps,
): Promise<readonly unknown[]> {
  if (!Array.isArray(thunks)) throw syncMisuse('expected an array of thunks')
  if (thunks.length > BURST_ARM_CEILING) {
    throw syncMisuse(
      `${thunks.length} arms exceed the broker's per-origin in-flight ceiling (${BURST_ARM_CEILING})`,
      'burst_over_ceiling',
    )
  }
  if (thunks.length < 2) throw syncMisuse(`a barrier needs 2..${BURST_ARM_CEILING} arms`)
  thunks.forEach((t, i) => {
    if (typeof t !== 'function') throw syncMisuse(`arm ${i} must be a thunk () => user.fetch(...)`)
  })
  deps.onCounter?.('coding_prove.sync.called')
  const twin = activeTwinByRound.get(deps.state)
  if (twin?.read.kind === 'idle') twin.read = { kind: 'due' }
  if (twin?.mode.kind === 'serial') return runSerialTwinSync(thunks, twin.mode.order, deps, twin)
  const slots: SyncSlot[] = thunks.map((_t, index) => ({
    phase: 'capturing',
    index,
    arm: null,
    captured: Promise.withResolvers<void>(),
    response: Promise.withResolvers<unknown>(),
  }))
  // Every thunk starts in its own capture slot; a thunk that settles before capturing ends its slot as partial.
  const runs = slots.map((slot, i) =>
    syncSlotStore.run(slot, () => deps.callScript(thunks[i] as (...a: unknown[]) => unknown, [])),
  )
  const ready = await Promise.all(
    slots.map((slot, i) =>
      Promise.race([
        slot.captured.promise.then(() => ({ ok: true as const })),
        runs[i]!.then(
          () => ({ ok: false as const, why: 'returned without a request' }),
          (err: unknown) => ({ ok: false as const, why: 'threw before its request', err }),
        ),
      ]),
    ),
  )
  const partial = ready.findIndex(r => !r.ok)
  const voidSlots = (err: unknown) => {
    for (const s of slots) {
      s.phase = 'released'
      s.response.reject(err)
      // The thunk's own promise observes the rejection; the barrier's caller gets the error once.
      s.response.promise.catch(() => {})
    }
  }
  if (partial !== -1) {
    const miss = ready[partial]!
    const err =
      !miss.ok && 'err' in miss
        ? miss.err
        : syncMisuse(
            `arm ${partial} ${miss.ok ? '' : miss.why}; every arm issues exactly one request`,
            'burst_partial_arms',
          )
    voidSlots(err)
    deps.onCounter?.('coding_prove.sync.partial_arms')
    throw err
  }
  const arms = slots.map(s => s.arm!)
  for (const s of slots) s.phase = 'released'
  let recorded: readonly RecordedProveExchange[]
  try {
    await readBeforeFirstArm(deps.state, arms[0]!)
    recorded = await deps.release(arms)
  } catch (err) {
    voidSlots(err)
    throw err
  }
  const released = releasedArmsByRound.get(deps.state) ?? new Set<string>()
  for (const arm of arms) {
    const key = armKeyOf(arm)
    if (key !== null) released.add(key)
  }
  releasedArmsByRound.set(deps.state, released)
  const framed = recorded.map(r => deps.frame(r))
  slots.forEach((s, i) => s.response.resolve(framed[i]))
  return Object.freeze(framed)
}
