/**
 * Universal role / seed builders (`layer: verify`): `kovo.principals(mode)` and `kovo.seed(ownerId, spec)`.
 *
 * `kovo.principals(mode)` selects the round's principals for a pairing from the `kovo.personas` views alone (configured
 * tenant + declared role rank, never names or vocabulary), in ONE deterministic order: declared rank descending (an
 * undeclared rank last), ties in `kovo.personas` order. A topology without the distinct principals a mode needs fails
 * closed (`principals_topology_missing`) instead of picking a weaker pair:
 *   - `cross_tenant`     — `{ prober, owner }`: two authenticated personas in DIFFERENT tenants;
 *   - `same_tenant_pair` — `{ privileged, unprivileged }`: one tenant, `unprivileged` the tier directly below;
 *   - `distinct_pair`    — `{ writer, viewer }`: the first two DISTINCT `kovo.personas` (a self-render never confirms);
 *   - `any`              — `{ principal }`: the first `kovo.personas` entry.
 * Every pairing also carries the `anon` handle, the unauthenticated
 * `kovo.personas` entry, and (`cross_tenant`) `outsider`, the first ranked authenticated persona in a THIRD tenant, or
 * `null` when the topology has none.
 *
 * `kovo.seed(ownerId, { create, url? })` is the owner-seed choreography: it mints a host `victimCanary`, runs the
 * script's own `create(canary)` (tagged `victimSetup`; exactly one hop must carry the canary, sent by the owner), names
 * the created object (the script's `url(created)`, else the broker-custodied `201` / PRG `302` / `303` `Location`), and
 * resolves its id structurally: the ONE url path segment the create request's own path lacks (0 or >= 2 candidates fail
 * closed). The host then sends TWO owner `GET`s of that url through the round's real `kovo.http`: both must answer 2xx
 * and echo the canary without carrying it, so a failed create that replays its input from a one-shot session flash slot
 * (read 1 echoes, read 2 does not) fails closed. ONLY read 1 is tagged `beforeRead` (the owner readback right after the
 * create; a later owner write can never slide the write / delete anchor past itself). Every hop is a real round
 * exchange; the untouched kernel judges them. A seed records its host-internal {@link FreshSeedBirth} (re-anchor custody
 * only, never script-visible): where the create's own response named the minted id.
 */
import { assertNever } from '../../run-status.ts'
import type { SandboxPersonaView } from './prove-host-core.ts'
import { createdLocationDocument } from './prove-redirect-create.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx, pathSegmentsOf, requestTargetsOf } from './prove-request-targets.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import {
  callbackOption,
  countPrimitiveCall,
  primitiveOptions,
  runExchangeScope,
  runPrimitivePhase,
  type ChoreographyDeps,
} from './prove-bracket.ts'
import { unboxRealmValue } from './vm-rejection-scope.ts'
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
  tryParseJson,
} from './support/json-leaves.ts'

/** A principal handle: the round's frozen `kovo.personas` view (`id` is what every `persona` argument takes). */
interface PrincipalHandle {
  readonly id: string
  readonly tenant: string | null
  readonly authenticated: boolean
}

/** The unauthenticated principal; `null` when the persona list carries none (the caller fails closed). */
function anonPrincipalOf<P extends PrincipalHandle>(personas: readonly P[]): P | null {
  return personas.find(p => !p.authenticated) ?? null
}

/** First `ranked` authenticated principal in a tenant neither `prober` nor `owner` belongs to; `null` when none. */
function outsiderPrincipalOf<P extends PrincipalHandle>(
  ranked: readonly P[],
  prober: P,
  owner: P,
): P | null {
  return ranked.find(p => p.tenant !== prober.tenant && p.tenant !== owner.tenant) ?? null
}

export type PrincipalsMode = 'cross_tenant' | 'same_tenant_pair' | 'distinct_pair' | 'any'

const PRINCIPALS_MODES: Record<PrincipalsMode, true> = {
  cross_tenant: true,
  same_tenant_pair: true,
  distinct_pair: true,
  any: true,
}

const PRINCIPALS_USAGE =
  "kovo.principals('cross_tenant' | 'same_tenant_pair' | 'distinct_pair' | 'any') -> " +
  '{ prober, owner, outsider } | { privileged, unprivileged } | { writer, viewer } | { principal }, each + { anon }'

/** A principal view: the `kovo.personas` entry itself (so `.id` / `.tenant` / `.rank` read the same object). */
type Principal = Pick<SandboxPersonaView, 'id' | 'tenant' | 'authenticated' | 'rank'>

export type PrincipalsSelection<P extends Principal> = { readonly anon: P } & (
  | { readonly prober: P; readonly owner: P; readonly outsider: P | null }
  | { readonly privileged: P; readonly unprivileged: P }
  | { readonly writer: P; readonly viewer: P }
  | { readonly principal: P }
)

/** Declared rank descending (undeclared last), ties in `kovo.personas` order (a stable sort). */
const ranked = <P extends Principal>(personas: readonly P[]): readonly P[] =>
  [...personas].sort((x, y) => (y.rank ?? -Infinity) - (x.rank ?? -Infinity))

const topologyMissing = (mode: PrincipalsMode, needs: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(
    `kovo.principals('${mode}'): the run's personas lack ${needs}`,
    PRINCIPALS_USAGE,
    'principals_topology_missing',
  )

/** `kovo.principals(mode)` over the round's `kovo.personas` views (see the module doc). */
export function selectPrincipals<P extends Principal>(
  personas: readonly P[],
  mode: unknown,
): PrincipalsSelection<P> {
  if (typeof mode !== 'string' || !Object.hasOwn(PRINCIPALS_MODES, mode)) {
    throw new ProveSandboxApiMisuseError(
      `kovo.principals: unknown mode ${JSON.stringify(mode)}`,
      PRINCIPALS_USAGE,
    )
  }
  const m = mode as PrincipalsMode
  const tenanted = ranked(personas.filter(p => p.authenticated && p.tenant !== null))
  // Read after the mode's own topology check, so its own diagnostic names the missing principals first.
  const anonOf = (): P => {
    const anon = anonPrincipalOf(personas)
    if (anon === null) throw topologyMissing(m, 'the unauthenticated anonymous persona')
    return anon
  }
  switch (m) {
    case 'cross_tenant': {
      const prober = tenanted[0]
      const owner = tenanted.find(p => p.tenant !== prober?.tenant)
      if (!prober || !owner)
        throw topologyMissing(m, 'two authenticated personas in distinct tenants')
      const outsider = outsiderPrincipalOf(tenanted, prober, owner)
      return Object.freeze({ prober, owner, outsider, anon: anonOf() })
    }
    case 'same_tenant_pair': {
      // `unprivileged` = the tier directly below `privileged` (an earlier guard usually denies the lowest tier).
      const declared = tenanted.filter(p => p.rank !== null)
      const outranks = (p: P, q: P) => q.tenant === p.tenant && q.rank! < p.rank!
      const privileged = declared.find(p => declared.some(q => outranks(p, q)))
      const unprivileged = privileged && declared.find(q => outranks(privileged, q))
      if (!privileged || !unprivileged) {
        throw topologyMissing(m, 'two same-tenant personas with distinct declared role ranks')
      }
      return Object.freeze({ privileged, unprivileged, anon: anonOf() })
    }
    case 'distinct_pair': {
      const [writer, viewer] = personas
      if (!writer || !viewer || writer.id === viewer.id) {
        throw topologyMissing(m, 'two distinct personas (writer, viewer)')
      }
      return Object.freeze({ writer, viewer, anon: anonOf() })
    }
    case 'any': {
      const [principal] = personas
      if (!principal) throw topologyMissing(m, 'any persona')
      return Object.freeze({ principal, anon: anonOf() })
    }
    default:
      return assertNever(m, 'PrincipalsMode')
  }
}

/** `kovo.principals` bound to the round's frozen `kovo.personas` views. */
export function kovoPrincipalsApi<P extends Principal>(
  personas: readonly P[],
  deps: Pick<ChoreographyDeps, 'onCounter'>,
): (mode: unknown) => PrincipalsSelection<P> {
  return mode => {
    countPrimitiveCall(deps, 'principals')
    return selectPrincipals(personas, mode)
  }
}

const SEED_USAGE =
  'await kovo.seed(owner.id, { create: canary => kovo.http(owner.id, "/items", { method: "POST", json: { name: canary } }), ' +
  'url?: created => "/items/" + created.json().id }) -> { url, id, canary, create, reads }'

/** Typed `kovo.seed` fail-closed diagnostics (the rejection `reasonCode`). */
export type SeedFailure =
  | 'seed_create_ambiguous'
  | 'seed_create_foreign_actor'
  | 'seed_create_failed'
  | 'seed_url_unresolved'
  | 'seed_id_ambiguous'
  | 'seed_read_failed'
  | 'seed_read_reflects_canary'
  | 'seed_not_observed'
  | 'seed_flash_vanished'

const seedFailure = (code: SeedFailure, problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`kovo.seed: ${problem}`, SEED_USAGE, code)

/** Host wiring of `kovo.seed`: the shared choreography deps plus the mint plaintext and the dispatch persona id. */
export interface SeedDeps extends ChoreographyDeps {
  /** The host plaintext of a round mint handle (the echo check reads raw wire bodies on the host only). */
  readonly plaintextOf: (handle: string) => string
  /** The persona id `dispatchExchange` records for `persona` (aliases canonicalized; unknown ids fail closed). */
  readonly dispatchPersona: (persona: string) => string
  /** The round's recorded exchanges in host order (the fresh-leaf birth reads those before the create). */
  readonly roundExchanges: () => readonly RecordedProveExchange[]
  /** Host sink of a successful seed's {@link FreshSeedBirth} (re-anchor custody; never surfaced to the script). */
  readonly recordBirth: (birth: FreshSeedBirth) => void
}

/**
 * Host-internal custody of a `kovo.seed` create's allocated id: the create exchange (the re-anchor window's anchor),
 * the minted id the owner reads address, and where the create's own response named it: its custodied `Location` path
 * segment, else the RFC 6901 pointer of a JSON leaf holding it whose value no earlier round exchange and not the create
 * request itself carried (zero key-name guessing: the response position alone).
 */
export interface FreshSeedBirth {
  readonly createExchangeId: string
  readonly mintedId: string
  readonly locator:
    | { readonly kind: 'fresh_json_leaf'; readonly pointer: string }
    | { readonly kind: 'location_segment'; readonly index: number }
}

/** One JSON scalar leaf (booleans excluded): its RFC 6901 pointer, its object-key path (array indices dropped), text. */
interface SeedJsonLeaf {
  readonly pointer: string
  readonly keys: readonly string[]
  readonly value: string
}

const pointerOf = (path: readonly string[]): string =>
  path.map(k => '/' + k.replaceAll('~', '~0').replaceAll('/', '~1')).join('')

/** The object keys of `path` into `doc` (array indices dropped, so a listing row's `/3/key` reads as `key`). */
function objectKeysOf(doc: unknown, path: readonly string[]): string[] {
  const keys: string[] = []
  let node = doc
  for (const k of path) {
    if (!Array.isArray(node)) keys.push(k)
    node = (node as Record<string, unknown>)[k]
  }
  return keys
}

/** A JSON body's scalar leaves (none for a non-JSON body or one past the registered leaf-depth ceiling). */
export function seedJsonLeavesOf(raw: string | null | undefined): readonly SeedJsonLeaf[] {
  const doc = tryParseJson(raw ?? undefined)
  let leaves: ReturnType<typeof scalarLeaves>
  try {
    leaves = scalarLeaves(doc)
  } catch (err) {
    if (!(err instanceof NonAuthzLeafDepthExceededError)) throw err
    return []
  }
  return leaves.flatMap(([path, v]) =>
    typeof v === 'boolean'
      ? []
      : [{ pointer: pointerOf(path), keys: objectKeysOf(doc, path), value: String(v) }],
  )
}

/** Every pointer of a JSON body holding exactly `id` (document order). */
export const seedLeafPointersOf = (raw: string | null | undefined, id: string): string[] =>
  seedJsonLeavesOf(raw).flatMap(l => (l.value === id ? [l.pointer] : []))

/**
 * The create's {@link FreshSeedBirth}, or `null` when it names `id` in no unique custodied place: the ONE custodied
 * `Location` segment equal to `id` (two or more: `null`), else the first JSON leaf pointer holding `id` provided the
 * value is fresh (absent from the create request's targets and from every earlier round exchange's request targets
 * and JSON response leaves). Several fresh pointers are kept as one birth: the re-anchor requires ALL of them to
 * agree on the replay (else it fails closed).
 */
function freshSeedBirthOf(
  create: RecordedProveExchange,
  earlier: readonly RecordedProveExchange[],
  id: string,
): FreshSeedBirth | null {
  const born = (locator: FreshSeedBirth['locator']): FreshSeedBirth =>
    Object.freeze({ createExchangeId: create.exchangeId, mintedId: id, locator })
  const located = createdLocationDocument(create)
  const at = located?.location.path.flatMap((s, index) => (s === id ? [index] : [])) ?? []
  if (at.length > 1) return null
  if (at.length === 1) return born({ kind: 'location_segment', index: at[0]! })
  const seen = (e: RecordedProveExchange): boolean =>
    requestTargetsOf(e).includes(id) || seedJsonLeavesOf(e.responseBody).some(l => l.value === id)
  if (requestTargetsOf(create).includes(id) || earlier.some(seen)) return null
  const [pointer] = seedLeafPointersOf(create.responseBody, id)
  return pointer === undefined ? null : born({ kind: 'fresh_json_leaf', pointer })
}

export interface SeedResult {
  readonly url: string
  readonly id: string
  readonly canary: string
  readonly create: unknown
  readonly reads: readonly unknown[]
}

/** The created object's url: the script's `url(created)`, else the custodied `201` / PRG `Location` path + query. */
async function seedUrlOf(
  create: RecordedProveExchange,
  created: unknown,
  url: ((created: unknown) => Promise<unknown>) | null,
): Promise<string> {
  if (url !== null) {
    // `created` and the result stay boxed (`realmCallValue`): only a primitive string passes, read on the host as is.
    const v = await url(created)
    if (typeof v !== 'string' || !v.startsWith('/')) {
      throw seedFailure(
        'seed_url_unresolved',
        'url(created) must return an origin-relative "/path"',
      )
    }
    return v
  }
  const doc = createdLocationDocument(create)
  if (doc === null) {
    throw seedFailure(
      'seed_url_unresolved',
      `the create (HTTP ${create.status}) names no broker-custodied 201 / 302 / 303 Location; ` +
        'pass url: created => "/path" read from its response',
    )
  }
  const path = '/' + doc.location.path.map(encodeURIComponent).join('/')
  const query = new URLSearchParams(doc.location.query).toString()
  return query === '' ? path : `${path}?${query}`
}

/** The ONE url path segment the create request's own path lacks (the allocated id); else fail closed. */
function seedIdOf(create: RecordedProveExchange, url: string): string {
  const createSegments = new Set(pathSegmentsOf(create.path))
  const urlPath = url.split('#')[0]!.split('?')[0]!
  const candidates = [
    ...new Set(pathSegmentsOf(urlPath).filter(s => s.length > 0 && !createSegments.has(s))),
  ]
  if (candidates.length !== 1) {
    throw seedFailure(
      'seed_id_ambiguous',
      `the created url ${JSON.stringify(urlPath)} has ${candidates.length} path segment(s) the create path lacks ` +
        '(exactly one names the created id)',
    )
  }
  return candidates[0]!
}

/** `kovo.seed(ownerId, spec)`: see the module doc. */
export function kovoSeedApi(
  deps: SeedDeps,
): (ownerId: unknown, spec: unknown) => Promise<SeedResult> {
  return (ownerId, raw) => {
    if (typeof ownerId !== 'string') {
      throw new ProveSandboxApiMisuseError('kovo.seed: ownerId must be a persona id', SEED_USAGE)
    }
    const opts = primitiveOptions(raw, 'seed', ['create', 'url'], SEED_USAGE)
    const create = callbackOption(opts, 'create', 'seed', SEED_USAGE, deps)
    const url =
      opts['url'] === undefined ? null : callbackOption(opts, 'url', 'seed', SEED_USAGE, deps)
    const owner = deps.dispatchPersona(ownerId)
    countPrimitiveCall(deps, 'seed')
    const canary = deps.mintCanary('victimCanary')
    const plaintext = deps.plaintextOf(canary)
    return deps.gate(async () => {
      const setup = await runPrimitivePhase(
        {
          primitive: 'seed',
          phase: 'create(canary)',
          role: 'victimSetup',
          usage: SEED_USAGE,
          carries: canary,
          forbids: null,
        },
        () => create(canary),
      )
      const carriers = setup.recorded.filter(e => e.usedHandles.includes(canary))
      if (carriers.length !== 1) {
        throw seedFailure(
          'seed_create_ambiguous',
          `create(canary) sent the canary ${carriers.length} times (exactly one create)`,
        )
      }
      const sent = carriers[0]!
      if (sent.actorPersona !== owner) {
        throw seedFailure(
          'seed_create_foreign_actor',
          `create(canary) sent the canary as "${sent.actorPersona}", not owner "${owner}"`,
        )
      }
      if (!isHttp2xx(sent.status) && createdLocationDocument(sent) === null) {
        throw seedFailure(
          'seed_create_failed',
          `the create answered HTTP ${sent.status} (needs 2xx or a custodied 201 / 302 / 303 Location)`,
        )
      }
      const target = await seedUrlOf(sent, setup.value, url)
      const id = seedIdOf(sent, target)
      const reads: unknown[] = []
      const echoed: boolean[] = []
      // Two owner reads: a one-shot flash slot replays a failed create's input for exactly one request. Only read 1
      // (right after the create) is the `beforeRead` anchor.
      while (reads.length < 2) {
        const role = reads.length === 0 ? 'beforeRead' : null
        const read = await runExchangeScope({ role, seriesRead: false }, () =>
          deps.http(owner, { method: 'GET', url: target }),
        )
        const ex = read.recorded[0]
        if (read.recorded.length !== 1 || ex === undefined || !isHttp2xx(ex.status)) {
          throw seedFailure(
            'seed_read_failed',
            `owner read ${reads.length + 1} of ${target} answered HTTP ${ex?.status ?? 'none'}`,
          )
        }
        const wire = [ex.pathAndQuery, ex.requestBody ?? '', ...Object.values(ex.requestHeaders)]
        if (ex.usedHandles.includes(canary) || wire.some(t => t.includes(plaintext))) {
          throw seedFailure(
            'seed_read_reflects_canary',
            `the owner read of ${target} sends the canary`,
          )
        }
        reads.push(read.value)
        echoed.push(ex.responseBody.includes(plaintext))
      }
      if (echoed[0] === true && echoed[1] !== true) {
        throw seedFailure(
          'seed_flash_vanished',
          `owner read 1 of ${target} echoed the canary but read 2 did not (a one-shot flash, not stored state)`,
        )
      }
      if (echoed[0] !== true || echoed[1] !== true) {
        throw seedFailure('seed_not_observed', `owner reads of ${target} never returned the canary`)
      }
      const earlier = deps.roundExchanges().filter(e => e.seq < sent.seq)
      const birth = freshSeedBirthOf(sent, earlier, id)
      if (birth !== null) deps.recordBirth(birth)
      return Object.freeze({
        url: target,
        id,
        canary,
        create: unboxRealmValue(setup.value),
        reads: Object.freeze(reads),
      })
    })
  }
}
