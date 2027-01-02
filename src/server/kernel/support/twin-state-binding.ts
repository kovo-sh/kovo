/**
 * Pure twin state binding of a race's serial and burst twins (R3-05 confirmation kernel support; zero I/O).
 *
 * Each twin of a forked race creates its own object, and a server that mints random ids names it differently on every
 * fork, so byte-comparing the twins' requests rejects a pair that differs only by that id. `own_object` carries the
 * twin's host-witnessed setup and the ONE id its response served; the twins then compare with each twin's own id read as
 * one placeholder. Nothing is trusted as claimed ({@link resolveTwinStates}): both twins ran on their own forks, both
 * setups are uncited exchanges of the host transcript with byte-identical requests, the token pair re-mints from
 * their responses ({@link mintFreshStatePairs}), and the host's own database reads around each setup show that it
 * created the object its token names, both twins' in one equal state ({@link createdStateOf}). A served id alone may
 * name one of several existing resources with different capacities.
 *
 * Only decoded JSON string values, url-encoded form / query values and path segments are rewritten, in place: every
 * other byte of the request (numerals, JSON keys, spacing), every header and every raw text body compares verbatim.
 */
import type { ForkId } from '../../../shared/brands.ts'
import type { DbCellObservation, DbRowValueClass } from '../../host-db-snapshot-log.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import {
  decodeComponentOrNull,
  exchangeSurface,
  extractWireLeafSet,
  responseWireLeaves,
  sealedBodyText,
  wholeWireLeaves,
  wireHeaderValues,
  witnessedExchangeError,
  type WitnessedWireExchange,
} from '../wire-leaves.ts'

declare const freshStateTokenTag: unique symbol
/** A server-minted id of one twin's own object; minted only by {@link mintFreshStatePairs}. */
export type FreshStateToken = string & { readonly [freshStateTokenTag]: true }

/** One database row a twin's setup inserted, updated or deleted: its cells on each side (`null`: no such row). */
export interface SetupRowChange {
  /** Which of the fork's databases holds it (the same index on every fork of one `S_0`). */
  readonly database: number
  readonly table: string
  readonly pk: string
  readonly before: readonly DbCellObservation[] | null
  readonly after: readonly DbCellObservation[] | null
  /** Whether some cell the fork held before the setup already spelled `pk` (the row then names an older object). */
  readonly keyHeldBefore: boolean
  /**
   * The columns of an inserted row the catalog declares unique on their own and whose value no cell of the fork spelled
   * before the setup (a public code beside an internal key). Absent on a capsule recorded before the host read them:
   * then only the row's key can name it.
   */
  readonly newUniqueColumns?: readonly string[]
}
/** What a twin's whole setup changed in its own fork's databases, or why the host could not read all of it. */
export type SetupStateChange =
  | { readonly kind: 'observed'; readonly forkId: string; readonly rows: readonly SetupRowChange[] }
  | { readonly kind: 'unread'; readonly reason: string }

/** Which state one twin's requests address: the same resource names as its sibling, or its own fresh object. */
export type TwinStateBinding =
  | { readonly kind: 'shared_surface' }
  | {
      readonly kind: 'own_object'
      readonly setup: WitnessedWireExchange
      readonly token: FreshStateToken
      readonly created: SetupStateChange
    }
/** Whether each twin ran on its own host-checked-out fork (nothing else excludes another client's write). */
export type RaceIsolationCustody =
  | { readonly kind: 'own_forks'; readonly burstForkId: ForkId; readonly serialForkId: ForkId }
  | { readonly kind: 'unisolated'; readonly reason: string }

/** Two named, distinct forks (a capsule is plain data: a blank or repeated id isolates nothing). */
const holdsOwnForks = (c: RaceIsolationCustody): boolean =>
  c.kind === 'own_forks' &&
  Boolean(c.burstForkId) &&
  Boolean(c.serialForkId) &&
  c.burstForkId !== c.serialForkId
/**
 * What a conservation input asserts about other clients' writes: the twins' fork custody, or the bare host assertion a
 * frozen pre-custody capsule recorded (never enough for twins on their own objects).
 */
export type InterveningWriteExclusion = boolean | RaceIsolationCustody
const forkCustodyOf = (e: InterveningWriteExclusion): RaceIsolationCustody | null =>
  typeof e === 'object' ? e : null
export function excludesInterveningWrites(e: InterveningWriteExclusion): boolean {
  const custody = forkCustodyOf(e)
  return custody === null ? e === true : holdsOwnForks(custody)
}

// --- Token abstraction ---

/** Placeholder for a twin's own token (the NUL prefix never occurs in a decoded HTTP value). */
export const FRESH_STATE = '\u0000fresh-state'

const isLetter = (c: string): boolean => (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
/** ASCII letter or digit (`undefined`: past either end of the string). */
const isAlnum = (c: string | undefined): boolean =>
  c !== undefined && ((c >= '0' && c <= '9') || isLetter(c))

/** `value` with every token-boundary occurrence of `token` replaced (`<token>2` and `x<token>` never match). */
function abstractOccurrences(value: string, token: string): string {
  const leftEdge = isAlnum(token[0]),
    rightEdge = isAlnum(token.at(-1))
  let out = '',
    from = 0,
    at = value.indexOf(token)
  while (at >= 0) {
    const end = at + token.length
    if ((!leftEdge || !isAlnum(value[at - 1])) && (!rightEdge || !isAlnum(value[end]))) {
      out += value.slice(from, at) + FRESH_STATE
      from = end
      at = value.indexOf(token, end)
    } else at = value.indexOf(token, at + 1)
  }
  return out + value.slice(from)
}
/**
 * One DECODED string value with the twin's own token abstracted; the identity function when the twins share one state
 * (`token` `null` / empty). Only the token's plain spelling counts: a percent-encoded one left inside a decoded value
 * is another value to the server, so the caller decodes a wire component first.
 */
export function freshTokenAbstraction(token: string | null): (v: string) => string {
  return token ? v => abstractOccurrences(v, token) : v => v
}

// --- Token minting ---

// kovo-cap: physical:FRESH_TOKEN_MIN_CHARS — shorter values are too low-entropy to name one object.
const MIN_FRESH_TOKEN_CHARS = 6
/** Long enough, one word, and no spelling of a number (an amount, a counter or a timestamp in digits never binds). */
const isTokenText = (v: string): boolean =>
  v.length >= MIN_FRESH_TOKEN_CHARS &&
  !/\s/.test(v) &&
  Number.isNaN(Number(v)) &&
  [...v].some(isLetter)

const EPOCH = Object.freeze({ id: 'twin-state-binding' })
/** Raw request body text of one exchange through its own seal (`''`: none sent, `null`: not shown whole). */
function requestText(x: WitnessedWireExchange): string | null {
  const view = sealLiveEvidenceView({
    kind: 'witnessed_exchanges',
    epoch: EPOCH,
    custody: 'legacy_host_window',
    exchanges: [x],
  })
  const ref = view.ref(x.hostWitness.signedExchangeId)
  return 'kind' in ref ? null : sealedBodyText(view, ref, 'request')
}
/** Whether the setup's own request already spells `token` (a client-chosen value is no server mint; unread = spelled). */
function requestSpells(x: WitnessedWireExchange, body: string | null, token: string): boolean {
  if (body === null) return true
  const set = extractWireLeafSet({ body, headers: x.requestHeaders ?? null })
  const path = decodeComponentOrNull(x.path)
  return (
    set.truncated ||
    path === null ||
    [x.path, path, body, ...set.leaves.map(l => l.value)].some(v => v.includes(token))
  )
}
/** JSON string leaves of a whole setup response by canonical path. */
const servedStrings = (x: WitnessedWireExchange): ReadonlyMap<string, string> =>
  new Map(
    (wholeWireLeaves(responseWireLeaves(x)) ?? []).flatMap(l =>
      l.format === 'json' && l.kind === 'string' ? [[l.path, l.value] as const] : [],
    ),
  )
const pathsOf = (served: ReadonlyMap<string, string>, value: string): string =>
  JSON.stringify([...served].flatMap(([p, v]) => (v === value ? [p] : [])).sort())

export interface FreshStatePair {
  readonly serial: FreshStateToken
  readonly burst: FreshStateToken
}
/**
 * Every id pair two setups' servers served, candidates only ({@link createdStateOf} proves the object is new): distinct token-shaped strings served at exactly the same response paths and
 * spelled by neither setup's own request.
 */
export function mintFreshStatePairs(
  serialSetup: WitnessedWireExchange,
  burstSetup: WitnessedWireExchange,
): readonly FreshStatePair[] {
  const [s, b] = [servedStrings(serialSetup), servedStrings(burstSetup)]
  const [bodyS, bodyB] = [requestText(serialSetup), requestText(burstSetup)]
  const out = new Map<string, FreshStatePair>()
  for (const [path, serial] of s) {
    const burst = b.get(path)
    if (burst === undefined || burst === serial || out.has(serial)) continue
    if (!isTokenText(serial) || !isTokenText(burst)) continue
    if (pathsOf(s, serial) !== pathsOf(b, burst)) continue
    if (requestSpells(serialSetup, bodyS, serial) || requestSpells(burstSetup, bodyB, burst))
      continue
    out.set(serial, { serial: serial as FreshStateToken, burst: burst as FreshStateToken })
  }
  return [...out.values()]
}

// --- Created state ---

/** Only string / UUID / untyped catalog columns name an object by a public code (never a clock, enum, JSON or number). */
function isCodeValueClass(c: DbRowValueClass): boolean {
  switch (c) {
    case 'text':
    case 'uuid':
    case 'other':
      return true
    case 'temporal':
    case 'enum':
    case 'json':
    case 'boolean':
    case 'signed_int':
    case 'unsigned_int':
      return false
    default: {
      const unreachable: never = c
      void unreachable
      return false
    }
  }
}
/** Whether `token` is the value of one of `r`'s new unique code columns (never a clock, enum or JSON document). */
const newCodeNames = (r: SetupRowChange, token: string): boolean =>
  (r.after ?? []).some(
    c =>
      isCodeValueClass(c.valueClass) &&
      c.value.kind === 'text' &&
      c.value.spelling === token &&
      r.newUniqueColumns?.includes(c.column) === true,
  )
/**
 * The one row `token` names, when the setup inserted it and nothing on the fork spelled the token before: the row keyed
 * by it, or, when no changed row is, the row holding it in a unique column. `undefined`: none, several, or an older one.
 */
function createdRowOf(rows: readonly SetupRowChange[], token: string): SetupRowChange | undefined {
  const keyed = rows.filter(r => r.pk === token)
  const named = keyed.length > 0 ? keyed : rows.filter(r => newCodeNames(r, token))
  const [row] = named
  if (row === undefined || named.length > 1 || row.before !== null) return undefined
  return keyed.length > 0 && row.keyHeldBefore ? undefined : row
}
/**
 * The state one twin's setup left behind, its own token read as the placeholder: every changed row on both sides, as
 * one comparable text (a temporal cell only as `NULL` or some instant: two setups never share a clock, but no clock
 * explains an instant beside `NULL`, e.g. a boost window only one object holds). `null` unless the setup created the
 * object the token names ({@link createdRowOf}). An assigned existing resource inserts no such row, or its key or code
 * was already held. An internal key beside a code is compared as it is, so twins whose keys differ never read as equal.
 */
function createdStateOf(created: SetupStateChange, forkId: ForkId, token: string): string | null {
  if (created.kind !== 'observed' || created.forkId !== forkId) return null
  if (createdRowOf(created.rows, token) === undefined) return null
  const abstract = freshTokenAbstraction(token)
  const spelled = (v: string): string => JSON.stringify([v.includes(FRESH_STATE), abstract(v)])
  const side = (cells: readonly DbCellObservation[] | null): readonly unknown[] | null =>
    cells === null
      ? null
      : cells.map(c => {
          if (c.value.kind === 'null') return [c.column, null]
          return [c.column, c.valueClass === 'temporal' ? 'instant' : spelled(c.value.spelling)]
        })
  return JSON.stringify(
    created.rows
      .map(r => JSON.stringify([r.database, r.table, spelled(r.pk), side(r.before), side(r.after)]))
      .sort(),
  )
}

// --- Request reading ---

/** The acting binding of one exchange: its host principal and credential fingerprint. */
export const actorOf = (x: WitnessedWireExchange): string =>
  JSON.stringify([
    x.principal.trim(),
    typeof x.credentialFingerprint === 'string' ? x.credentialFingerprint.trim() : '',
  ])
/** Full request identity: surface + acting binding + every request header + body (`null`: body unobservable). */
const identityOf = (x: WitnessedWireExchange, surface: string, body: string): string =>
  JSON.stringify([
    surface,
    actorOf(x),
    [...wireHeaderValues(x.requestHeaders).values].map(([k, v]) => [
      k,
      [...v].map(t => t.trim()).sort(),
    ]),
    body,
  ])

/** Rewrites one decoded value; `null` when it already spells the placeholder (two values would read as one). */
type Rewrite = (v: string) => string | null

/** A percent-encoded component: verbatim unless its decoded value carries the token (malformed escapes stay verbatim). */
function rewriteComponent(raw: string, form: boolean, rewrite: Rewrite): string | null {
  const v = decodeComponentOrNull(form ? raw.replaceAll('+', ' ') : raw)
  if (v === null) return raw
  const next = rewrite(v)
  if (next === null) return null
  return next === v ? raw : encodeURIComponent(next)
}
function rewriteAll(
  raw: string,
  separator: string,
  part: (p: string) => string | null,
): string | null {
  const parts = raw.split(separator).map(part)
  return parts.includes(null) ? null : parts.join(separator)
}
/** Form / query pairs: values only, field names stay verbatim. */
const rewriteForm = (raw: string, rewrite: Rewrite): string | null =>
  rewriteAll(raw, '&', pair => {
    const eq = pair.indexOf('=')
    if (eq < 0) return pair
    const v = rewriteComponent(pair.slice(eq + 1), true, rewrite)
    return v === null ? null : pair.slice(0, eq + 1) + v
  })
function rewriteTarget(target: string, rewrite: Rewrite): string | null {
  const q = target.indexOf('?')
  const path = rewriteAll(q < 0 ? target : target.slice(0, q), '/', p =>
    rewriteComponent(p, false, rewrite),
  )
  if (path === null || q < 0) return path
  const query = rewriteForm(target.slice(q + 1), rewrite)
  return query === null ? null : `${path}?${query}`
}
const isJsonSpace = (c: string | undefined): boolean =>
  c === ' ' || c === '\t' || c === '\n' || c === '\r'
/** String values of a whole, unambiguous JSON text (keys, numerals and spacing verbatim). */
function rewriteJson(raw: string, rewrite: Rewrite): string | null {
  let out = '',
    from = 0,
    at = raw.indexOf('"')
  while (at >= 0) {
    let end = at + 1
    while (raw[end] !== '"') end += raw[end] === '\\' ? 2 : 1
    end += 1
    let next = end
    while (isJsonSpace(raw[next])) next += 1
    if (raw[next] !== ':') {
      const literal = parseWireJsonText(raw.slice(at, end))
      if (literal.kind !== 'unique' || typeof literal.value !== 'string') return null
      const value = rewrite(literal.value)
      if (value === null) return null
      if (value !== literal.value) {
        out += raw.slice(from, at) + JSON.stringify(value)
        from = end
      }
    }
    at = raw.indexOf('"', end)
  }
  return out + raw.slice(from)
}
function rewriteBody(x: WitnessedWireExchange, raw: string, rewrite: Rewrite): string | null {
  if (parseWireJsonText(raw).kind === 'unique') return rewriteJson(raw, rewrite)
  const types = wireHeaderValues(x.requestHeaders).values.get('content-type') ?? []
  const media = types.length === 1 ? types[0]!.split(';', 1)[0]!.trim().toLowerCase() : ''
  return media === 'application/x-www-form-urlencoded' ? rewriteForm(raw, rewrite) : raw
}

/** One arm's request as the twin comparison reads it (`null`: unobservable, or it spells the placeholder itself). */
export interface TwinRequestReading {
  readonly surface: string | null
  readonly identity: string | null
}
function readRequest(
  x: WitnessedWireExchange,
  body: string | null,
  token: FreshStateToken | null,
): TwinRequestReading {
  if (token === null) {
    const surface = exchangeSurface(x)
    return { surface, identity: body === null ? null : identityOf(x, surface, body) }
  }
  const abstract = freshTokenAbstraction(token)
  const rewrite: Rewrite = v => (v.includes(FRESH_STATE) ? null : abstract(v))
  const path = rewriteTarget(x.path, rewrite)
  const requestBody = body === null ? null : rewriteBody(x, body, rewrite)
  if (path === null || requestBody === null) return { surface: null, identity: null }
  const surface = exchangeSurface({ ...x, path, requestBody })
  return { surface, identity: identityOf(x, surface, requestBody) }
}

// --- Resolution ---

export interface BoundTwinArms {
  readonly binding: TwinStateBinding | undefined
  readonly arms: readonly WitnessedWireExchange[]
}
export type TwinStateRejectCode =
  | 'intervening_mutations_not_excluded'
  | 'setup_request_mismatch'
  | 'twin_state_unbound'
export type TwinStates =
  | { readonly kind: 'unbound'; readonly code: TwinStateRejectCode; readonly reason: string }
  | {
      readonly kind: 'bound'
      /** The serial and burst setups the caller still orders and settles (none when the twins share one surface). */
      readonly setups: readonly WitnessedWireExchange[]
      /** One arm's request under its own twin's binding; `body` is its sealed raw request body text. */
      readonly read: (x: WitnessedWireExchange, body: string | null) => TwinRequestReading
    }

const unbound = (code: TwinStateRejectCode, reason: string): TwinStates => ({
  kind: 'unbound',
  code,
  reason,
})
const idOf = (x: WitnessedWireExchange): string => x.hostWitness.signedExchangeId

/**
 * The twins' state bindings, re-proved from host evidence. `uncited`: the transcript exchanges no twin arm cites, where
 * both setups must be found (so the caller's quiet-window obligation also covers them).
 */
export function resolveTwinStates(
  serial: BoundTwinArms,
  burst: BoundTwinArms,
  exclusion: InterveningWriteExclusion,
  uncited: readonly WitnessedWireExchange[],
): TwinStates {
  const [s, b] = [serial.binding, burst.binding]
  if (s?.kind !== 'own_object' && b?.kind !== 'own_object')
    return { kind: 'bound', setups: [], read: (x, body) => readRequest(x, body, null) }
  if (s?.kind !== 'own_object' || b?.kind !== 'own_object')
    return unbound('twin_state_unbound', 'only one twin is bound to its own object')
  const custody = forkCustodyOf(exclusion)
  if (custody?.kind !== 'own_forks' || !holdsOwnForks(custody))
    return unbound(
      'intervening_mutations_not_excluded',
      'twins on their own objects need their own forks',
    )
  const recorded = (setup: WitnessedWireExchange): WitnessedWireExchange | undefined =>
    witnessedExchangeError(setup, 'setup') === null
      ? uncited.find(x => idOf(x) === idOf(setup))
      : undefined
  const [setupS, setupB] = [recorded(s.setup), recorded(b.setup)]
  if (setupS === undefined || setupB === undefined || setupS === setupB)
    return unbound('twin_state_unbound', 'a twin setup is no distinct uncited transcript exchange')
  const [idS, idB] = [setupS, setupB].map(x => readRequest(x, requestText(x), null).identity)
  if (idS === null || idS !== idB)
    return unbound('setup_request_mismatch', 'the twins were not set up by byte-identical requests')
  if (!mintFreshStatePairs(setupS, setupB).some(p => p.serial === s.token && p.burst === b.token))
    return unbound('twin_state_unbound', 'the twin tokens are not ids the two setups minted')
  const [stateS, stateB] = [
    createdStateOf(s.created, custody.serialForkId, s.token),
    createdStateOf(b.created, custody.burstForkId, b.token),
  ]
  if (stateS === null || stateS !== stateB)
    return unbound('twin_state_unbound', 'the setups did not create the twins equal fresh objects')
  const burstIds = new Set(burst.arms.map(idOf))
  return {
    kind: 'bound',
    setups: [setupS, setupB],
    read: (x, body) => readRequest(x, body, burstIds.has(idOf(x)) ? b.token : s.token),
  }
}
