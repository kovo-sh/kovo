/**
 * The two values an account takeover may rest on that no host mint names (`layer: verify`, pure over a round's recorded
 * exchanges; it sends nothing): the token an unauthenticated password reset presented, and a password the server issued in
 * the answer to that reset. Neither is found by a field name. A token is the one value of the request whose absence and
 * whose replacement the target each refused before the probe; an issued password is the one value of a later sign-in that
 * the round first saw in the probe's own answer.
 */
import { hasDuplicateJsonKey } from '../../core/ports/recorded-exchange.ts'
import { hasMediaType, headerCI } from '../../core/http/header-read.ts'
import { responseLeaves } from '../../kernel/support/response-leaves.ts'
import { classifyTargetLoadStatus } from '../../target-load-policy.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import {
  roundAuthJarIdOf,
  roundJarBearerMintOf,
  roundJarTokenMintOf,
} from './prove-auth-jar-transition.ts'
import { queryPairsOfPathAndQuery } from './prove-exchange-views.ts'
import { jsonStringSpelling } from './prove-handle-subst.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
  tryParseJson,
} from './support/json-leaves.ts'
import { isWireRefusedWrite, wireAuthDenialOf } from './support/wire-reading.ts'

/** The target refused `e`, by the wire alone: a throttled or timed-out answer refuses nobody. */
export const isRefused = (e: RecordedProveExchange): boolean =>
  isWireRefusedWrite(e) && e.status !== 408 && classifyTargetLoadStatus(e.status) !== 'throttled'

export const sameAddress = (a: RecordedProveExchange, b: RecordedProveExchange): boolean =>
  a.method === b.method && a.origin === b.origin && a.pathAndQuery === b.pathAndQuery

/** The scalars of a JSON document by path; `null`: nested past the host's ceiling. */
function jsonValuesOf(root: unknown): readonly (readonly [string, string])[] | null {
  try {
    return scalarLeaves(root).map(([path, v]) => [JSON.stringify(path), String(v)] as const)
  } catch (err) {
    if (err instanceof NonAuthzLeafDepthExceededError) return null
    throw err
  }
}

/** Every value of the body by its place; `null`: a body the host cannot read whole. */
function bodyValuesOf(e: RecordedProveExchange): readonly (readonly [string, string])[] | null {
  const body = e.rawRequestBody ?? ''
  if (e.wireRequestBody !== undefined) return null
  if (body.trim() === '') return []
  if (hasMediaType(e.rawRequestHeaders, 'application/x-www-form-urlencoded'))
    return [...new URLSearchParams(body)]
  const json = tryParseJson(body)
  return json === undefined || hasDuplicateJsonKey(body) ? null : jsonValuesOf(json)
}

/** Every value the script put in the request by its place (a blank one is absent); `null`: not readable whole. */
function sentValuesOf(e: RecordedProveExchange): ReadonlyMap<string, string> | null {
  const body = bodyValuesOf(e)
  if (body === null) return null
  const places = [
    ...Object.entries(e.rawRequestHeaders).map(([k, v]) => [`header ${k.toLowerCase()}`, v]),
    ...queryPairsOfPathAndQuery(e.pathAndQuery).map(([k, v]) => [`query ${k}`, v]),
    ...body.map(([k, v]) => [`body ${k}`, v]),
  ] as const
  const out = new Map<string, string>()
  for (const [place, value] of places) {
    const text = String(value)
    // A repeated name has no one place.
    if (out.has(place!)) return null
    if (text.trim() !== '') out.set(place!, text)
  }
  return out
}

/** The exact scalars of an answer: JSON leaves, else the text nodes and attribute values of its markup or text. */
function answerValuesOf(e: RecordedProveExchange): readonly string[] {
  const json = e.responseJson ?? tryParseJson(e.responseBody)
  if (json !== undefined && json !== null) return (jsonValuesOf(json) ?? []).map(([, v]) => v)
  const page = responseLeaves({ body: e.responseBody, json: undefined }, 'exact')
  return page.kind === 'markup' ? [...page.leaves.values()] : []
}

const recordedTextOf = (e: RecordedProveExchange): string =>
  [
    e.pathAndQuery,
    e.rawRequestBody ?? '',
    ...Object.values(e.rawRequestHeaders),
    e.responseBody,
    ...Object.values(e.responseHeaders),
  ].join('\n')

/**
 * How the token of an unauthenticated write came to be:
 *  - `reset_request`: another user, or nobody signed in, asked for it;
 *  - `first_factor_login`: a `kovo.jar()` was answered with it, and that jar was never let into the account. The jar may
 *    have sent the target's own password, so a takeover on such a token is the policy review's question, never a Tier 1 proof;
 *  - `target_session`: the target, or a jar let into the account, was given it. It is the target's to use: no takeover.
 */
export type TokenOrigin = 'reset_request' | 'first_factor_login' | 'target_session'

/** The controls that show a token, and no session, let an unauthenticated write through. */
export interface TokenControls {
  readonly origin: Exclude<TokenOrigin, 'target_session'>
  readonly withoutToken: RecordedProveExchange
  readonly wrongToken: RecordedProveExchange
  /** The target's account address, read under the same token before the probe: refused. */
  readonly accountRead: RecordedProveExchange
}
export type TokenGap =
  | 'token_controls_missing'
  | 'token_control_not_refused'
  | 'token_not_shown_to_sender'
  | 'first_factor_account_read_missing'
  | 'token_account_read_missing'
  | 'token_opens_account'

/** The place of `probe`'s values where `e` differs, when it is the only one: dropped, or holding another value. */
function onlyDifferenceOf(
  sent: ReadonlyMap<string, string>,
  e: RecordedProveExchange,
): { readonly place: string; readonly kind: 'dropped' | 'replaced' } | null {
  const other = sentValuesOf(e)
  if (other === null || [...other.keys()].some(place => !sent.has(place))) return null
  const [place, ...more] = [...sent].flatMap(([at, v]) => (other.get(at) === v ? [] : [at]))
  if (place === undefined || more.length > 0) return null
  return { place, kind: other.has(place) ? 'replaced' : 'dropped' }
}

/**
 * The {@link TokenOrigin} of `mint`. A jar may be signed in as anyone, the target included, and no login says by itself
 * that it stopped at the first factor. So any account read the jar sent must be refused, and a jar that was handed a
 * credential of its own (a cookie, its bearer) must have sent one since.
 */
function tokenOriginOf(
  state: RoundState,
  before: readonly RecordedProveExchange[],
  {
    mintExchangeId,
    mintActorPersona,
  }: { readonly mintExchangeId: string; readonly mintActorPersona: string | null },
  token: string,
  target: string,
  ownerMe: RecordedProveExchange,
): TokenOrigin | 'unread' {
  const isTargets =
    mintActorPersona === target ||
    before.some(e => e.actorPersona === target && recordedTextOf(e).includes(token))
  if (isTargets) return 'target_session'
  const jarId = roundAuthJarIdOf(state, mintExchangeId)
  if (jarId === null) return 'reset_request'
  const hops = before.filter(e => roundAuthJarIdOf(state, e.exchangeId) === jarId)
  const reads = hops.filter(e => sameAddress(e, ownerMe))
  if (!reads.every(e => wireAuthDenialOf(e).kind === 'denied')) return 'target_session'
  const lastCredential = hops.findLast(
    e =>
      Boolean(headerCI(e.responseHeaders, 'set-cookie')) ||
      roundJarBearerMintOf(state, e.exchangeId, []) !== null,
  )
  return lastCredential === undefined || reads.some(e => e.seq > lastCredential.seq)
    ? 'first_factor_login'
    : 'unread'
}

/**
 * The token of the unauthenticated `probe` and its controls, all sent by nobody signed in, or the first thing they lack.
 * The account read rides the token itself (`kovo.jar({ bearer, from })`), so the host attests which answer minted it, and
 * reads from that what the token stood for ({@link TokenOrigin}).
 */
export function tokenControlsOf(
  state: RoundState,
  probe: RecordedProveExchange,
  target: string,
  ownerMe: RecordedProveExchange,
  password: string,
): TokenControls | TokenGap {
  const sent = sentValuesOf(probe)
  if (sent === null) return 'token_controls_missing'
  const before = state.exchanges.filter(e => e.seq < probe.seq)
  const onJar = before.filter(e => roundAuthJarIdOf(state, e.exchangeId) !== null)
  const attempts = before
    .filter(e => e.actorPersona === ANONYMOUS_PERSONA && !onJar.includes(e))
    .filter(e => e.method === probe.method && e.origin === probe.origin && e.path === probe.path)
    .flatMap(e => {
      const change = onlyDifferenceOf(sent, e)
      return change === null || sent.get(change.place)!.includes(password) ? [] : [{ e, ...change }]
    })
  let gap: TokenGap = 'token_controls_missing'
  for (const [place, token] of sent) {
    const here = attempts.filter(a => a.place === place)
    const withoutToken = here.findLast(a => a.kind === 'dropped')?.e
    const wrongToken = here.findLast(a => a.kind === 'replaced')?.e
    if (withoutToken === undefined || wrongToken === undefined) continue
    if (!here.every(a => isRefused(a.e))) {
      gap = 'token_control_not_refused'
      continue
    }
    const reads = onJar.flatMap(e => {
      const mint = sameAddress(e, ownerMe) ? roundJarTokenMintOf(state, e.exchangeId, token) : null
      return mint === null ? [] : [{ e, mint }]
    })
    const last = reads.at(-1)
    if (last === undefined) {
      gap = 'token_account_read_missing'
      continue
    }
    const origin = tokenOriginOf(state, before, last.mint, token, target, ownerMe)
    if (origin === 'target_session') return 'token_not_shown_to_sender'
    if (!reads.every(({ e }) => wireAuthDenialOf(e).kind === 'denied')) return 'token_opens_account'
    return origin === 'unread'
      ? 'first_factor_account_read_missing'
      : { origin, withoutToken, wrongToken, accountRead: last.e }
  }
  return gap
}

/**
 * The password the server issued in the answer to `probe`, as a later `kovo.jar()` sign-in spells it in its body: the one
 * value of that sign-in the round first saw there. `null`: no such sign-in, or more than one value it could be.
 */
export function serverIssuedPasswordOf(
  state: RoundState,
  probe: RecordedProveExchange,
): { readonly value: string; readonly spelling: string } | null {
  const answered = new Set(answerValuesOf(probe))
  const known = [
    ...state.exchanges.filter(e => e.seq < probe.seq).map(recordedTextOf),
    ...[probe.pathAndQuery, probe.rawRequestBody ?? '', ...Object.values(probe.rawRequestHeaders)],
  ]
  for (const login of state.exchanges) {
    if (login.seq <= probe.seq || roundAuthJarIdOf(state, login.exchangeId) === null) continue
    if (sameAddress(login, probe) || isRefused(login)) continue
    const values = new Set((bodyValuesOf(login) ?? []).map(([, v]) => v))
    const issued = [...values].filter(
      v => v.trim() !== '' && answered.has(v) && !known.some(text => text.includes(v)),
    )
    const [value] = issued
    if (value === undefined || issued.length > 1) continue
    const spelling = [value, jsonStringSpelling(value), encodeURIComponent(value)].find(
      s => (login.rawRequestBody ?? '').split(s).length === 2,
    )
    if (spelling !== undefined) return { value, spelling }
  }
  return null
}
