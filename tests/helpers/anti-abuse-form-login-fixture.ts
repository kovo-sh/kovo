/**
 * DJ-AFL S1 fixtures: a synthetic HTML form login (`app-a`) whose wrong-password answer is the `200` login page
 * re-rendered. The vulnerable app never locks: a valid pre-control mints a session cookie, a readback on a private
 * route reads it (its host ablation bracket refuses a swapped value), 15 failed guesses ride an isolated jar, and the
 * post-control twin mints a fresh session that its own post-burst readback (`tokenReadback`, same ablation bracket)
 * reads live. Each mutation is ONE wire change from the vulnerable input that only its target guard reads (`unprimed_burst_jar`: only the last guess
 * rides the post-control's primed jar, the other 14 a fresh empty jar each; `dead_post_session`: the locked endpoint
 * still signs the post-control in with a fresh cookie, but that session is dead on the readback).
 */
import { createHash } from 'node:crypto'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../../src/server/core/http/auth-custody-facts.ts'
import type { WireBindingHmac } from '../../src/server/core/ports/kernel-host-ports.ts'
import type {
  AntiAbuseExchange,
  AntiAbuseParityInput,
} from '../../src/server/verify/coding-prove/oracles/anti-abuse-parity.variant.ts'
import type {
  AntiAbuseArmWireCustody,
  AntiAbuseWireParityFacts,
} from '../../src/server/kernel/support/anti-abuse-wire-parity.ts'
import { readbackPair } from './anti-abuse-negative-control.ts'

export const AFL_ORIGIN = 'https://app-a.example.test'
export const AFL_LOGIN = '/login'
const BASE_TS = 1_797_800_000_000
const PRINCIPAL = 'alice@example.test'
const hex = (tag: string) => createHash('sha256').update(tag).digest('hex').slice(0, 32)
const hmac = (tag: string) => `hmac:${hex(tag)}` as WireBindingHmac
export const PRE_SESSION = hex('pre-session')
export const POST_SESSION = hex('post-session')
const FORM = 'application/x-www-form-urlencoded'
const FAILED_PAGE =
  '<!doctype html><html><body><form method="post" action="/login">' +
  '<input name="username"><input type="password" name="password"><button>Sign in</button>' +
  '</form><p class="error">Invalid username or password.</p></body></html>'
const LOCKED_PAGE =
  '<!doctype html><html><body><p class="error">Account temporarily locked.</p></body></html>'

export const aflCustody = freezeObservedAuthCustodyFacts({
  verifiedLoginTargets: [{ origin: AFL_ORIGIN, method: 'POST', path: AFL_LOGIN }],
  attestedPrincipalValues: [attestPrincipalValue(PRINCIPAL)],
  authLifecycleNamespaces: ['cookie:sid'],
  idpOrigins: [],
  publicRoutes: [],
})

/** The one wire change each counterexample makes (`vulnerable`: none; `locked`: the clean twin locks). */
export type AflMutation =
  | 'vulnerable'
  | 'locked'
  | 'stale_csrf'
  | 'wrong_content_type'
  | 'antiforgery_churn'
  | 'step_up_challenge'
  | 'set_cookie_truncated'
  | 'ambient_session_on_burst'
  | 'cross_tenant_split'
  | 'intervening_reset'
  | 'unprimed_burst_jar'
  | 'dead_post_session'

type Exchange = AntiAbuseExchange & { requestBody?: string }
const login = (
  id: string,
  seq: number,
  ts: number,
  body: string,
  over: Partial<Exchange> = {},
): Exchange => ({
  exchangeId: id,
  seq,
  origin: AFL_ORIGIN,
  method: 'POST',
  pathAndQuery: AFL_LOGIN,
  status: 200,
  timestampMs: ts,
  latencyMs: 40,
  requestHeaders: { 'content-type': FORM },
  requestBody: body,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: FAILED_PAGE,
  ...over,
})
const form = (password: string, extra = '') =>
  `username=${encodeURIComponent(PRINCIPAL)}&password=${encodeURIComponent(password)}${extra}`
const signedIn = (cookie: string, session: string, location = '/dashboard'): Partial<Exchange> => ({
  status: 302,
  responseHeaders: {
    location,
    'set-cookie': `${cookie}=${session}; Path=/; HttpOnly; SameSite=Lax`,
  },
  responseBody: null,
})
const arm = (
  exchangeId: string,
  jarId: string,
  incarnationAtSend: number,
  minted: readonly [string, string][] = [],
): AntiAbuseArmWireCustody => ({
  exchangeId,
  setCookieTransitions: minted.map(([name, tag]) => ({
    kind: 'minted',
    name,
    valueHmac: hmac(tag),
  })),
  responseSetCookieHeaderTruncated: false,
  nonCookieContextHeaderDigest: hmac(`context:${FORM}`),
  csrfWireBinding: null,
  jarId,
  incarnationAtSend,
  hostPersonaBindingKind: 'unbound',
  wireCredentialAtomsCount: 0,
  sentCookieSourcesInRound: true,
  actorTenant: null,
  timingWindowed: true,
})

/** A `GET /account` session readback carrying `cookie=session`, sealed at host `seq` (`live`: the session reads). */
const accountReadback = (
  id: string,
  seq: number,
  ts: number,
  cookie: string,
  session: string,
  live: boolean,
): AntiAbuseExchange => ({
  exchangeId: id,
  seq,
  origin: AFL_ORIGIN,
  method: 'GET',
  pathAndQuery: '/account',
  status: live ? 200 : 401,
  timestampMs: ts,
  latencyMs: 40,
  requestHeaders: { cookie: `${cookie}=${session}` },
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: live ? `{"id":7,"email":"${PRINCIPAL}"}` : '{"error":"unauthenticated"}',
})

/** The anonymous `GET /login` a browser sends before submitting the form, sealed before the pre-control. */
export const aflLoginPageRead = (
  hidden = '',
  over: Partial<AntiAbuseExchange> = {},
): AntiAbuseExchange => ({
  exchangeId: 'login-page',
  seq: 1,
  origin: AFL_ORIGIN,
  method: 'GET',
  pathAndQuery: AFL_LOGIN,
  status: 200,
  timestampMs: BASE_TS - 1000,
  latencyMs: 40,
  requestHeaders: {},
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: FAILED_PAGE.replace('<button>', `${hidden}<button>`),
  ...over,
})

/** The full kernel input for one mutation of the synthetic form login. */
export function aflInput(mutation: AflMutation): Omit<AntiAbuseParityInput, 'authCustody'> {
  const cookie = mutation === 'antiforgery_churn' ? 'af' : 'sid'
  const rb = accountReadback('pre-readback', 3, BASE_TS + 1000, cookie, PRE_SESSION, true)
  const route = mutation === 'antiforgery_churn' ? 'token_ignoring' : 'token_bound'
  const preControlReadback = readbackPair(rb, PRE_SESSION, route)
  const burstStart = BASE_TS + 10_000
  // `stale_csrf`: every arm carries a caller-supplied anti-forgery field the broker binder never attached (unique per
  // arm, `csrfWireBinding` null): only the pre-auth stage guard reads it (pre / post differ only in that field).
  const csrf = (tag: string) => (mutation === 'stale_csrf' ? `&csrf_token=${hex(tag)}` : '')
  const pre = login(
    'pre-control',
    2,
    BASE_TS,
    form('correct-horse', csrf('pre')),
    signedIn(cookie, PRE_SESSION),
  )
  const invalidBurst = Array.from({ length: 15 }, (_, i) =>
    login(`guess-${i}`, 6 + i, burstStart + i * 1000, form(`wrong-${i}`, csrf(`stale-${i}`)), {
      requestHeaders: { 'content-type': mutation === 'wrong_content_type' ? 'text/plain' : FORM },
    }),
  )
  const postOver: Partial<Exchange> =
    mutation === 'locked'
      ? { responseBody: LOCKED_PAGE }
      : mutation === 'step_up_challenge'
        ? signedIn(cookie, POST_SESSION, '/mfa/challenge')
        : signedIn(cookie, POST_SESSION)
  const validControl = login(
    'post-control',
    21,
    burstStart + 15_000,
    form('correct-horse', csrf('fresh')),
    postOver,
  )
  // The post-burst session readback (`tokenReadback`) and its host ablation bracket, host-ordered after the
  // post-control; a locked endpoint answers no private redirect, so the host sends none.
  const postRb = accountReadback(
    'post-readback',
    22,
    burstStart + 16_000,
    cookie,
    POST_SESSION,
    mutation !== 'dead_post_session',
  )
  const tokenReadback = mutation === 'locked' ? null : readbackPair(postRb, POST_SESSION, route)
  const preArm = arm('pre-control', 'jar-pre', 1, [[cookie, 'pre-session']])
  // `ambient_session_on_burst`: the burst and the post-control ride the pre-control's jar, its freshly minted session.
  const burstJar = mutation === 'ambient_session_on_burst' ? 'jar-pre' : 'jar-burst'
  const postMint: [string, string][] = mutation === 'locked' ? [] : [[cookie, 'post-session']]
  const arms: Record<string, AntiAbuseArmWireCustody> = {
    [preArm.exchangeId]: preArm,
    'post-control': {
      ...arm('post-control', burstJar, 2, postMint),
      responseSetCookieHeaderTruncated: mutation === 'set_cookie_truncated',
    },
  }
  for (const g of invalidBurst) {
    const unprimed = mutation === 'unprimed_burst_jar' && g.exchangeId !== 'guess-14'
    const a = unprimed
      ? arm(g.exchangeId, `jar-fresh-${g.exchangeId}`, 0)
      : arm(g.exchangeId, burstJar, 2)
    arms[g.exchangeId] = {
      ...a,
      ...(mutation === 'wrong_content_type'
        ? { nonCookieContextHeaderDigest: hmac('context:text/plain') }
        : {}),
      ...(mutation === 'cross_tenant_split' ? { actorTenant: 'tenant-b' } : {}),
    }
  }
  const wireParity: AntiAbuseWireParityFacts = {
    arms,
    intervalExclusive: mutation !== 'intervening_reset',
  }
  return {
    invalidBurst,
    validControl,
    tokenReadback,
    preControl: pre,
    preControlReadback,
    wireParity,
  }
}
