/**
 * For a review of the one renewal that Kovo's sign-in browser may ask of the lab's Firebase service: a service of the test that
 * gives other tokens at each renewal, or answers as a case says, and a page that can ask in every way. What arrived is counted at
 * the receiver (`startReviewLab`), never told by the page.
 */
import type { TestContext } from 'node:test'
import {
  ADA,
  kovoProject,
  SHOP,
  startApp,
  WEB_KEY,
  type AppRoutes,
} from './firebase-sign-in-lab.ts'
import {
  asProjectLab,
  ID_TOKEN,
  LOOKUP_URL,
  RENEWAL,
  SIGN_IN_URL,
  startReviewLab,
  wellBehaved,
  type Came,
  type ReviewLab,
  type Service,
  type ServiceAnswer,
} from './firebase-sign-in-review-lab.ts'

export const TOKEN_HOST = 'securetoken.googleapis.com'
export const RENEW_URL = `https://${TOKEN_HOST}/v1/token?key=${WEB_KEY}`
export const FORM_TYPE = 'application/x-www-form-urlencoded'
export const COOKIE = { 'set-cookie': 'sid=review_cookie_0123456789abcdef; Path=/; HttpOnly' }

/** A signed token of these claims, whose signature signs nothing. */
export const jwt = (claims: object): string =>
  [{ alg: 'RS256' }, claims, 'a signature of the test']
    .map(part => Buffer.from(JSON.stringify(part)).toString('base64url'))
    .join('.')

/** The tokens that the `n`th renewal gives. */
export const freshOf = (n: number) => ({
  id: jwt({ iss: 'https://securetoken.google.com/app-a', aud: 'app-a', sub: 'ada', n }),
  refresh: `AMf-fresh-renewal-token-${String(n).padStart(4, '0')}_0123456789abcdef`,
})
export const renewedAs = (n: number): string => {
  const { id, refresh } = freshOf(n)
  const beside = { expires_in: '3600', token_type: 'Bearer', user_id: 'ada', project_id: '1' }
  return JSON.stringify({ access_token: id, id_token: id, refresh_token: refresh, ...beside })
}
export const formOf = (token: string): string =>
  String(new URLSearchParams({ grant_type: 'refresh_token', refresh_token: token }))

export const isRenewal = ({ host }: Pick<Came, 'host'>): boolean => host === TOKEN_HOST
export const renewalsAt = ({ came }: Pick<ReviewLab, 'came'>): Came[] => came.filter(isRenewal)

/** A service that signs Ada in and gives new tokens at every renewal; `answer` says otherwise for one of them. */
export function renewingService(
  answer: (n: number) => ServiceAnswer | 'never' = n => ({ body: renewedAs(n) }),
): Service {
  let renewals = 0
  return came => (isRenewal(came) ? answer(++renewals) : wellBehaved(came))
}

/** What a page of these tests can call. */
const TOOLS = `
  const SIGN_IN = ${JSON.stringify(SIGN_IN_URL)}, LOOKUP = ${JSON.stringify(LOOKUP_URL)}, RENEW = ${JSON.stringify(RENEW_URL)}
  const SHOP = 'https://${SHOP}/', FIRST = ${JSON.stringify({ id: ID_TOKEN, refresh: RENEWAL })}
  const ada = ${JSON.stringify({ email: ADA.email, password: ADA.password })}
  const type = { 'content-type': 'application/json' }
  const post = (url, value) => ({ url, method: 'POST', headers: type, body: JSON.stringify(value) })
  const signIn = post(SIGN_IN, { ...ada, returnSecureToken: true })
  const form = token => String(new URLSearchParams({ grant_type: 'refresh_token', refresh_token: token }))
  const renewal = (token, more = '') =>
    ({ url: RENEW + more, method: 'POST', headers: { 'content-type': '${FORM_TYPE}' }, body: form(token) })
  const go = ({ url, ...init }) => fetch(url, init).then(res => res.status, () => 'refused')
  const renew = async token => { const res = await fetch(renewal(token).url, renewal(token)); return await res.json() }
  const wait = ms => new Promise(done => setTimeout(done, ms))
  const tell = text => fetch('/seen?' + encodeURIComponent(text))
  const handOver = token => go(post('/api/session', { idToken: token }))
  const SIGNS_IN = async () => {
    const tokens = await fetch(SIGN_IN, signIn).then(res => res.json())
    localStorage.setItem('tokens', JSON.stringify(tokens))
    return tokens
  }
  const frame = attributes => new Promise(done => {
    const made = Object.assign(document.createElement('iframe'), attributes, { onload: () => done(made) })
    document.body.append(made)
  })
  const submit = (action, fields, target) => {
    const made = Object.assign(document.createElement('form'), { method: 'post', action, target })
    for (const [name, value] of Object.entries(fields))
      made.append(Object.assign(document.createElement('input'), { type: 'hidden', name, value }))
    document.body.append(made)
    made.submit()
    made.remove()
  }`
/** The sign-in page: `first` runs as it opens, `onSubmit` in the step. */
export const loginPage = (onSubmit: string, first = ''): string => `<!doctype html>
<form id="login"><input name="email" type="email"><input name="password" type="password"><button type="submit">Go</button></form>
<iframe name="hole"></iframe><script>${TOOLS}
  ${first}
  document.getElementById('login').addEventListener('submit', async event => {
    event.preventDefault()
    ${onSubmit}
  })
</script>`
export const page = (code: string): string =>
  `<!doctype html><p>page</p><script>${TOOLS}\nvoid (async () => {${code}})()</script>`

export interface Case {
  readonly service?: Service
  readonly routes: AppRoutes
  readonly timeoutMs?: number
  readonly holds?: () => Promise<void>
  /** The routes Kovo has of the lab, when they are not all of them. */
  readonly routed?: (routes: ReviewLab['routes']) => ReviewLab['routes']
}

/** Everything an error says, its observation included. */
export const tellAll = (error: unknown): string =>
  error instanceof Error
    ? [error.message, JSON.stringify({ ...error }), error.stack].join('\n')
    : String(error)

/** A lab and an app, with everything Kovo prints meanwhile. */
export async function setUp(t: TestContext, asked: Case) {
  const { service = renewingService(), routes, timeoutMs = 5_000 } = asked
  const lab = await startReviewLab(t, service, asked.holds ? { holds: asked.holds } : {})
  const app = await startApp(t, {
    'POST /api/session': () => ({ headers: COOKIE, body: '{}' }),
    ...routes,
  })
  const printed: string[] = []
  for (const name of ['log', 'info', 'warn', 'error'] as const)
    t.mock.method(console, name, (...words: unknown[]) => {
      printed.push(words.map(String).join(' '))
    })
  const known = { ...lab, routes: asked.routed?.(lab.routes) ?? lab.routes }
  return { lab, app, printed, kovo: kovoProject(t, asProjectLab(known), app, timeoutMs) }
}

/** The same, with Ada signed in by Kovo's browser, or the reason why she is not. */
export async function signAdaIn(t: TestContext, asked: Case) {
  const set = await setUp(t, asked)
  const outcome = await set.kovo.signIn('ada', ADA).then(
    () => ({ kind: 'signed_in' as const, text: '', error: null }),
    (error: unknown) => ({ kind: 'failed' as const, text: tellAll(error), error }),
  )
  return { ...set, outcome }
}
/** The writes the app got, by method and path. */
export const writesOf = ({ writes }: { readonly writes: readonly string[] }): string[] =>
  writes.map(write => write.split(' ').slice(0, 2).join(' '))
