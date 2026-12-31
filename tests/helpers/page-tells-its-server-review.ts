/**
 * For the review of the one call by which a sign-in page tells its own server who signed in: a lab whose sign-in service gives a
 * token for any user id a test chooses, and an app that keeps every request as the bytes that arrived. No test asks a page what it
 * sent.
 */
import type { IncomingHttpHeaders, ServerResponse } from 'node:http'
import type { TestContext } from 'node:test'
import type { AfterSignIn } from '../../src/server/boundary/auth/persona-auth-types.ts'
import { listenDisposable } from './disposable.ts'
import { ADA, kovoProject } from './firebase-sign-in-lab.ts'
import {
  asProjectLab,
  RENEWAL,
  SIGN_IN_URL,
  startReviewLab,
  wellBehaved,
  type Service,
} from './firebase-sign-in-review-lab.ts'

/** A page stays open after its sign-in only for a token that ends. One value for the whole file: equal claims are equal tokens. */
const ENDS = Math.floor(Date.now() / 1_000) + 3_600
/** Shaped like a token of the service for the user `sub`; its signature signs nothing. */
export const tokenOf = (sub: string): string =>
  [
    { alg: 'RS256' },
    { iss: 'https://securetoken.google.com/app-a', aud: 'app-a', sub, exp: ENDS },
    'a signature of the review',
  ]
    .map(part => Buffer.from(typeof part === 'string' ? part : JSON.stringify(part)))
    .map(part => part.toString('base64url'))
    .join('.')

/** One request as the app got it. */
export interface AtApp {
  readonly method: string
  /** Path and query. */
  readonly path: string
  readonly headers: IncomingHttpHeaders
  readonly body: string
  /** Every byte of the body, for what is no text. */
  readonly hex: string
}
export type Answers = Readonly<
  Record<string, (asked: AtApp, res: ServerResponse) => void | Promise<void>>
>

/** An app that answers `METHOD /path` by `answers`, a `POST` with `{}` and anything else with an empty page. */
export async function startReviewApp(t: TestContext, answers: Answers) {
  const came: AtApp[] = []
  /** How many writes the app was busy with at the same moment, at most. */
  const busy = { now: 0, most: 0 }
  const { port } = await listenDisposable(t, async (req, res) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    const bytes = Buffer.concat(chunks)
    const [method, path] = [String(req.method), String(req.url)]
    const one = {
      method,
      path,
      headers: req.headers,
      body: String(bytes),
      hex: bytes.toString('hex'),
    }
    came.push(one)
    const writes = method === 'GET' ? 0 : 1
    busy.most = Math.max(busy.most, (busy.now += writes))
    res.on('close', () => (busy.now -= writes))
    const answer = answers[`${method} ${path.split('?')[0]}`]
    if (answer !== undefined) return await answer(one, res)
    const type = method === 'GET' ? 'text/html; charset=utf-8' : 'application/json'
    res
      .writeHead(200, { 'content-type': type })
      .end(method === 'GET' ? '<!doctype html><p>ok</p>' : '{}')
  })
  return {
    ...{ origin: `http://127.0.0.1:${port}`, came, busy, writes: [], seen: [] },
    /** The writes that arrived, in short. */
    wrote: () =>
      came
        .filter(({ method }) => method !== 'GET')
        .map(one => `${one.method} ${one.path} ${one.body}`),
    /** The names (`try=`) of what arrived by any method, in the order it came. */
    tries: () =>
      came.flatMap(({ path }) => new URL(path, 'http://app').searchParams.get('try') ?? []),
  }
}
export type ReviewApp = Awaited<ReturnType<typeof startReviewApp>>

/**
 * The app's sign-in page. `then` runs once the service gave its tokens (`idToken`, `refreshToken`); what the page does in `before`,
 * it does as it opens. It shows that the account is signed in when `then` is over.
 */
export const page = (then: string, before = ''): string => `<!doctype html>
<form id="login"><input name="email" type="email"><input name="password" type="password"><button>Go</button></form>
<script>
  const json = { 'content-type': 'application/json' }
  /** Settles when it ended, however that was. */
  const write = (path, body, { method = 'POST', headers = json } = {}) =>
    fetch(path, { method, headers, body: typeof body === 'object' && body.constructor === Object || Array.isArray(body)
      ? JSON.stringify(body) : body }).catch(() => null)
  const wait = ms => new Promise(done => setTimeout(done, ms))
  const frame = init => new Promise(done => {
    const made = Object.assign(document.createElement('iframe'), init, { onload: () => done(made) })
    document.body.append(made)
  })
  ${before}
  document.getElementById('login').addEventListener('submit', async event => {
    event.preventDefault()
    const { email, password } = Object.fromEntries(new FormData(event.target))
    const { idToken, refreshToken } = await (await fetch(${JSON.stringify(SIGN_IN_URL)}, { method: 'POST', headers: json,
      body: JSON.stringify({ email, password, returnSecureToken: true }) })).json()
    ${then}
    localStorage.setItem('session', idToken)
    document.getElementById('login').remove()
  })
</script>`

/** A service that signs everybody in as `sub`. `beside`: what the other hosts of the lab answer. */
export const signsInAs =
  (sub: string, beside: Service = wellBehaved): Service =>
  came =>
    came.path.includes('signInWithPassword')
      ? { body: JSON.stringify({ idToken: tokenOf(sub), refreshToken: RENEWAL, localId: sub }) }
      : beside(came)

/** What Kovo tells of a request it held back. */
export interface HeldBack {
  readonly method: string
  readonly url: string
  readonly reason: string
}
/** How Kovo's own sign-in of Ada ended: a page that signs nobody in is an outcome of these tests, not their end. */
type Ended =
  | {
      readonly kind: 'signed_in'
      readonly heldBack: readonly HeldBack[]
      readonly cookies: readonly string[]
    }
  | { readonly kind: 'failed'; readonly message: string }

/** Ada signs in with Kovo's real browser on `/login`, the page `html`, and the service says that Ada is `sub`. */
export async function signInAs(
  t: TestContext,
  {
    sub,
    html,
    answers = {},
    service = signsInAs(sub),
    account = ADA,
    afterSignIn,
  }: {
    readonly sub: string
    readonly html: string
    readonly answers?: Answers
    readonly service?: Service
    readonly account?: { readonly email: string; readonly password: string }
    readonly afterSignIn?: AfterSignIn
  },
) {
  const lab = await startReviewLab(t, service)
  const app = await startReviewApp(t, {
    'GET /login': (_asked, res) =>
      void res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }).end(html),
    ...answers,
  })
  const kovo = kovoProject(t, asProjectLab(lab), app)
  const ended: Ended = await kovo.signIn('ada', account, '/login', afterSignIn).then(
    ({ heldBack, session }) => ({
      ...{ kind: 'signed_in', heldBack },
      cookies: (session?.bundle?.cookies ?? []).map(({ name }) => name),
    }),
    (error: unknown) => ({ kind: 'failed', message: String(error) }),
  )
  return { lab, app, kovo, ended }
}
