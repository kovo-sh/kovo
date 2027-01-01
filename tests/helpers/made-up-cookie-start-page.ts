/**
 * The public board of a synthetic `app-a` behind a start page that may hand out a guest cookie. Defensive QA verification
 * only.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { appOf, REAL_SIDS } from './made-up-cookie-proofs.ts'

/** What the board answers one kind of visitor: its notes, an empty list, a refusal, a failure, or nothing at all. */
type Answer = 'notes' | 'empty' | 401 | 403 | 404 | 405 | 429 | 500 | 503 | 'dropped'
/**
 * `guest*`: hands out a guest cookie, on a page, on a redirect to a page that is none, on the page a redirect leads to,
 * beside a refusal, after a cookie check that comes back to `/`, or beside an endless redirect. `to_failing`: redirects to
 * a page that fails. `elsewhere`: redirects to another origin. `loop`: two pages that redirect to each other, no cookie.
 */
type StartPage =
  | 'guest'
  | 'guest_redirect'
  | 'guest_home'
  | 'guest_401'
  | 'guest_403'
  | 'guest_check'
  | 'guest_endless'
  | 'to_failing'
  | 'elsewhere'
  | 'loop'
  | 'clears'
  | 'no_cookie'
  | 'dropped'
  | Exclude<Answer, string>
export interface FrontDoor {
  /** What the start page does for a visitor: hands out a guest cookie, clears one, sets none, or fails. */
  readonly start: StartPage
  readonly bare: Answer
  readonly madeUp: Answer
  readonly guest: Answer
}

/** A board behind a start page; who asked for it, in order. A living session always reads the notes. */
export function frontDoorBoard({ start, ...answers }: FrontDoor) {
  const app = appOf('public')
  const issued: string[] = []
  const asked: ('bare' | 'madeUp' | 'guest')[] = []
  const startCookies: (string | undefined)[] = []
  const startHeaders: { method: string | undefined; headers: IncomingMessage['headers'] }[] = []
  let leaked = false
  const json = (res: ServerResponse, status: number, body: object, setCookie?: string): void => {
    const cookie = setCookie === undefined ? {} : { 'set-cookie': setCookie }
    res.writeHead(status, { 'content-type': 'application/json', ...cookie })
    res.end(JSON.stringify(body))
  }
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    const cookies = req.headers.cookie ?? ''
    const isMember = REAL_SIDS.some(sid => cookies.includes(sid))
    const isGuest = issued.some(id => cookies.includes(`guest=${id}`))
    leaked ||= isMember && isGuest
    const redirect = (location: string, setCookie?: string): void => {
      res.setHeader('location', location)
      json(res, 302, {}, setCookie)
    }
    const hand = (): string => {
      const id = `g-${issued.length + 1}-5b0e7c42d9a1`
      issued.push(id)
      return `guest=${id}; Path=/; HttpOnly`
    }
    const path = req.url ?? ''
    if (path === '/') {
      // A cookie check comes back to `/` with its own cookie: that visit is the second step of the first one.
      const isChecked = start === 'guest_check' && cookies === 'check=1'
      if (!isChecked) startCookies.push(req.headers.cookie)
      startHeaders.push({ method: req.method, headers: req.headers })
      if (typeof start === 'number') return json(res, start, { error: 'no such page' })
      switch (start) {
        case 'no_cookie':
          return json(res, 200, {})
        case 'clears':
          return json(res, 200, {}, 'guest=; Path=/; Max-Age=0')
        case 'dropped':
          return void req.socket.destroy()
        case 'guest':
          return json(res, 200, {}, hand())
        case 'guest_redirect':
          return redirect('/gone', hand())
        case 'guest_401':
          return json(res, 401, {}, hand())
        case 'guest_403':
          return json(res, 403, {}, hand())
        case 'guest_check':
          return isChecked ? json(res, 200, {}, hand()) : redirect('/home')
        case 'elsewhere':
          return redirect('http://elsewhere.example/home')
        case 'guest_home':
        case 'guest_endless':
        case 'to_failing':
        case 'loop':
          return redirect('/home')
      }
    }
    if (path.startsWith('/home')) {
      if (start === 'guest_home') return json(res, 200, {}, hand())
      if (start === 'guest_check') return redirect('/', 'check=1; Path=/')
      if (start === 'guest_endless') return redirect(`${path}x`, hand())
      if (start === 'loop') return redirect('/')
      return json(res, 503, { error: 'unavailable' })
    }
    if (req.url !== '/board' || isMember) return app.handler(req, res)
    const who = cookies === '' ? 'bare' : isGuest ? 'guest' : 'madeUp'
    asked.push(who)
    const answer = answers[who]
    if (answer === 'notes') return app.handler(req, res)
    if (answer === 'dropped') return void req.socket.destroy()
    if (answer === 'empty') return json(res, 200, { items: [] })
    json(res, answer, { error: 'unavailable' })
  }
  const seen = { asked, startCookies, startHeaders }
  return { ...app, handler, ...seen, hasLeaked: () => leaked }
}
type FrontDoorApp = ReturnType<typeof frontDoorBoard>

/** Every visit of the start page is a first one, and no account ever carries the cookie it handed out. */
export function assertGuestIsNobody(app: FrontDoorApp): void {
  assert.ok(app.startCookies.every(cookie => cookie === undefined))
  assert.equal(app.hasLeaked(), false)
}
