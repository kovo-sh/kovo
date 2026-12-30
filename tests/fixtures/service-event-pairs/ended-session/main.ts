import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import {
  clearCookie,
  cookie,
  homeRoutes,
  openAccounts,
  profileOf,
  setCookie,
  signInPage,
  signInRoutes,
  type User,
} from '../shared/accounts.ts'
import { type App, serve } from '../shared/app.ts'
import { redirect } from '../shared/pages.ts'

const TOKEN_SECONDS = 60
const encode = (value: object): string => Buffer.from(JSON.stringify(value)).toString('base64url')

export const app: App = context => {
  const accounts = openAccounts(context, {
    people: { alice: 'member', mallory: 'member', admin: 'admin' },
    schema: '',
    fill() {},
  })
  const key = randomBytes(32)
  const sign = (content: string) => createHmac('sha256', key).update(content).digest()
  const seconds = () => Math.floor(context.now() / 1000)

  function tokenFor({ id }: User): string {
    const content = `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode({ sub: id, iat: seconds(), exp: seconds() + TOKEN_SECONDS })}`
    return `${content}.${sign(content).toString('base64url')}`
  }
  function byToken(request: Request): User | null {
    const [header, claims, signature] = cookie(request, 'token').split('.')
    const given = Buffer.from(signature ?? '', 'base64url')
    const expected = sign(`${header}.${claims}`)
    if (
      claims === undefined ||
      given.length !== expected.length ||
      !timingSafeEqual(given, expected)
    )
      return null
    const { sub, exp } = JSON.parse(Buffer.from(claims, 'base64url').toString()) as {
      sub: string
      exp: number
    }
    return seconds() < exp ? accounts.byId(sub) : null
  }

  return {
    ...signInRoutes(accounts, accounts.checkPassword),
    ...homeRoutes(byToken, 'Profile', '/api/profile', profileOf, '/session/renew'),
    'GET /session/renew': request => {
      const user = accounts.bySession(request)
      return user === null
        ? signInPage({ status: 401 })
        : redirect('/', { 'set-cookie': setCookie('token', tokenFor(user)) })
    },
    'POST /sign-out': request => {
      accounts.endSession(request)
      const cleared = new Headers()
      for (const name of ['session', 'token']) cleared.append('set-cookie', clearCookie(name))
      return redirect('/sign-in', cleared)
    },
  }
}

if (import.meta.main) await serve(app)
