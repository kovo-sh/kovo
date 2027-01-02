import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import type { Accounts, User } from './accounts.ts'
import type { Context } from './app.ts'

const TOKEN_SECONDS = 60
const encode = (value: object): string => Buffer.from(JSON.stringify(value)).toString('base64url')

export type Tokens = ReturnType<typeof openTokens>

/** Signed tokens (JWT, HS256) that name a user for `TOKEN_SECONDS`. */
export function openTokens({ now }: Context, accounts: Accounts) {
  const key = randomBytes(32)
  const sign = (content: string) => createHmac('sha256', key).update(content).digest()
  const seconds = () => Math.floor(now() / 1000)

  return {
    tokenFor({ id }: User): string {
      const content = `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode({ sub: id, iat: seconds(), exp: seconds() + TOKEN_SECONDS })}`
      return `${content}.${sign(content).toString('base64url')}`
    },
    userOf(token: string): User | null {
      const [header, claims, signature] = token.split('.')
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
    },
  }
}
