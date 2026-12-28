/**
 * A made-up token that stands in for a candidate bearer is never longer than it, so a server's header limit treats both
 * alike; it is another value of the same form, and an account's made-up credential still holds nobody's id.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { test } from 'node:test'
import { madeUpHeaderLike, madeUpLike } from '../src/server/boundary/auth/made-up-credential.ts'
import { selectLoginToken } from '../src/server/boundary/auth/persona-token-discovery.ts'
import { isJwtShaped } from '../src/server/boundary/auth/session-liveness.ts'

const encode = (text: string) => Buffer.from(text).toString('base64url')
const rawJwt = (payload: string, signature = randomBytes(32).toString('base64url')) =>
  `${encode('{"alg":"HS256","typ":"JWT"}')}.${encode(payload)}.${signature}`
const jwt = (claims: object, signature?: string) => rawJwt(JSON.stringify(claims), signature)
const claimsOf = (token: string): Record<string, unknown> =>
  JSON.parse(Buffer.from(token.split('.')[1]!, 'base64url').toString())

const many = <T>(count: number, of: (index: number) => T): T[] =>
  Array.from({ length: count }, (_, index) => of(index))

const person = { iss: 'app-a', exp: 4e9, sub: '7', uid: 7, email: 'ada@app-a.test' }
const TOKENS: Record<string, string> = {
  'many claims': jwt({
    ...{ ...person, jti: randomUUID(), org: { owner: 'ada' }, admin: true, none: null },
    ...Object.fromEntries(many(200, index => [`claim_${index}`, { id: index, role: 'member' }])),
  }),
  'dense integers': jwt({ ...person, projects: many(1_000, index => index * 3) }),
  'short strings': jwt({ ...person, scopes: many(1_000, index => `s${index % 10}`) }),
  'words with separators': jwt({ sub: 'ada_', teams: many(100, () => 'org-a') }),
  'edge numbers': jwt({
    of: [0, 9, -5, 0.5, 0.05, 1.75, 999, Number.MAX_SAFE_INTEGER, 9999999999999998, 5e-7, 1e21],
  }),
  'numbers written short': rawJwt('{"sub":"ada","quota":1e20,"used":[1E9,2E9]}'),
  'text beyond ASCII': jwt({ sub: 'ada', name: 'Zoë 🙂 "quoted" \\ line\n', city: '東京' }),
  'a short signature': jwt(person, 'c2ln'),
  unsigned: jwt(person, ''),
  uuid: randomUUID(),
  hex: randomBytes(16).toString('hex'),
  'opaque base64': randomBytes(16 * 1024).toString('base64'),
  'a prefix with a short rest': 'session_12345678',
  'words only': 'not-a-token-just-words',
  'a trailing separator': 'abcdefghijklmnopq_',
}

test('a made-up token is another value of the same form and never longer than the real one', () => {
  for (const [form, token] of Object.entries(TOKENS))
    for (let round = 0; round < 50; round += 1) {
      const made = madeUpLike(token)
      assert.ok(made.length <= token.length, `${form}: ${made.length} for ${token.length}`)
      assert.notEqual(made, token, form)
      assert.equal(isJwtShaped(made), isJwtShaped(token), form)
    }
})

test('claims keep their dates and types, and no name, id or signature stays', () => {
  const token = TOKENS['many claims']!
  const made = madeUpLike(token)
  const { iss, exp, sub, uid, email, jti, admin } = claimsOf(made)
  assert.deepEqual([iss, exp, admin], ['app-a', 4e9, true])
  assert.match(String(sub), /^\d$/)
  assert.equal(typeof uid, 'number')
  assert.match(String(email), /^[a-z]{3}@[a-z]{3}-[a-z]\.[a-z]{4}$/)
  for (const [own, was] of Object.entries({ sub, uid, email, jti }))
    assert.notEqual(was, claimsOf(token)[own], own)
  const [signature, real] = [made, token].map(of => of.split('.')[2]!)
  assert.equal(signature!.length, real!.length)
  assert.notEqual(signature, real)
})

test("an account's made-up credential still makes a short id one that nobody has", () => {
  const { sub, uid } = claimsOf(madeUpHeaderLike(`Bearer ${jwt(person)}`))
  assert.match(String(sub), /^\d{16}$/)
  assert.ok(Number(uid) > 2 ** 40)
})

test('a 431 on a decoy longer than the value never skips the value as too long', async () => {
  // Too short to be unguessable, so its decoy is longer; the target takes no bearer longer than the value.
  const value = 'a1b2c3d4e5'
  const candidate = { path: 'token', value, shape: 'opaque', kind: 'access' } as const
  const select = (longest: number) =>
    selectLoginToken(
      { candidates: [candidate], truncated: false },
      {
        hasCookieSession: false,
        probe: async bearer => ({
          status: (bearer?.length ?? 0) > longest ? 431 : 401,
          body: 'denied',
        }),
      },
    )
  const longer = await select(value.length)
  assert.match(longer.verdict === 'confirmed' ? '' : longer.reason, /decoy answered 431/)
})
