/**
 * The made-up token sent first holds nobody's id. Only when a server finds it too long does one that is never longer than the
 * candidate bearer stand in, before and after it, so a header limit treats both alike.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { test } from 'node:test'
import {
  madeUpAccountValue,
  madeUpHeaderLike,
  madeUpLikeFitting,
} from '../src/server/boundary/auth/made-up-credential.ts'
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

test('a fitting made-up token is another value of the same form and never longer than the real one', () => {
  for (const [form, token] of Object.entries(TOKENS))
    for (let round = 0; round < 50; round += 1) {
      const made = madeUpLikeFitting(token)
      assert.ok(made.length <= token.length, `${form}: ${made.length} for ${token.length}`)
      assert.notEqual(made, token, form)
      assert.equal(isJwtShaped(made), isJwtShaped(token), form)
    }
})

test('claims keep their dates and types, and no name, id or signature stays', () => {
  const token = TOKENS['many claims']!
  const made = madeUpLikeFitting(token)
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

test('a made-up signature is whole base64url, as every real one is, at any length', () => {
  for (let bytes = 1; bytes <= 256; bytes += 5)
    for (const madeUp of [madeUpAccountValue, madeUpLikeFitting]) {
      const signature = madeUp(jwt(person, randomBytes(bytes).toString('base64url'))).split('.')[2]!
      assert.equal(Buffer.from(signature, 'base64url').toString('base64url'), signature)
    }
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

test('the made-up token sent first never holds a small sequential id', () => {
  const token = jwt({ exp: 4e9, id: 3, sub: '42', data: { id: 7 }, projects: [1, 2, 3] })
  for (let round = 0; round < 50; round += 1) {
    const { id, sub, data, projects } = claimsOf(madeUpAccountValue(token))
    assert.match(String(sub), /^\d{16}$/)
    for (const number of [id, (data as { id: number }).id, ...(projects as number[])])
      assert.ok(Number(number) > 2 ** 40, String(number))
  }
})

/** Replays `value` at a target that takes only it and answers 431 to a bearer longer than `longest`. */
async function replay(value: string, longest: number) {
  const candidate = { path: 'token', value, shape: 'jwt', kind: 'access' } as const
  const sent: string[] = []
  const selection = await selectLoginToken(
    { candidates: [candidate], truncated: false },
    {
      hasCookieSession: false,
      probe: async bearer => {
        if (bearer !== null) sent.push(bearer)
        if ((bearer?.length ?? 0) > longest) return { status: 431, body: '' }
        return bearer === value ? { status: 200, body: 'ada' } : { status: 401, body: 'denied' }
      },
    },
  )
  return { selection, sent }
}

test('both decoys are unguessable when the target takes their length', async () => {
  const token = jwt(person)
  const { selection, sent } = await replay(token, Infinity)
  assert.equal(selection.verdict, 'confirmed')
  assert.equal(sent.length, 3)
  assert.equal(sent[1], token)
  for (const decoy of [sent[0]!, sent[2]!]) assert.ok(Number(claimsOf(decoy).uid) > 2 ** 40)
})

test('after a 431 on the longer decoy, both decoys around the token fit', async () => {
  const token = jwt(person)
  const { selection, sent } = await replay(token, token.length)
  assert.equal(selection.verdict, 'confirmed')
  assert.equal(sent.length, 4)
  assert.ok(sent[0]!.length > token.length)
  assert.equal(sent[2], token)
  for (const decoy of [sent[1]!, sent[3]!]) assert.ok(decoy.length <= token.length)
})

test('a token whose fitting decoy is still answered 431 is skipped unsent', async () => {
  const token = jwt(person)
  const { selection, sent } = await replay(token, 10)
  assert.equal(selection.verdict, 'ambiguous')
  assert.equal(sent.length, 2)
  assert.ok(!sent.includes(token))
})
