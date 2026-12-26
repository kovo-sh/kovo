/**
 * A JSON login body that lists many ids before or after its opaque bearer: the ids must not push the bearer, longer or
 * shorter than they are, out of the bounded replay set, and none of them may ever become the bearer.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { test } from 'node:test'
import { assembleJsonLoginSession } from '../src/server/boundary/auth/persona-auth-json-bundle.ts'
import {
  discoverLoginTokenCandidates,
  selectLoginToken,
} from '../src/server/boundary/auth/persona-token-discovery.ts'
import { PERSONA_TOKEN_DISCOVERY_BUDGET } from '../src/server/core/budgets/run-safety-budgets-auth.ts'

const { maxReplayCandidates } = PERSONA_TOKEN_DISCOVERY_BUDGET

/** 43 base64url chars, longer than a 36-char UUID; the fixed tail keeps it letter-and-digit mixed. */
const opaqueBearer = () => `${randomBytes(30).toString('base64url')}a1B`
/** 32 base64url chars, shorter than a UUID. */
const shortBearer = () => `${randomBytes(21).toString('base64url')}a1Bc`
const uuids = (count: number) => Array.from({ length: count }, () => randomUUID())

/** Logs in with `body` against a target that accepts only `valid` as a bearer. */
async function login(body: unknown, valid: string | null, setCookie: boolean) {
  const replayed: Array<string | null> = []
  const headers = new Headers({ 'content-type': 'application/json' })
  if (setCookie) headers.append('set-cookie', 'sid=cookie_session_value_77ab; Path=/; HttpOnly')
  const result = assembleJsonLoginSession(new Response(null, { status: 200, headers }), body, {
    loginUrl: new URL('https://app-a.example/rpc/login'),
    csrfCookies: [],
    tokenJsonPath: undefined,
    tokenCarrier: undefined,
    refreshToken: null,
    submittedSecrets: [],
    probe: async (credential, cookies) => {
      const bearer = credential?.value.replace('Bearer ', '') ?? null
      replayed.push(bearer)
      // The target takes the bearer or, without one, the login's cookie.
      return (valid !== null && bearer === valid) || (bearer === null && cookies !== undefined)
        ? { status: 200, body: 'me', wwwAuthenticate: null, redirectTo: null }
        : { status: 401, body: 'denied', wwwAuthenticate: null, redirectTo: null }
    },
  })
  return { result, replayed }
}

for (const count of [maxReplayCandidates - 1, maxReplayCandidates, maxReplayCandidates * 3]) {
  for (const setCookie of [false, true]) {
    for (const [size, mint] of [
      ['longer', opaqueBearer],
      ['shorter', shortBearer],
    ] as const) {
      for (const order of ['before', 'after'] as const) {
        test(`a ${size} bearer ${order} ${count} ids is confirmed (Set-Cookie: ${setCookie})`, async () => {
          const bearer = mint()
          const teams = uuids(count)
          const body = order === 'before' ? { session: bearer, teams } : { teams, session: bearer }
          const { session, tokenSource } = await (await login(body, bearer, setCookie)).result
          assert.equal(session.headerType, 'bearer')
          assert.equal(session.value, bearer)
          assert.deepEqual(tokenSource, { kind: 'json_path', path: 'session' })
        })
      }
    }
  }
}

for (const order of ['before', 'after'] as const) {
  test(`clean twin: an opaque value ${order} many ids that no target accepts never becomes the bearer`, async () => {
    const value = order === 'before' ? opaqueBearer() : shortBearer()
    const teams = uuids(maxReplayCandidates)
    const body = order === 'before' ? { session: value, teams } : { teams, session: value }
    const withCookie = await login(body, null, true)
    const { session, tokenSource } = await withCookie.result
    assert.equal(session.headerType, 'cookie')
    assert.equal(session.bundle?.headers?.Authorization, undefined)
    assert.deepEqual(tokenSource, { kind: 'cookie_only' })
    const values = new Set([value, ...teams])
    const sent = new Set(
      withCookie.replayed.filter(bearer => bearer !== null && values.has(bearer)),
    )
    assert.equal(sent.size, maxReplayCandidates, 'the replay budget still bounds the values sent')
    await assert.rejects((await login(body, null, false)).result, /none could be confirmed/)
  })
}

test('within the replay budget, short values are still replayed before long inline data', async () => {
  const image = randomBytes(3_000).toString('base64')
  const bearer = opaqueBearer()
  const verdict = await selectLoginToken(discoverLoginTokenCandidates({ image, session: bearer }), {
    hasCookieSession: false,
    // A target that drops any request with a large header: a replay of the image would fail the selection closed.
    probe: async value => {
      if ((value?.length ?? 0) > 2_048) return null
      return value === bearer ? { status: 200, body: 'me' } : { status: 401, body: 'denied' }
    },
  })
  assert.equal(verdict.token?.value, bearer)
})
