/**
 * What a stored or submitted replay spec may say (`src/replay-spec.ts`). No kind of it runs any more, but
 * `verifyReplaySpec` still parses each one, and a stored finding is read back through the same schemas.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  browserChainReplaySpecSchema,
  declarativeReplaySpecSchema,
  replayStepSchema,
  sqlBooleanDiffReplaySpecSchema,
} from '../src/replay-spec.ts'
import { baseReplaySpecFields, withEnv } from './v4-tier-helpers.ts'

const ORIGIN = 'https://app.example.invalid'
const LAB_ORIGIN = 'http://127.0.0.1:9'
const assertionsJq =
  '{ controlPassed: (.steps.c1.status == 200), confirmed: (.steps.p1.status == 200), observed: "ok", expected: "clean" }'

/** The schema's complaints about `spec`; none when it is accepted. */
function complaints(
  schema: {
    safeParse(spec: unknown): { success: boolean; error?: { issues: { path: PropertyKey[] }[] } }
  },
  spec: unknown,
): string[] {
  const parsed = schema.safeParse(spec)
  return parsed.success ? [] : parsed.error!.issues.map(issue => issue.path.join('.'))
}

test('a browser step may leave its path out only after the first one, on the page it reuses', () => {
  const chain = (first: object) => ({
    ...{ ...baseReplaySpecFields(ORIGIN), kind: 'browser_chain', assertionsJq },
    steps: [
      {
        id: 'c1',
        role: 'control',
        description: 'Open',
        origin: ORIGIN,
        action: 'navigate',
        ...first,
      },
      {
        ...{ id: 'p1', role: 'probe', description: 'Fill a field', origin: ORIGIN },
        ...{ pathAndQuery: '/wizard', action: 'fill', selector: '#name', value: 'alice' },
      },
      {
        ...{ id: 'p2', role: 'probe', description: 'Click next on the same page', origin: ORIGIN },
        ...{ reusePage: true, action: 'click', selector: '#next' },
      },
    ],
  })
  assert.deepEqual(complaints(browserChainReplaySpecSchema, chain({ pathAndQuery: '/' })), [])
  assert.match(complaints(browserChainReplaySpecSchema, chain({})).join(), /steps\.0/)
})

test('a request step keeps each of the seven token changes as written', () => {
  for (const authMutation of [
    { kind: 'alg_none' },
    { kind: 'strip_signature' },
    { kind: 'expired_replay', skewSeconds: 3600 },
    { kind: 'rs256_to_hs256_jwks', jwksUrl: `${ORIGIN}/.well-known/jwks.json` },
    { kind: 'kid_inject', value: 'key-1' },
    { kind: 'jku_x5u_canary', header: 'jku' },
    { kind: 'claim_swap', claims: { role: 'admin' } },
  ]) {
    const request = { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/me', persona: 'user_a' }
    const step = replayStepSchema.parse({
      ...{ id: 'p1', role: 'probe', description: authMutation.kind },
      request: { ...request, authMutation },
    })
    assert.deepEqual(step.request.authMutation, authMutation)
  }
})

test('a boolean SQL differential may sit in any of seven places of a request', () => {
  for (const paramLocation of ['query', 'json', 'form', 'path', 'header', 'xml', 'graphql_var']) {
    const isRead = ['query', 'path', 'header'].includes(paramLocation)
    const spec = {
      ...baseReplaySpecFields(ORIGIN),
      ...{ kind: 'sql_boolean_diff', targetOrigin: ORIGIN, method: isRead ? 'GET' : 'POST' },
      pathAndQuery: paramLocation === 'path' ? '/items/{{val}}' : '/items',
      ...{ paramName: 'id', paramLocation, assertionsJq },
    }
    assert.deepEqual(complaints(sqlBooleanDiffReplaySpecSchema, spec), [], paramLocation)
  }
})

test('a timed SQL differential waits 1500 to 3000 ms', async () => {
  const waits = (delayMs: number) =>
    complaints(declarativeReplaySpecSchema, {
      ...baseReplaySpecFields(LAB_ORIGIN),
      ...{ kind: 'sql_time_diff', targetOrigin: LAB_ORIGIN, method: 'GET', assertionsJq },
      ...{ pathAndQuery: '/items', paramName: 'id', paramLocation: 'query', delayMs },
    })
  await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => {
    for (const delayMs of [1500, 2000, 3000]) assert.deepEqual(waits(delayMs), [], `${delayMs}`)
    for (const delayMs of [400, 1499, 3001, 5000])
      assert.deepEqual(waits(delayMs), ['delayMs'], `${delayMs}`)
  })
})

test('a token protocol proof has a control and a probe with a token change', () => {
  const request = { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/me' }
  const authMutation = { kind: 'alg_none' }
  const spec = {
    ...{
      ...baseReplaySpecFields(ORIGIN),
      kind: 'auth_protocol_proof',
      protocol: 'jwt',
      assertionsJq,
    },
    steps: [
      { id: 'c1', role: 'control', description: 'Invalid token rejected', request },
      {
        ...{ id: 'p1', role: 'probe', description: 'alg:none accepted' },
        request: { ...request, persona: 'user_a', authMutation },
      },
    ],
  }
  assert.deepEqual(complaints(declarativeReplaySpecSchema, spec), [])
})

test('a cache differential needs a cache buster of its own on each path', () => {
  const spec = (control: string, probe: string) => ({
    ...{ ...baseReplaySpecFields(ORIGIN), kind: 'cache_differential', targetOrigin: ORIGIN },
    ...{ controlPath: `/home${control}`, probePath: `/home${probe}` },
    poisonHeaders: { 'X-Forwarded-Host': 'evil-cache.invalid' },
    assertionsJq,
  })
  const [a, b] = [
    '?_gcb=0123456789abcdef0123456789abcdef',
    '?_gcb=fedcba9876543210fedcba9876543210',
  ]
  assert.deepEqual(complaints(declarativeReplaySpecSchema, spec(a, b)), [])
  assert.deepEqual(complaints(declarativeReplaySpecSchema, spec('', b)), ['controlPath'])
  assert.deepEqual(complaints(declarativeReplaySpecSchema, spec(a, '')), ['probePath'])
  assert.notDeepEqual(complaints(declarativeReplaySpecSchema, spec(a, a)), [], 'not its own')
})
