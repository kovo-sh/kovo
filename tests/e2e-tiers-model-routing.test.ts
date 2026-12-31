/**
 * Which model profile answers for which part of Kovo's work (`roleAffinity`): what is stored, how the pool of a role is
 * ordered, and that a real scan asks the profile of its role.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { providerSettings } from '../src/domain.ts'
import { Execution } from '../src/server/execution.ts'
import {
  listModelProfiles,
  privateModelProfiles,
  resolveProfilePoolForRole,
  saveModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import { orderProfiles } from '../src/server/runtime/llm/provider.ts'
import {
  makeStore,
  setupApprovedRun,
  startHttpFixture,
  startMockLlmServer,
  withEnv,
} from './v4-tier-helpers.ts'

type Settings = Parameters<typeof saveModelProfile>[0]
const ROLES = ['reasoning', 'tactical', 'fast', 'any'] as const
const KEY = 'sk-routing-fixture-12345678'
const PROFILE = {
  endpoint: 'https://openrouter.ai/api/v1',
  model: 'deepseek/v4',
  protocol: 'responses',
  thinkingLevel: 'medium',
  ...{ key: KEY, priority: 100, enabled: true, contextWindow: 128_000, maxTokens: 8192 },
  ...{ inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 },
} as const

/** A store with `profiles`, saved in order. */
async function storeWith(t: TestContext, ...profiles: (Partial<Settings> & { name: string })[]) {
  const { storage } = makeStore(t)
  const saved = []
  for (const one of profiles)
    saved.push(await saveModelProfile({ ...PROFILE, ...one }, storage, { skipConnectionCheck: true }))
  const poolOf = (role: (typeof ROLES)[number]) =>
    resolveProfilePoolForRole(role, storage).map(profile => profile.name)
  return { storage, saved, poolOf }
}

test('a profile names one of four roles, and any when it names none', () => {
  const settings = { ...PROFILE, name: 'P' }
  for (const roleAffinity of ROLES)
    assert.equal(providerSettings.parse({ ...settings, roleAffinity }).roleAffinity, roleAffinity)
  assert.equal(providerSettings.parse(settings).roleAffinity, 'any')
  assert.equal(
    providerSettings.safeParse({ ...settings, roleAffinity: 'supergenius' }).success,
    false,
  )
})

test('the role is stored and listed, and the public list holds no key', async t => {
  const { storage, saved } = await storeWith(t, { name: 'One', roleAffinity: 'tactical' })
  const row = storage.client
    .prepare('SELECT role_affinity AS role FROM model_profiles WHERE id = ?')
    .get(saved[0]!.id)
  assert.equal(row?.['role'], 'tactical')
  assert.equal(listModelProfiles(storage)[0]?.roleAffinity, 'tactical')
  assert.equal(privateModelProfiles(storage)[0]?.roleAffinity, 'tactical')
  assert.ok(!JSON.stringify(listModelProfiles(storage)).includes(KEY))
})

test('a single profile answers for every role', async t => {
  const { poolOf } = await storeWith(t, { name: 'Single' })
  for (const role of ROLES) assert.deepEqual(poolOf(role), ['Single'], role)
})

test('each role gets its own profile', async t => {
  const own = ROLES.slice(0, 3).map(role => ({ name: `own-${role}`, roleAffinity: role }))
  const { poolOf } = await storeWith(t, ...own)
  for (const { name, roleAffinity } of own) assert.deepEqual(poolOf(roleAffinity), [name])
})

test('profiles of the role come first by priority, then those for any role, never those of another', async t => {
  const { poolOf } = await storeWith(
    t,
    { name: 'R-Low', priority: 50, roleAffinity: 'reasoning' },
    { name: 'R-High', priority: 200, roleAffinity: 'reasoning' },
    { name: 'Any', priority: 300, roleAffinity: 'any' },
    { name: 'Fast', priority: 400, roleAffinity: 'fast' },
  )
  assert.deepEqual(poolOf('reasoning'), ['R-High', 'R-Low', 'Any'])
})

test('a disabled profile and one that is cooling down are not asked', async t => {
  const { storage, saved } = await storeWith(
    t,
    { name: 'Disabled', priority: 300, enabled: false, roleAffinity: 'fast' },
    { name: 'Cooling', priority: 250, roleAffinity: 'fast' },
    { name: 'Healthy', priority: 100, roleAffinity: 'fast' },
  )
  storage.client
    .prepare("UPDATE model_profiles SET health_state = 'open', cooldown_until = ? WHERE id = ?")
    .run(Date.now() + 3_600_000, saved[1]!.id)
  const pool = resolveProfilePoolForRole('fast', storage)
  assert.ok(!pool.some(profile => profile.name === 'Disabled'))
  assert.deepEqual(orderProfiles(pool, 'fast').map(profile => profile.name), ['Healthy'])
})

test('a real scan asks the tactical profile, and neither the reasoning nor the fast one', async t => {
  const asked = Promise.withResolvers<void>()
  const model = (onCall: () => void) =>
    startMockLlmServer(t, () => {
      onCall()
      return { type: 'text', text: 'done' }
    })
  const [tactical, reasoning, fast] = await Promise.all([
    model(() => asked.resolve()),
    model(() => undefined),
    model(() => undefined),
  ])
  const { origin } = await startHttpFixture(t, (_req, _body, res) => {
    res.statusCode = 404
    res.end('not found')
  })
  const { storage } = await storeWith(
    t,
    { name: 'R', endpoint: reasoning.endpoint, priority: 300, roleAffinity: 'reasoning' },
    { name: 'F', endpoint: fast.endpoint, priority: 200, roleAffinity: 'fast' },
    { name: 'T', endpoint: tactical.endpoint, priority: 100, roleAffinity: 'tactical' },
  )
  const { runId } = await setupApprovedRun(storage, { seeds: [origin] })
  // A scan that ends without a question to the model ends the wait as well.
  storage.onRunEvent(runId, ({ kind }) => {
    if (kind === 'report.partial') asked.resolve()
  })
  const engine = new Execution(storage)
  await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' }, async () => {
    engine.start()
    engine.wake()
    await asked.promise
    await engine.stop()
  })
  assert.ok(tactical.calls.length >= 1)
  assert.deepEqual([reasoning.calls.length, fast.calls.length], [0, 0])
})
