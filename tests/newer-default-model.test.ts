/** `scripts/newer-default-model.mts` against a small saved list in the shape of OpenRouter's `/models`; no network. */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { test } from 'node:test'
import { whatToDo } from '../scripts/newer-default-model.mts'
import { DEFAULT_PROVIDER } from '../src/domain/provider.ts'

const DEFAULT = DEFAULT_PROVIDER.model
const NEWER = 'deepseek/flash-next'
const ALIAS = '~deepseek/deepseek-flash-latest'

const perToken = (usdPerMtok: number) => (usdPerMtok / 1e6).toFixed(12)
const BUDGET_PRICING = {
  prompt: perToken(DEFAULT_PROVIDER.inputCostPerMtok),
  completion: perToken(DEFAULT_PROVIDER.outputCostPerMtok),
  input_cache_read: perToken(DEFAULT_PROVIDER.cachedInputCostPerMtok),
}
const DAY = Date.UTC(2026, 9, 17) / 1000

const model = (id: string, over: object = {}) => ({
  id,
  created: DAY,
  expiration_date: null,
  alias_target: null,
  pricing: BUDGET_PRICING,
  ...over,
})
const alias = (slug: string) => model(ALIAS, { alias_target: { slug, name: 'Flash' } })
const list = (...data: object[]) => ({ data, links: { next: null }, total_count: data.length })

const newer = model(NEWER, {
  created: Date.UTC(2026, 11, 14) / 1000,
  pricing: {
    ...BUDGET_PRICING,
    overrides: [{ utc_start: 100, utc_end: 400, prompt: '0.0000007', completion: '0.0000028' }],
  },
})
const withNewer = list(newer, model(DEFAULT), alias(NEWER))

test('a newer version is said with its day and its highest price beside the present one', () => {
  const lines = whatToDo(withNewer, [])
  assert.equal(lines.length, 1)
  const cached = DEFAULT_PROVIDER.cachedInputCostPerMtok
  assert.ok(
    lines[0]!.startsWith(
      `newer version: ${NEWER} of 2026-12-14 costs $0.7 input, $${cached} cached input, $2.8 output; ` +
        `${DEFAULT} costs $${DEFAULT_PROVIDER.inputCostPerMtok} input`,
    ),
    lines[0],
  )
})

test('nothing is said for the default itself, a known version or an alias that points to an older one', () => {
  assert.deepEqual(whatToDo(list(model(DEFAULT), alias(DEFAULT)), []), [])
  assert.deepEqual(whatToDo(withNewer, ['another/model', NEWER]), [])
  const older = model(NEWER, { created: DAY - 1 })
  assert.deepEqual(whatToDo(list(model(DEFAULT), older, alias(NEWER)), []), [])
})

test('a default that is announced to go away or is gone is said, also when the newer version is known', () => {
  const ending = list(model(DEFAULT, { expiration_date: '2027-01-28' }), alias(DEFAULT))
  assert.deepEqual(whatToDo(ending, []), [
    `default goes away: ${DEFAULT} is announced to end on 2027-01-28`,
  ])
  const gone = `default is gone: ${DEFAULT} is not in the list any more`
  assert.deepEqual(whatToDo(list(newer, alias(NEWER)), [NEWER]), [gone])
  const both = whatToDo(list(newer, alias(NEWER)), [])
  assert.match(both[0]!, /^newer version: .*; Kovo counts \$/)
  assert.deepEqual(both.slice(1), [gone])
})

test('a default is dearer when any one of its prices is above the budget price, at any hour', () => {
  for (const pricing of [
    { ...BUDGET_PRICING, prompt: '0.0001' },
    { ...BUDGET_PRICING, completion: '0.0001' },
    { ...BUDGET_PRICING, input_cache_read: '0.0001' },
    { ...BUDGET_PRICING, input_cache_read: null },
    { ...BUDGET_PRICING, overrides: [{ completion: '0.0001' }] },
  ]) {
    const lines = whatToDo(list(model(DEFAULT, { pricing }), alias(DEFAULT)), [])
    assert.equal(lines.length, 1, JSON.stringify(pricing))
    assert.match(lines[0]!, /^default is dearer: /)
  }
  const cheaper = { ...BUDGET_PRICING, prompt: '0' }
  assert.deepEqual(whatToDo(list(model(DEFAULT, { pricing: cheaper }), alias(DEFAULT)), []), [])
})

test('a list of another shape throws instead of saying that nothing is new', () => {
  const { expiration_date: _, ...withoutEnd } = model(DEFAULT)
  const good = list(model(DEFAULT), alias(DEFAULT))
  for (const [name, value] of Object.entries({
    'no list': { models: [] },
    'an empty list': list(),
    'a further page': { ...good, links: { next: '/models?page=2' } },
    'no alias of the family': list(model(DEFAULT)),
    'an alias without a target': list(model(DEFAULT), model(ALIAS)),
    'an alias to a model that is not listed': list(model(DEFAULT), alias(NEWER)),
    'no field for the end day': list(withoutEnd, alias(DEFAULT)),
    'a price that is no number': list(
      model(DEFAULT, { pricing: { ...BUDGET_PRICING, prompt: 'free' } }),
      alias(DEFAULT),
    ),
  }))
    assert.throws(() => whatToDo(value, []), { name: 'ZodError' }, name)
})

test('the script ends with 0, 1 or 2 and prints its lines', async t => {
  const server = createServer((req, res) => {
    if (req.url !== '/models') res.statusCode = 503
    res.end(JSON.stringify(withNewer))
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  t.after(() => server.close())
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const script = join(import.meta.dirname, '..', 'scripts', 'newer-default-model.mts')
  const run = (...args: string[]) =>
    new Promise<{ code: unknown; stdout: string; stderr: string }>(done => {
      execFile(process.execPath, [script, ...args], (error, stdout, stderr) =>
        done({ code: error ? error.code : 0, stdout, stderr }),
      )
    })
  const [found, nothing, unread] = await Promise.all([
    run('--url', `${base}/models`),
    run('--url', `${base}/models`, '--known', NEWER),
    run('--url', `${base}/down`),
  ])
  assert.equal(found.code, 1, found.stderr)
  assert.match(found.stdout, /^newer version: [^\n]*\n$/)
  assert.deepEqual([nothing.code, nothing.stdout], [0, 'nothing new\n'])
  assert.deepEqual([unread.code, unread.stdout], [2, ''])
  assert.match(unread.stderr, /returned HTTP 503\n$/)
})
