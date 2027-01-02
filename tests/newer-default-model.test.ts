/** `scripts/newer-default-model.mts` against a small saved list in the shape of OpenRouter's `/models`; no network. */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { test } from 'node:test'
import { whatToDo } from '../scripts/newer-default-model.mts'
import { DEFAULT_PROVIDER } from '../src/domain/provider.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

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

test('a default is dearer when input or output is above its budget price, or cached input above that for input', () => {
  const { inputCostPerMtok: input, outputCostPerMtok: output } = DEFAULT_PROVIDER
  const said = (over: object) => {
    const pricing = { ...BUDGET_PRICING, ...over }
    return whatToDo(list(model(DEFAULT, { pricing }), alias(DEFAULT)), [])
  }
  const line = (what: string) => [`default is dearer: ${DEFAULT} costs ${what} per million tokens`]
  const dearInput = `$100 input (Kovo counts $${input})`
  const dearCached = `$100 cached input (Kovo counts $${input})`
  const dearOutput = `$100 output (Kovo counts $${output})`
  assert.deepEqual(said({ prompt: '0.0001' }), line(dearInput))
  assert.deepEqual(said({ input_cache_read: '0.0001' }), line(dearCached))
  assert.deepEqual(said({ completion: '0.0001' }), line(dearOutput))
  const atSomeHour = { overrides: [{ prompt: '0.0001', completion: '0.0001' }] }
  assert.deepEqual(said(atSomeHour), line(`${dearInput}, ${dearOutput}`))

  // As OpenRouter listed it in December 2026: cached input is above its own budget price, but far below that for input.
  const listed = {
    prompt: '0.00000004',
    completion: '0.0000003',
    input_cache_read: '0.0000000111',
  }
  assert.ok(0.0111 > DEFAULT_PROVIDER.cachedInputCostPerMtok)
  for (const over of [
    listed,
    {},
    { prompt: '0' },
    { completion: '0' },
    { input_cache_read: perToken(input) },
    { input_cache_read: null },
  ])
    assert.deepEqual(said(over), [], JSON.stringify(over))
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
    if (req.url === '/page') return res.end('<html>\n<body>\n')
    if (req.url !== '/models') res.statusCode = 503
    res.end(JSON.stringify(withNewer))
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  t.after(() => {
    server.close()
    server.closeAllConnections()
  })
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const cwd = join(import.meta.dirname, '..')
  const node = (...args: string[]) =>
    spawnAsync(t, process.execPath, args, { cwd, signal: t.signal })
  const run = (...args: string[]) => node('scripts/newer-default-model.mts', ...args)
  const withoutZod = `import { registerHooks } from 'node:module'
    registerHooks({
      resolve(name, context, next) {
        if (name === 'zod') throw new Error('no package\\nzod')
        return next(name, context)
      },
    })`
  const [found, nothing, unread, page, unforeseen] = await Promise.all([
    run('--url', `${base}/models`),
    run('--url', `${base}/models`, '--known', NEWER),
    run('--url', `${base}/down`),
    run('--url', `${base}/page`),
    node(
      '--import',
      `data:text/javascript,${encodeURIComponent(withoutZod)}`,
      'scripts/newer-default-model.mts',
    ),
  ])
  assert.equal(found.status, 1, found.stderr)
  assert.match(found.stdout, /^newer version: [^\n]*\n$/)
  assert.deepEqual([nothing.status, nothing.stdout], [0, 'nothing new\n'])
  assert.deepEqual([unread.status, unread.stdout], [2, ''])
  assert.match(unread.stderr, /returned HTTP 503\n$/)
  assert.deepEqual([page.status, page.stdout], [2, ''])
  assert.match(page.stderr, /^could not check the default model: [^\n]+\n$/)
  assert.deepEqual([unforeseen.status, unforeseen.stdout], [2, ''])
  assert.equal(unforeseen.stderr, 'could not check the default model: Error: no package zod\n')
})
