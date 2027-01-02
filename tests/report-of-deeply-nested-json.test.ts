/**
 * The app under test chooses how deep its JSON is nested. A report reads an answer of many thousand levels as it reads one of
 * three: it finds the same value, hides the same value, and its work grows with the length of the text only.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { prettyBody } from '../src/components/run/format.ts'
import { answerChangeOf } from '../src/server/app/export/reproduction/answer-clue.ts'
import type { RecordedRequest } from '../src/server/app/export/reproduction/recorded-requests.ts'
import { redactorOf } from '../src/server/app/export/reproduction/shown-text.ts'
import { reportsRpc } from '../src/server/app/rpc/reports.ts'
import { runsRpc } from '../src/server/app/rpc/runs.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  type JsonLeafScrub,
  redactJsonTree,
  scrubSensitiveSubtree,
  secretJsonScrub,
} from '../src/server/core/redact/redact-heuristic.ts'
import { zdrJsonScrub } from '../src/server/core/redact/redact-pii.ts'
import { isSensitiveCredentialKey, type RedactionPolicy } from '../src/server/redact.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { everyWayOut, repeatableRun, SESSION } from './helpers/repeatable-finding-run.mjs'
import { withEnv } from './helpers/with-env.ts'

const inArrays = (levels: number, text: string): string =>
  '['.repeat(levels) + text + ']'.repeat(levels)
const inObjects = (levels: number, text: string): string =>
  '{"a":'.repeat(levels) + text + '}'.repeat(levels)
/** One value on every level: the names of all of them are longer than the text by its depth. */
const beside = (levels: number, text: string): string =>
  '[1,'.repeat(levels) + text + ']'.repeat(levels)

const policyOf = (zdr: boolean): RedactionPolicy => ({
  zdr,
  secrets: [{ value: SESSION, placeholder: '[persona:writer:secret]' }],
})

const request = (body: string): RecordedRequest => ({
  ...{ id: 'x', account: null, method: 'POST', origin: 'http://127.0.0.1', pathAndQuery: '/' },
  ...{ pathname: '/', headers: { 'content-type': 'application/json' }, body, sent: [] },
  ...{ status: 200, location: null, mediaType: '', answer: null, answerSha: '' },
  ...{ startedAt: 0, endedAt: 0, forkId: null, isControl: false },
  productionOrigin: null,
})

/** What an app says before and after a change, and what the change sends, each below `levels` levels. */
async function everyTextOf(
  t: { after(done: () => void): void },
  nest: (text: string) => string,
  { before, after, sent }: Readonly<Record<'before' | 'after' | 'sent', string>>,
): Promise<{ steps: string; ways: Readonly<Record<string, string>>; shownAnswer: string }> {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  let isChanged = false
  const { origin } = await listenDisposable(t, (req, res) => {
    req.resume()
    isChanged ||= req.method === 'POST'
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(req.method === 'POST' ? '{}' : nest(isChanged ? after : before))
  })
  const grant: Grant = {
    ...{ origin, tier: 2, allowLocalLab: true, personas: new Map() },
    ...{ canRead: (o: string) => o === origin, audit: () => undefined },
  }
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const s = await repeatableRun(t, origin)
  const send = async (method: 'GET' | 'POST', body?: string): Promise<string> =>
    s.record(
      await broker.executeHttp(
        {
          ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
          ...{ origin, method, pathAndQuery: '/page', followRedirects: false },
          ...(body === undefined
            ? { headers: {} }
            : { headers: { 'content-type': 'application/json' }, body }),
        },
        grant,
        AbortSignal.timeout(30_000),
      ),
    )
  const ids = [await send('GET'), await send('POST', sent), await send('GET')]
  const { id } = s.confirm(ids)
  const report = { runId: s.run.id, reportId: s.store.writeReport(s.store.run(s.run.id), false) }
  const shown = runsRpc.readExchange(s.context, { runId: s.run.id, exchangeId: ids[2]! })
  assert.equal(shown.sealedBody.kind, 'complete')
  return {
    steps: JSON.stringify(s.reproductionOf(id)).replaceAll(origin, 'ORIGIN'),
    ways: {
      ...(await everyWayOut(t, s, [id])),
      'downloaded report': reportsRpc.downloadReportMarkdown(s.context, report).content,
    },
    shownAnswer: prettyBody(
      shown.sealedBody.kind === 'complete' ? shown.sealedBody.text : '',
      shown.mediaType,
    ),
  }
}

const HIDDEN_VALUE = 'the app calls this one a secret'

for (const [name, nest] of Object.entries({ inArrays, inObjects, beside }))
  test(`an answer of 20,000 levels, ${name}: the same steps as for three levels`, async t => {
    const said = {
      before: '{"credentials":{"x":"none"}}',
      after: JSON.stringify({ credentials: { x: HIDDEN_VALUE } }),
      sent: '{"a":"b"}',
    }
    const deep = await everyTextOf(t, text => nest(20_000, text), said)
    const shallow = await everyTextOf(t, text => nest(3, text), said)
    assert.match(shallow.steps, /Look for a value that this report hides in the answer/)
    assert.equal(deep.steps, shallow.steps)
    for (const [way, text] of Object.entries(deep.ways))
      assert.ok(!text.includes(HIDDEN_VALUE), way)
    assert.ok(deep.shownAnswer.includes(HIDDEN_VALUE), 'the dashboard shows the recorded answer')
  })

test('a request of 20,000 levels: the command sends it whole, without its secret', async t => {
  const sent = inArrays(20_000, JSON.stringify({ credentials: { x: HIDDEN_VALUE }, page: 2 }))
  const { steps, ways } = await everyTextOf(t, text => text, { before: '1', after: '1', sent })
  const shown = inArrays(20_000, '{"credentials":{"x":"[redacted]"},"page":2}')
  const read = JSON.parse(steps) as { kind: string; steps: { command: string }[] }
  assert.equal(read.kind, 'steps')
  assert.ok(read.steps[1]!.command.includes(shown))
  for (const way of ['report.md', 'findings.json', 'kovo_get_finding']) {
    const text = ways[way]!
    assert.ok(text.includes('['.repeat(20_000)), way)
    assert.ok(!text.includes(HIDDEN_VALUE), way)
  }
})

/** How many characters `run` hands to patterns that replace or split. It does not depend on the machine. */
function charactersRead(run: () => void): number {
  const { [Symbol.replace]: replace, [Symbol.split]: split } = RegExp.prototype
  let read = 0
  RegExp.prototype[Symbol.replace] = function (this: RegExp, text: string, by: never): string {
    read += text.length
    return replace.call(this, text, by)
  }
  RegExp.prototype[Symbol.split] = function (this: RegExp, text: string, limit): string[] {
    read += text.length
    return split.call(this, text, limit)
  }
  try {
    run()
  } finally {
    Object.assign(RegExp.prototype, { [Symbol.replace]: replace, [Symbol.split]: split })
  }
  return read
}

test('a value on every level: twice the levels is twice the work', async t => {
  const workFor = async (levels: number): Promise<number> => {
    const s = await repeatableRun(t)
    const text = (last: string): string => beside(levels, `{"credentials":"${last}"}`)
    const { id } = s.confirm([
      s.send('GET /page', { answer: text('none') }),
      s.send('POST /change', { json: JSON.parse(text('sent')) }),
      s.send('GET /page', { answer: text('changed') }),
    ])
    return charactersRead(() => assert.equal(s.reproductionOf(id).kind, 'steps')) / levels
  }
  const [short, long] = [await workFor(500), await workFor(1_000)]
  assert.ok(long <= short * 1.1, `${short} and then ${long} characters read for each level`)
})

test('a tree of 50,000 levels is redacted to its last level', () => {
  for (const nest of [inArrays, inObjects, beside]) {
    const at = (text: string): unknown => JSON.parse(nest(50_000, text))
    const last = (tree: unknown): unknown => {
      let at = tree
      while (at !== null && typeof at === 'object') at = Object.values(at).at(-1)
      return at
    }
    const scrub = secretJsonScrub(policyOf(false).secrets, true)
    assert.equal(last(redactJsonTree(at(`"${SESSION}"`), scrub)), '[persona:writer:secret]')
    assert.equal(last(redactJsonTree(at('{"password":{"a":[7]}}'), scrub)), '[redacted]')
    assert.equal(last(scrubSensitiveSubtree(at('7'), scrub.text)), '[redacted]')
    const shown = redactorOf(policyOf(false)).body(request(nest(50_000, '{"password":"abc"}')))
    assert.equal(shown, nest(50_000, '{"password":"[redacted]"}'))
  }
})

test('a tree that holds itself has no end, and is refused', () => {
  const tree: Record<string, unknown> = { a: [] }
  ;(tree.a as unknown[]).push(tree)
  for (const redact of [
    () => redactJsonTree(tree, secretJsonScrub([], true)),
    () => scrubSensitiveSubtree(tree, key => key),
  ])
    assert.throws(redact, TypeError)
  const twice = { b: 1 }
  assert.deepEqual(redactJsonTree([twice, twice], secretJsonScrub([], true)), [twice, twice])
})

// --- Ordinary JSON: what the walks gave when they called themselves for every level ------------------

function redactLevelByLevel(value: unknown, scrub: JsonLeafScrub, isSecret = false): unknown {
  if (Array.isArray(value)) return value.map(item => redactLevelByLevel(item, scrub, isSecret))
  if (value !== null && typeof value === 'object')
    return Object.fromEntries(
      Object.entries(value).flatMap(([key, item]) => {
        if (isSecret) return [[scrub.text(key), redactLevelByLevel(item, scrub, true)]]
        const action = scrub.subtree ? scrub.subtree(key, item) : 'walk'
        if (action === 'drop') return []
        const shown = (): unknown => {
          if (isSensitiveCredentialKey(key)) return redactLevelByLevel(item, scrub, true)
          if (action !== 'walk') return action.value
          if (!scrub.piiKey?.test(key)) return redactLevelByLevel(item, scrub)
          return typeof item === 'string' || typeof item === 'number'
            ? '[pii:redacted]'
            : redactLevelByLevel(item, scrub, true)
        }
        return [[scrub.text(key), shown()]]
      }),
    )
  if (isSecret) return typeof value === 'string' || typeof value === 'number' ? '[redacted]' : value
  if (typeof value === 'string') return scrub.text(value)
  if (typeof value !== 'number' && typeof value !== 'boolean') return value
  const shown = scrub.literal(String(value))
  return shown === String(value) ? value : shown
}

type Shown = ReturnType<typeof redactorOf>

function bodyLevelByLevel(value: unknown, path: readonly string[], redactor: Shown): unknown {
  if (Array.isArray(value))
    return value.map((item, i) => bodyLevelByLevel(item, [...path, String(i)], redactor))
  if (value !== null && typeof value === 'object')
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [
        redactor.text(key),
        bodyLevelByLevel(item, [...path, key], redactor),
      ]),
    )
  const text = String(value)
  const shown: string = redactor.value({ place: 'json', name: path.join('.'), value: text })
  return shown === text ? value : shown
}

function leavesLevelByLevel(value: unknown, path = ''): [name: string, value: string][] {
  if (value === null || typeof value !== 'object') return [[path, String(value)]]
  return Object.entries(value).flatMap(([key, item]) =>
    leavesLevelByLevel(item, path === '' ? key : `${path}.${key}`),
  )
}

test('ordinary JSON comes out byte for byte as from walks that call themselves', () => {
  let seed = 7
  const below = (n: number): number => {
    seed = (seed * 48_271) % 2_147_483_647
    return seed % n
  }
  const pick = <T>(from: readonly T[]): T => from[below(from.length)]!
  const plainKeys = ['id', 'name', 'items', 'a.b', '', '0', '7', '__proto__', 'toJSON', 'é"\n']
  const hiddenKeys = ['password', 'api_key', 'credentials', 'user[pin]', 'email', 'ssn', SESSION]
  const leaves = [
    ...[null, true, false, 0, -1.5e300, 4111111111111111, '', '\ud800', "it's", 'a%20b%2540c'],
    ...[SESSION, `x ${SESSION}`, 'alice@mail.example', 'Bearer abcdefgh.12345', '[redacted]'],
    ...['http://h.example/?token=abc&x=1', 'word', 'another word'],
  ]
  const tree = (levels: number): unknown => {
    const kind = levels === 0 ? 0 : below(10)
    if (kind < 3) return pick(leaves)
    if (kind < 6) return Array.from({ length: below(4) }, () => tree(levels - 1))
    return Object.fromEntries(
      Array.from({ length: below(5) }, () => [
        pick(below(4) === 0 ? hiddenKeys : plainKeys),
        tree(levels - 1),
      ]),
    )
  }
  const count = { trees: 0, bodies: 0, answers: 0 }
  for (let round = 0; round < 5_000; round += 1) {
    const value = tree(6)
    const text = JSON.stringify(value)
    const policy = policyOf(below(2) === 0)
    const scrubs: JsonLeafScrub[] = [
      secretJsonScrub(policy.secrets, true),
      zdrJsonScrub({ secrets: policy.secrets }),
      {
        ...secretJsonScrub(policy.secrets, false),
        subtree: (key, item) => (key === 'id' ? 'drop' : key === 'name' ? { value: item } : 'walk'),
      },
    ]
    for (const scrub of scrubs) {
      const now = JSON.stringify(redactJsonTree(value, scrub))
      assert.equal(now, JSON.stringify(redactLevelByLevel(value, scrub)))
      if (now !== text) count.trees += 1
    }
    const redactor = redactorOf(policy)
    const body = JSON.stringify(bodyLevelByLevel(JSON.parse(text), [], redactor))
    assert.equal(redactor.body(request(text)), redactor.text(body))
    if (body !== text) count.bodies += 1
    const change = answerChangeOf(text, '"what it said before"', [])
    const values = Map.groupBy(leavesLevelByLevel(value), ([, shown]) => shown)
    values.delete('')
    assert.equal(change.kind === 'one', values.size === 1)
    if (change.kind !== 'one') continue
    const places = values.get(change.value.value)!.map(([name]) => name)
    const { value: said } = change.value
    assert.equal(redactor.answer(change.value), redactor.answer({ value: said, places }))
    count.answers += 1
  }
  for (const [what, hidden] of Object.entries(count)) assert.ok(hidden > 500, `${what}: ${hidden}`)
})
