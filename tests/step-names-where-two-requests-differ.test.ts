/**
 * A step says where its request differs from an earlier one. One value is named in full. Of several in one body it names the
 * innermost object or list around them, once, so the sentence and the work for it grow no faster than the two requests.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { jsonLeavesOf } from '../src/server/app/export/reproduction/answer-clue.ts'
import { scriptOf } from '../src/server/app/export/reproduction/finding-reproduction.ts'
import type {
  RecordedRequest,
  SentValue,
} from '../src/server/app/export/reproduction/recorded-requests.ts'
import { requestStepsOf } from '../src/server/app/export/reproduction/request-steps.ts'
import { redactorOf } from '../src/server/app/export/reproduction/shown-text.ts'
import type { JsonPlace } from '../src/server/core/json/json-walk.ts'

const clean = redactorOf({ zdr: false, secrets: [] })

function request(body: string, sent: readonly SentValue[], query = ''): RecordedRequest {
  return {
    ...{ id: 'x', account: 'writer', method: 'POST', origin: 'http://127.0.0.1:4310' },
    ...{ pathAndQuery: `/orders${query}`, pathname: '/orders', headers: {}, body, sent },
    ...{ status: 200, location: null, mediaType: 'application/json', answer: '{}' },
    ...{ answerSha: 'sha', startedAt: 0, endedAt: 1, forkId: null, isControl: false },
    productionOrigin: null,
  }
}

const json = (body: string): RecordedRequest =>
  request(
    body,
    jsonLeavesOf(JSON.parse(body)).map(({ place, value }) => ({
      ...{ place: 'json', name: place, value },
    })),
  )

function form(fields: Readonly<Record<string, string>>, query = {}): RecordedRequest {
  const sentIn = (place: 'form' | 'query', values: object): SentValue[] =>
    Object.entries(values).map(([name, value]) => ({ place, name, value: String(value) }))
  return request(
    new URLSearchParams(fields).toString(),
    [...sentIn('query', query), ...sentIn('form', fields)],
    `?${new URLSearchParams(query)}`,
  )
}

const stepsOf = (requests: readonly RecordedRequest[]) =>
  requestStepsOf(requests, { storesContent: false, computes: false }, clean)

/** What the step of `after` says of its difference from `before`. */
function differenceOf(before: RecordedRequest, after: RecordedRequest): string {
  const steps = stepsOf([before, after])
  assert.equal(steps.length, 2, 'two different requests stay two steps')
  assert.ok(steps[1]!.command?.includes("--data-raw '"), 'the step has its own command')
  const start = 'As `writer`, send `POST /orders`. It is the request of step 1 with '
  const { text } = steps[1]!
  assert.ok(text.startsWith(start), text.slice(0, 200))
  return text.slice(start.length)
}
const betweenJson = (before: unknown, after: unknown): string =>
  differenceOf(json(JSON.stringify(before)), json(JSON.stringify(after)))

/** One value on every level. */
const beside = (levels: number, value: string): string =>
  `[${value},`.repeat(levels) + value + ']'.repeat(levels)

test('two bodies of 40,000 levels that differ on every level: one short sentence, both commands whole', () => {
  const [before, after] = [beside(40_000, '1'), beside(40_000, '2')]
  assert.equal(differenceOf(json(before), json(after)), 'another body.')
  const steps = stepsOf([json(before), json(after)])
  assert.ok(steps[0]!.command!.includes(before) && steps[1]!.command!.includes(after))
  const script = scriptOf(steps)
  assert.ok(script.includes(before) && script.includes(after))
})

test('two flat bodies with 10,000 differing fields: another body, as JSON and as a form', () => {
  const fields = (value: string): Record<string, string> =>
    Object.fromEntries(Array.from({ length: 10_000 }, (_, i) => [`f${i}`, `${value}${i}`]))
  assert.equal(betweenJson(fields('a'), fields('b')), 'another body.')
  assert.equal(differenceOf(form(fields('a')), form(fields('b'))), 'another body.')
})

test('one differing field is named in full, however deep it stands', () => {
  const items = (b: number) => ({ items: [{ a: 1, b }], page: 1 })
  assert.equal(betweenJson(items(2), items(3)), '`3` instead of `2` in `items.0.b`.')
  assert.equal(betweenJson({ a: 1 }, { a: 1, b: { c: 2 } }), '`b.c` added, with `2`.')
  assert.equal(betweenJson({ a: 1, b: { c: 2 } }, { a: 1 }), 'no `b.c`.')
  const deep = (value: string): RecordedRequest =>
    json('['.repeat(40_000) + value + ']'.repeat(40_000))
  const name = Array(40_000).fill('0').join('.')
  assert.equal(differenceOf(deep('1'), deep('2')), `\`2\` instead of \`1\` in \`${name}\`.`)
})

test('two differing fields: the innermost object or list around both is named once', () => {
  const order = (x: number, y: number) => ({ id: 7, order: { from: { x }, to: [{ y }], z: 1 } })
  assert.equal(betweenJson(order(1, 1), order(2, 2)), 'other contents in `order`.')
  assert.equal(
    betweenJson({ a: { x: 1 }, b: { y: 1 } }, { a: { x: 2 }, b: { y: 2 } }),
    'another body.',
  )
  const items = (a: number, b: number) => ({ items: [{ id: 1 }, { a, b }] })
  assert.equal(betweenJson(items(1, 1), items(2, 2)), 'other contents in `items.1`.')
  // The order in which the values stand does not matter, nor which of the two requests has them.
  const mixed = [{ q: { deep: { a: 1, b: 1 }, c: 1 } }, { q: { c: 2, deep: { b: 2 } } }]
  assert.equal(betweenJson(mixed[0], mixed[1]), 'other contents in `q`.')
  assert.equal(betweenJson(mixed[1], mixed[0]), 'other contents in `q`.')
  assert.equal(betweenJson({ q: 5, z: 1 }, { q: { a: 1 }, z: 1 }), 'other contents in `q`.')
})

test('a value of the address is still named beside another body', () => {
  const [before, after] = [
    form({ a: '1', b: '1' }, { page: 1 }),
    form({ a: '2', b: '2' }, { page: 2 }),
  ]
  assert.equal(differenceOf(before, after), '`2` instead of `1` in `page`, and with another body.')
})

test('what is hidden stays hidden, in the names of the places too', () => {
  const key = `ghp_${'A1b2C3d4E5'.repeat(4)}`
  const hidden = betweenJson({ in: { [key]: { a: 1, b: 1 } } }, { in: { [key]: { a: 2, b: 2 } } })
  assert.equal(hidden, 'other contents in `in.[redacted]`.')
  const one = (password: string) => ({ user: { password, name: 'n' } })
  assert.equal(
    betweenJson(one('q7Yb2kLm90'), one('z4Xc8nRt31')),
    'another value in `user.password`.',
  )
})

test('a value on every level: twice the levels is twice the steps up from place to place', () => {
  const readsFor = (levels: number): number => {
    let reads = 0
    const counted = new Set<JsonPlace>()
    const requests = ['1', '2'].map(value => json(beside(levels, value)))
    for (const { name } of requests.flatMap(r => r.sent)) {
      let at = typeof name === 'string' ? null : name
      while (at !== null && !counted.has(at)) {
        const { around } = at
        counted.add(at)
        Object.defineProperty(at, 'around', { get: () => ((reads += 1), around) })
        at = around
      }
    }
    stepsOf(requests)
    return reads / levels
  }
  const [short, long] = [readsFor(500), readsFor(1_000)]
  assert.ok(long <= short * 1.1, `${short} and then ${long} for each level`)
})

test('a request to the gateway of a lab names the address of production beside the command that asks the lab', () => {
  const path = '/v1/projects/app-a/databases/(default)/documents/users/ada'
  const read: RecordedRequest = {
    ...{ ...request('', []), method: 'GET', pathAndQuery: path, pathname: path, body: null },
    ...{ origin: 'http://app-a-firestore:8080', productionOrigin: 'https://data.example.test' },
  }
  const [step] = stepsOf([read])
  assert.ok(
    step?.text.includes(`to \`https://data.example.test${path}\`; the command asks the lab.`),
  )
  assert.match(step?.command ?? '', /http:\/\/app-a-firestore:8080\/v1/)
  assert.ok(!step?.command?.includes('data.example.test'))
  assert.doesNotMatch(stepsOf([{ ...read, productionOrigin: null }])[0]!.text, /production/)
})

test("a command for a lab's secure address says once where it leads and which port to publish", () => {
  const at = (origin: string, body: string): RecordedRequest => ({ ...json(body), origin })
  const secure = 'http://web.shop-0123abcd.localhost:3000'
  const [first, second, other] = stepsOf([
    at(secure, '1'),
    at(secure, '2'),
    at('http://api.shop-0123abcd.localhost', '1'),
  ])
  assert.ok(
    first!.text.endsWith(
      ` The address \`${secure}\` leads to your own computer, with \`curl\` always. So do this on the computer that ` +
        'runs the lab, and publish port 3000 there first: `127.0.0.1:3000:3000` under `ports` of that service in the lab file.',
    ),
    first!.text,
  )
  assert.doesNotMatch(second!.text, /your own computer/)
  assert.match(other!.text, /`127\.0\.0\.1:80:80`/)
  for (const origin of ['http://shop-0123abcd-web:3000', 'http://app.localhost:3000'])
    assert.doesNotMatch(stepsOf([at(origin, '1')])[0]!.text, /your own computer/)
})
