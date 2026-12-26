/**
 * @kernel
 * The ONE shared write-held predicate (`src/server/kernel/support/write-held.ts`), judged on sealed transcripts: which
 * later exchanges must still show the credited value, which reads are unreadable, and which writes end the window.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { transcriptWriteHeld } from '../src/server/kernel/support/write-held.ts'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
const DOC = '/api/docs/d42'
const JSON_HDR = { 'content-type': 'application/json' }
const read = (who: string | null, status: number, title: string, over: Partial<Raw> = {}): Raw => ({
  method: 'GET',
  pathAndQuery: DOC,
  requestHeaders: { accept: 'application/json', ...(who === null ? {} : { cookie: `sid=${who}` }) },
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify({ id: 'd42', title }),
  ...over,
})
const write = (who: string | null, title: string, over: Partial<Raw> = {}): Raw =>
  read(who, 200, title, { method: 'PATCH', requestBody: JSON.stringify({ title }), ...over })
const [OLD, NEW] = ['old', 'new-value']

/** before, probe, readback, then `later`; `stamps` overrides an exchange's host order by index. */
function held(
  later: readonly Raw[],
  opts: {
    readonly stamps?: Readonly<Record<number, readonly [number, number]>>
    readonly controls?: readonly number[]
    readonly round?: readonly [Raw, Raw, Raw]
  } = {},
): boolean {
  const round = opts.round ?? [
    read('owner', 200, OLD),
    write('prober', NEW),
    read('owner', 200, NEW),
  ]
  const facts = buildEvidenceFactGraph({
    exchanges: [...round, ...later].map((r, i) => {
      const [sentOrder, doneOrder] = opts.stamps?.[i] ?? [10 * i + 1, 10 * i + 5]
      const base = { origin: 'https://app-a.example.test', ...r }
      return { ...base, exchangeId: `x${i}`, seq: i + 1, sentOrder, doneOrder }
    }),
  }).exchanges
  const at = (i: number) => facts.find(f => f.exchangeId.startsWith(`x${i}`))!
  return transcriptWriteHeld({
    exchanges: facts,
    before: at(0),
    probe: at(1),
    readback: at(2),
    targetId: 'd42',
    controls: (opts.controls ?? []).map(at),
    stillShown: f => (f.responseBody ?? '').includes(NEW),
  })
}
const REVERTED = read('owner', 200, OLD)

describe('every later owner read of the target must show the value', () => {
  test('no later read, or only reads that show it, hold', () => {
    assert.equal(held([]), true)
    assert.equal(held([read('owner', 200, NEW), read('owner', 200, NEW)]), true)
  })
  test('one read that does not show it, at any position, does not', () => {
    assert.equal(held([REVERTED]), false)
    assert.equal(held([read('owner', 200, NEW), REVERTED, read('owner', 200, NEW)]), false)
  })
  test('a read concurrent with the readback counts as later', () => {
    assert.equal(held([REVERTED], { stamps: { 3: [22, 30] } }), false)
  })
  test('a denied, gone, failed, partial or cut read never shows it', () => {
    for (const status of [207, 302, 403, 404, 429, 500])
      assert.equal(held([read('owner', status, NEW)]), false, String(status))
    const body = Buffer.from(JSON.stringify({ title: NEW })).toString('base64')
    const { responseBody: _text, ...cut } = read('owner', 200, NEW)
    assert.equal(held([{ ...cut, responseBinary: { bodyBase64: body, truncated: true } }]), false)
  })
  test('another object, another principal, or an anonymous denial is no owner read', () => {
    assert.equal(held([read('owner', 200, OLD, { pathAndQuery: '/api/docs/d43' })]), true)
    assert.equal(held([read('outsider', 200, OLD)]), true)
    assert.equal(held([read(null, 401, OLD)]), true)
  })
  test('an anonymous served read is undecidable, so it must show the value', () => {
    assert.equal(held([read(null, 200, OLD)]), false)
  })
})

describe('a recorded later write to the target ends the window', () => {
  const edit = write('owner', OLD)
  test('a read after an accepted write by another request says nothing about the credited one', () => {
    assert.equal(held([edit, REVERTED]), true)
    assert.equal(held([write('outsider', 'theirs'), REVERTED]), true)
    const { requestBody: _body, ...bodiless } = write('owner', OLD)
    const removed = { ...bodiless, method: 'DELETE', status: 204, responseBody: '' }
    assert.equal(held([removed, read('owner', 404, OLD)]), true)
  })
  test('a read before or concurrent with that write still counts', () => {
    assert.equal(held([REVERTED, edit]), false)
    assert.equal(held([edit, REVERTED], { stamps: { 4: [33, 50] } }), false)
  })
  test('a refused, queued or misdirected write ends nothing', () => {
    for (const status of [202, 403, 409, 500])
      assert.equal(held([{ ...edit, status }, REVERTED]), false, String(status))
    for (const pathAndQuery of ['/api/docs/d43', `${DOC}/comments`])
      assert.equal(held([{ ...edit, pathAndQuery }, REVERTED]), false, pathAndQuery)
  })
  test('a replay of the probe itself, or a control arm claimed inert, never explains the absence', () => {
    assert.equal(held([write('owner', NEW), REVERTED]), false)
    assert.equal(held([write(null, 'anon'), REVERTED], { controls: [3] }), false)
  })
  test('a GraphQL write ends the window only when it names the object', () => {
    const gql = (who: string, query: string, id: string, title: string): Raw =>
      read(who, 200, title, {
        method: 'POST',
        pathAndQuery: '/graphql',
        requestHeaders: { ...JSON_HDR, cookie: `sid=${who}` },
        requestBody: JSON.stringify({ query, variables: { id } }),
        responseBody: JSON.stringify({ data: { doc: { title } } }),
      })
    const get = 'query Doc($id: ID!) { doc(id: $id) { title } }'
    const set = 'mutation Set($id: ID!) { doc: setTitle(id: $id) { title } }'
    const own = (title: string) => gql('owner', get, 'd42', title)
    const round = [own(OLD), gql('prober', set, 'd42', NEW), own(NEW)] as const
    const reset = 'mutation Reset($id: ID!) { doc: resetTitle(id: $id) { title } }'
    assert.equal(held([own(OLD)], { round }), false)
    assert.equal(held([gql('owner', reset, 'd42', OLD), own(OLD)], { round }), true)
    assert.equal(held([gql('owner', reset, 'd43', OLD), own(OLD)], { round }), false)
  })
})

test('every write-credit site routes through the one predicate', () => {
  const root = join(import.meta.dirname, '../src/server/kernel')
  for (const file of [
    'authz/authz-effect-witness.ts',
    'oracles/intra-tenant-rbac-settlement.ts',
    'oracles/tenancy-canary-settlement.ts',
    'oracles/tenancy-secondary-fk-settlement.ts',
  ])
    assert.match(readFileSync(join(root, file), 'utf8'), /\b(?:writeHeld|transcriptWriteHeld)\(\{/)
})
