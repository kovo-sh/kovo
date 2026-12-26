/**
 * L1-06: a `2xx` JSON body past the host parse ceiling is the host's limit, never the target's answer. It decodes as
 * `host_ceiling` on every single-document JSON transport and folds `ambiguous`: no credit, no denial, every veto stands.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { tmpdir } from 'node:os'
import { describe, test } from 'node:test'
import { createRepoContext } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/no-silent-truncation-or-clip.mts'
import {
  decodeProtocolResponse,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'
import {
  authDenialOf,
  foldOutcome,
  outcomeHttpStatus,
  outcomeIsAblationDenial,
  outcomeIsClientRejection,
  outcomeIsOk,
  outcomeIsRefusalControl,
} from '../src/server/protocol/wire-outcome.ts'
import { MAX_JSON_PARSE_CHARS } from '../src/server/protocol/wire-payload.ts'

const headers = { 'content-type': 'application/json' }
const pad = 'n'.repeat(MAX_JSON_PARSE_CHARS)
const post = (path: string, body: unknown): ProtocolRequestInput => ({
  method: 'POST',
  path,
  headers,
  body: JSON.stringify(body),
})
const CASES: readonly (readonly [string, ProtocolRequestInput, (notes: string) => unknown])[] = [
  ['rest', { method: 'GET', path: '/api/items/1' }, notes => ({ id: 'item_1', notes })],
  [
    'graphql',
    post('/graphql', { query: 'query { item(id: "1") { id notes } }' }),
    notes => ({ data: { item: { id: '1', notes } } }),
  ],
  [
    'trpc',
    { method: 'GET', path: '/api/trpc/item.get?input=%7B%22id%22%3A%221%22%7D' },
    notes => ({ result: { data: { id: '1', notes } } }),
  ],
  [
    'jsonrpc',
    post('/rpc', { jsonrpc: '2.0', id: 1, method: 'item.get', params: { id: '1' } }),
    notes => ({ jsonrpc: '2.0', id: 1, result: { id: '1', notes } }),
  ],
]
const foldOf = (req: ProtocolRequestInput, status: number, responseBody: string) =>
  foldOutcome({
    status,
    method: req.method ?? 'GET',
    pathAndQuery: req.path,
    requestHeaders: req.headers,
    requestBody: typeof req.body === 'string' ? req.body : null,
    responseHeaders: headers,
    responseBody,
  })

describe('a JSON reply past the host ceiling', () => {
  for (const [transport, req, reply] of CASES)
    test(`${transport}: never an error, a denial or a success`, () => {
      const big = JSON.stringify(reply(pad))
      const decoded = decodeProtocolResponse(req, { status: 200, headers, body: big })
      assert.equal(decoded.transport, transport)
      assert.equal(decoded.outcome, 'host_ceiling')
      const o = foldOf(req, 200, big)
      assert.deepEqual(o, {
        kind: 'ambiguous',
        band: 'host_ceiling',
        status: 200,
        source: 'envelope',
      })
      for (const reads of [
        outcomeIsOk,
        outcomeIsClientRejection,
        outcomeIsRefusalControl,
        outcomeIsAblationDenial,
      ])
        assert.equal(reads(o), false, reads.name)
      assert.equal(authDenialOf(o).kind, 'not_denied')
      assert.equal(outcomeHttpStatus(o), null)
      // Control: the same record under the ceiling is an ordinary success.
      assert.equal(foldOf(req, 200, JSON.stringify(reply('short'))).kind, 'ok')
    })

  test('a real refusal keeps its wire outcome whatever its body size', () => {
    const [, req, reply] = CASES[0]!
    const big = JSON.stringify(reply(pad))
    assert.equal(foldOf(req, 403, big).kind, 'forbidden')
    assert.equal(foldOf(req, 500, big).kind, 'error')
  })
})

test('no-silent-truncation-or-clip flags each of its shapes', () => {
  const root = mkdtempSync(join(tmpdir(), 'no-silent-clip-'))
  try {
    for (const [rel, text] of Object.entries(invariant.fixtures.violating)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    const shapes = invariant.check(createRepoContext(root)).map(v => v.split(' ')[1])
    assert.deepEqual(shapes.toSorted(), [
      'ceiling-as-target-error:',
      'ceiling-as-target-error:',
      'ceiling-as-target-error:',
      'ceiling-as-target-error:',
      'clipped-header:',
      'clipped-header:',
      'clipped-loop:',
      'route-collision-dropped:',
      'silent-depth-clip:',
      'silent-depth-clip:',
      'silent-json-walk:',
      'silent-json-walk:',
      'unread-as-data-free:',
      'unread-as-data-free:',
      'unread-as-data-free:',
      'unread-as-data-free:',
    ])
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
