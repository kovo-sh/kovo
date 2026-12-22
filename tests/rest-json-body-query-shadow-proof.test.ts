/**
 * QA-7D42-B (c60-2046d38526 part 2): a REST JSON body key shadowing a same-named query arg has two readings (the server may
 * bind either one), like a repeated form key. The REST codec keeps both readings (`[query, body]`, never overwriting the
 * query value) and the argument decode fails closed (`decodeSucceeded: false`), so no kernel selector plane (the owner-sent
 * capability veto included) reads a single guessed value. Pure, in-process, no network.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  decodeProtocolRequest,
  extractSelectorPlanes,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'
import { decodeRequestArgsMeta } from '../src/server/protocol/operation-args.ts'

const req = (path: string, body: unknown): ProtocolRequestInput => ({
  origin: 'http://app.test',
  method: 'POST',
  path,
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(body),
})
const meta = (r: ProtocolRequestInput) => decodeRequestArgsMeta(r, decodeProtocolRequest(r))

describe('REST JSON body shadowing a query arg fails closed', () => {
  it('a body key shadowing a query key keeps both readings and is not a succeeded decode', () => {
    const r = req('/api/v1/folders?folderId=fld_a7', { folderId: 'fld_b1', name: 'quarterly' })
    assert.deepEqual(decodeProtocolRequest(r).args.folderId, ['fld_a7', 'fld_b1'])
    const m = meta(r)
    assert.equal(m.decodeSucceeded, false)
    assert.equal(extractSelectorPlanes(m.args, m.decodeSucceeded), null)
  })

  it('control: disjoint query and body keys decode with both values', () => {
    const r = req('/api/v1/folders?view=full', { folderId: 'fld_b1' })
    const m = meta(r)
    assert.equal(m.decodeSucceeded, true)
    assert.equal(m.args.view, 'full')
    assert.equal(m.args.folderId, 'fld_b1')
    assert.deepEqual(extractSelectorPlanes(m.args, m.decodeSucceeded), {
      values: ['full', 'fld_b1'],
      keys: ['view', 'folderId'],
    })
  })

  it('control: a JSON body without a query decodes', () => {
    assert.equal(meta(req('/api/v1/folders', { folderId: 'fld_b1' })).decodeSucceeded, true)
  })
})
