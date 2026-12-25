/**
 * Operation IR argument walks fail closed at their DoS bounds (`operation-args.ts`): an array or GraphQL batch past the
 * registered bound yields `null` / `false`, never the shape or selectors of a silently truncated prefix. Clean twins at
 * the bound still decode. Also pins the split surface: `operation-ir.ts` is the one kernel-facing IR import, the
 * caller-trusting investigator status fold lives only in non-kernel `investigator-status.ts`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { decodeMultipartEnvelope as codecMultipart } from '../src/server/protocol/codecs/rest.ts'
import { encodeWsFramesJson as codecWsFrames } from '../src/server/protocol/codecs/jsonrpc-ws.ts'
import {
  protocolRequestOfArm,
  semanticHttpStatus,
} from '../src/server/protocol/investigator-status.ts'
import * as ir from '../src/server/protocol/operation-ir.ts'

const ORIGIN = 'http://127.0.0.1:1'
const gqlBatch = (n: number): ir.ProtocolRequestInput => ({
  origin: ORIGIN,
  method: 'POST',
  path: '/graphql',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(
    Array.from({ length: n }, (_, i) => ({ query: `query Q${i} { item(id: "${i}") { id } }` })),
  ),
})
const items = (n: number): number[] => Array.from({ length: n }, (_, i) => i)

describe('canonicalArgShape array bound', () => {
  test('an array at the bound has a shape; one past it has none (no first-64 prefix shape)', () => {
    assert.equal(ir.canonicalArgShape({ ids: items(64) }), '{"ids":[number]}')
    assert.equal(ir.canonicalArgShape({ ids: items(65) }), null)
  })

  test('twins that differ only past the bound never share a shape', () => {
    const victim = { ids: [...items(64), 'tenant-a'] }
    const attacker = { ids: [...items(64), 7] }
    assert.equal(ir.canonicalArgShape(victim), null)
    assert.equal(ir.canonicalArgShape(attacker), null)
  })

  test('extractSelectorValues keeps its fail-closed array bound', () => {
    assert.equal(ir.extractSelectorValues({ ids: items(64) }, true)?.length, 64)
    assert.equal(ir.extractSelectorValues({ ids: items(65) }, true), null)
  })
})

describe('GraphQL batch bound', () => {
  test('a batch at the bound decodes its args; one past it fails closed', () => {
    for (const [n, ok] of [
      [32, true],
      [33, false],
    ] as const) {
      const req = gqlBatch(n)
      const decoded = ir.decodeProtocolRequest(req)
      assert.equal(decoded.transport, 'graphql', `batch ${n}`)
      assert.equal(ir.decodeRequestArgsMeta(req, decoded).decodeSucceeded, ok, `batch ${n}`)
    }
  })

  test('collection-selection matching refuses an over-bound batch', () => {
    assert.equal(ir.graphqlCollectionSelectionMatches(gqlBatch(33), gqlBatch(33)), false)
  })
})

describe('split IR surface', () => {
  test('operation-ir re-exports the codec primitives instead of a protocol barrel', () => {
    assert.equal(ir.decodeMultipartEnvelope, codecMultipart)
    assert.equal(ir.encodeWsFramesJson, codecWsFrames)
  })

  test('the investigator status fold is not part of the kernel-facing IR', () => {
    assert.equal('semanticHttpStatus' in ir, false)
    assert.equal('protocolRequestOfArm' in ir, false)
    const manifest = JSON.parse(readFileSync('scripts/kernel-manifest.json', 'utf8')) as {
      files: string[]
    }
    assert.ok(manifest.files.includes('src/server/protocol/operation-args.ts'))
    assert.ok(!manifest.files.includes('src/server/protocol/investigator-status.ts'))
  })

  test('investigator views keep their semantics after the move', () => {
    const denied = (kind: 'unauthenticated' | 'forbidden') =>
      semanticHttpStatus(200, {
        outcome: 'denied',
        denial: { kind, basis: 'transport_envelope' },
        denialReason: 'x',
      })
    assert.equal(denied('unauthenticated'), 401)
    assert.equal(denied('forbidden'), 403)
    assert.equal(semanticHttpStatus(502, { outcome: 'ok' }), 502)
    assert.deepEqual(protocolRequestOfArm({ path: '/a', method: ' ' }), {
      origin: undefined,
      method: 'GET',
      path: '/a',
      headers: undefined,
      body: undefined,
    })
  })
})
