// @kernel
/**
 * recall-e86cac805e: JSON-RPC carries its arguments in the body, so a URL query (`/rpc?workspace=w1`) never makes a call
 * undecoded. A refused control binds the served probe when both send the same arguments and the same query text; any other
 * query may address another workspace and binds nothing. The two corpus pins replay the whole chain through the kernel in
 * `tests/kernel-parity-pin.test.ts`; here their control and probe meet the binding itself.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import * as codec from '../src/server/kernel/support/protocol-entry-codec.ts'

const TP_PIN = 'recall-e86c-jsonrpc-url-query-control-tp'
const FP_PIN = 'recall-e86c-jsonrpc-other-workspace-query-control-fp'
const NOTE = 'note_7e3b1d'

interface Call {
  readonly path: string
  readonly body: string
  readonly status?: number
  readonly reply?: string
}
function entryOf(id: string, call: Call): HostTranscriptEntry {
  return {
    exchangeId: id,
    step: {
      id,
      arm: id === 'prb' ? 'probe' : 'control',
      method: 'POST',
      status: call.status ?? 200,
      route: call.path,
      pathAndQuery: call.path,
      actor: {
        handle: 'user_b',
        role: 'member',
        tenant: 'tenant_b',
        auth: 'bearer',
        sameSite: null,
      },
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: call.body,
      ...(call.reply === undefined
        ? {}
        : {
            responseHeaders: { 'content-type': 'application/json' },
            body: call.reply,
            json: JSON.parse(call.reply),
          }),
    },
    seq: id === 'prb' ? 2 : 1,
    origin: 'https://app-a.test',
    timestampMs: 1_700_000_000_000,
  }
}
const rpc = (path: string, params: unknown = { id: NOTE }): Call => ({
  path,
  body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'note.archive', params }),
})
function binds(control: Call, probe: Call): boolean {
  const [c, p] = [entryOf('ctl', control), entryOf('prb', probe)]
  const [cReq, pReq] = [codec.decodeEntryRequest(c), codec.decodeEntryRequest(p)]
  assert.equal(pReq.transport, 'jsonrpc')
  assert.equal(cReq.operationKey, pReq.operationKey, 'both calls name one operation')
  return codec.protocolControlArgsMatch(c, p, cReq, pReq).matched
}

test('TP: identical decoded JSON-RPC calls bind on a URL that carries a query', () => {
  for (const path of [
    '/rpc',
    '/rpc?workspace=w1',
    '/rpc?workspace=w1&trace=on',
    '/rpc?name=q3%20budget',
  ])
    assert.equal(binds(rpc(path), rpc(path)), true, path)
})

test('FP: a control whose URL query differs from the probe binds nothing', () => {
  const probe = rpc('/rpc?workspace=w1&tab=all')
  for (const path of [
    '/rpc?workspace=w2&tab=all',
    '/rpc?workspace=w1',
    '/rpc',
    '/rpc?tab=all&workspace=w1',
    '/rpc?workspace=%771&tab=all',
  ]) {
    assert.equal(binds(rpc(path), probe), false, path)
    assert.equal(binds(probe, rpc(path)), false, path)
  }
})

test('FP: a query with two readings or a malformed escape binds nothing, even on both arms', () => {
  for (const path of ['/rpc?workspace=w1&workspace=w2', '/rpc?workspace=%zz'])
    assert.equal(binds(rpc(path), rpc(path)), false, path)
})

test('FP: a shared query never rescues undecoded or different arguments', () => {
  const path = '/rpc?workspace=w1'
  assert.equal(binds(rpc(path, { id: 'note_other' }), rpc(path)), false)
  assert.equal(binds(rpc(path, 'note_other'), rpc(path, NOTE)), false)
  const positional = (id: string): unknown[] => [...Array.from({ length: 32 }, () => false), id]
  assert.equal(binds(rpc(path, positional('note_other')), rpc(path, positional(NOTE))), false)
})

for (const [pin, want] of [
  [TP_PIN, true],
  [FP_PIN, false],
] as const) {
  test(`${want ? 'TP' : 'FP'} pin: ${pin} ${want ? 'binds' : 'does not bind'} its refusal`, () => {
    const { exchanges } = JSON.parse(
      readFileSync(new URL(`./parity/corpus/${pin}.json`, import.meta.url), 'utf8'),
    ) as {
      exchanges: {
        id: string
        pathAndQuery: string
        requestJson: unknown
        status: number
        body: string
      }[]
    }
    const [c, p] = (['ctl', 'prb'] as const).map(id => {
      const ex = exchanges.find(e => e.id === `hop2_${id}`)!
      return entryOf(id, {
        path: ex.pathAndQuery,
        body: JSON.stringify(ex.requestJson),
        status: ex.status,
        reply: ex.body,
      })
    })
    const bound = codec.isBoundProtocolSemanticDenial(c, p, {
      termAuthd: true,
      termMintedCred: false,
      hasVerifiedTermEdge: true,
      samePrincipal: true,
    })
    assert.equal(bound, want)
  })
}
