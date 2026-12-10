/**
 * Rung-1 (`<5s`, `$0`, real loopback) guard for the `booleanOperands` retry-loop failure class:
 *   1. a missing operand handle names its symbolic slot (`ops.bEqual`) plus the 2-handles-per-arm invariant,
 *      never only an opaque `__KOVO_MINT_*__` token;
 *   2. `query_differential` accepts `booleanOperands` as its premise: no `booleanPair:missing` contract line,
 *      no `kovo.mint('booleanPair')` fix, and the dry-run preflight reports no mint gap;
 *   3. the generated SDK documents the paired invariant on `booleanOperands`.
 */
import assert from 'node:assert/strict'
import { createServer, type Server } from 'node:http'
import { after, before, describe, test } from 'node:test'

import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { verifyByteEnvelopeArmParity } from '../src/server/verify/coding-prove/prove-byte-parity.ts'
import { proofContractChecklist } from '../src/server/verify/coding-prove/prove-preflight-linter.ts'
import { premiseMintAlternatives } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { SDK_SURFACE_SPEC } from '../src/server/verify/coding-prove/sdk-surface-spec.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const A = '__KOVO_MINT_aaaaaaaaaaaaaaaa__'
const EQ = '__KOVO_MINT_bbbbbbbbbbbbbbbb__'
const NEQ = '__KOVO_MINT_cccccccccccccccc__'
const actor = { actorPersona: 'anonymous', credentialFingerprint: null }
const req = (body: string) => ({ ...actor, method: 'POST', url: '/api/search', body })

let server: Server
let origin = ''
before(async () => {
  server = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end('{"items":[],"count":0}')
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const addr = server.address()
  assert.ok(addr && typeof addr !== 'string')
  origin = `http://127.0.0.1:${addr.port}`
})
after(() => new Promise<void>(resolve => server.close(() => resolve())))

const OPERANDS_SCRIPT = (trueExpr: string, falseExpr: string) => `
  const ops = kovo.mint('booleanOperands')
  for (const [role, q] of [['baseline', 'news'], ['trueArm', ${trueExpr}], ['falseArm', ${falseExpr}]])
    await kovo.http('anonymous', { method: 'POST', url: '/api/search', json: { q }, role })
`

describe('booleanOperands slot diagnostics + premise + SDK contract', () => {
  test('a true arm missing ops.bEqual names the slot and the paired invariant, not the raw token', () => {
    const res = verifyByteEnvelopeArmParity({
      baselineReq: req('{"q":"news"}'),
      trueReq: req(`{"q":"news ${A}"}`),
      falseReq: req(`{"q":"news ${A} ${NEQ}"}`),
      handleSpans: {
        trueHandles: [
          { slot: 'ops.a', handle: A },
          { slot: 'ops.bEqual', handle: EQ },
        ],
        falseHandles: [
          { slot: 'ops.a', handle: A },
          { slot: 'ops.bUnequal', handle: NEQ },
        ],
      },
    })
    assert.equal(res.ok, false)
    assert.ok(!res.ok)
    assert.equal(res.reasonCode, 'missing_minted_operand_handle')
    assert.match(res.detail, /True arm is missing required minted operand ops\.bEqual\b/)
    assert.match(res.detail, /true arm requires BOTH ops\.a and ops\.bEqual/)
    assert.match(res.detail, /false arm requires BOTH ops\.a and ops\.bUnequal/)
    assert.doesNotMatch(res.detail, /__KOVO_MINT_/)
    assert.doesNotMatch(res.detail, /booleanPair/)
  })

  test('a one-handle arm through the host names an ops slot and never claims booleanPair:missing', async () => {
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'test-boolean-operands-diag',
      targetOrigin: origin,
      personas: [],
      send: async (_persona, r, signal) => {
        const res = await fetch(r.url, {
          method: r.method,
          headers: r.headers,
          body: r.body,
          signal,
        })
        return { status: res.status, headers: {}, body: await res.text() }
      },
    })
    const out = await host.runProofScript({
      oracle: 'query_differential',
      mode: 'sqli_error',
      script: OPERANDS_SCRIPT(
        `"news' && " + ops.bEqual`,
        `"news' && " + ops.a + ' == ' + ops.bUnequal`,
      ),
    })
    const text = JSON.stringify(out)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'missing_minted_operand_handle', text)
    assert.match(text, /ops\.a/)
    assert.match(text, /mints\[booleanOperands:minted\]/)
    assert.match(text, /mints=\[booleanOperands\]/)
    assert.doesNotMatch(text, /booleanPair:missing/)
    assert.doesNotMatch(text, /kovo\.mint\('booleanPair'\)/)
  })

  test('dry-run preflight: booleanOperands discharges the query_differential premise', () => {
    assert.deepEqual(premiseMintAlternatives('booleanPair'), ['booleanPair', 'booleanOperands'])
    for (const mode of ['sqli_error', 'sqli_boolean']) {
      const ok = proofContractChecklist({
        oracle: 'query_differential',
        mode,
        script: OPERANDS_SCRIPT(`'x' + ops.a + ops.bEqual`, `'x' + ops.a + ops.bUnequal`),
      })
      assert.ok(
        ok.lines.every(l => !/mints [^;]*missing/.test(l)),
        ok.lines.join('\n'),
      )
      assert.equal(ok.ready, true, ok.lines.join('\n'))
    }
    const none = proofContractChecklist({
      oracle: 'query_differential',
      mode: 'sqli_error',
      script: `await kovo.http('anonymous', { method: 'GET', url: '/x', role: 'baseline' })`,
    })
    assert.equal(none.ready, false)
  })

  test('kovo.d.ts documents the 2-handles-per-arm invariant on booleanOperands', () => {
    const doc = SDK_SURFACE_SPEC.mints.booleanOperands.doc
    assert.match(doc, /`trueArm` = `ops\.a` AND `ops\.bEqual`/)
    assert.match(doc, /`falseArm` = `ops\.a` AND `ops\.bUnequal`/)
    assert.match(doc, /booleanPair/)
  })
})
