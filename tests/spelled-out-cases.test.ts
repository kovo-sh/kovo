/**
 * A boolean differential in a multipart field. The host replays the recorded body with the operands swapped; the sealed
 * body holds them as plaintext, so their handles must be put back first, or every replay repeats the recorded bytes.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test } from 'node:test'
import { execMintsWireOf } from '../src/server/verify/coding-prove/prove-exec-mints.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const MINTS = {
  booleanPair: `
    const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' })
    const arms = [bp.trueArm, bp.falseArm]`,
  booleanOperands: `
    const ops = kovo.mint('booleanOperands', { format: 'numeric' })
    const arms = ['1', '1 AND ' + ops.a + '=' + ops.bEqual, '1 AND ' + ops.a + '=' + ops.bUnequal]`,
} as const

/** One proof round against a filter that evaluates the posted `id` (`vuln`) or ignores what follows its number. */
async function proveMultipart(mint: keyof typeof MINTS, twin: 'vuln' | 'clean') {
  const ids: string[] = []
  const server = createServer(async (req, res) => {
    let body = ''
    for await (const chunk of req) body += chunk
    const id = /name="id"[^]*?\r\n\r\n([^]*?)\r\n--/.exec(body)?.[1]
    if (id !== undefined) ids.push(id)
    const terms = [...(id ?? '').matchAll(/([\d.]+)=([\d.]+)/g)]
    const isHit = twin === 'clean' || terms.every(([, a, b]) => a === b)
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ rows: isHit ? [{ id: 1, label: 'alpha-record' }] : [] }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const target = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const headers = { authorization: 'Bearer multipart-fixture' }
  const rt = await createSeamScanRuntime({
    target,
    personas: { member: { tenant: 't1', role: 'member', headers } },
  })
  try {
    const out = await rt.kernel.runProofScript({
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: `${MINTS[mint]}
        for (const value of arms) await kovo.user('member').fetch('/rows',
          { method: 'POST', multipart: [{ name: 'id', value }] })`,
    })
    return { out, ids }
  } finally {
    await rt.dispose()
    server.closeAllConnections()
    server.close()
  }
}

for (const mint of ['booleanPair', 'booleanOperands'] as const)
  for (const twin of ['vuln', 'clean'] as const)
    test(`${mint} in a multipart field is replayed with its operands swapped: ${twin}`, async () => {
      const { out, ids } = await proveMultipart(mint, twin)
      assert.ok(ids.includes('1'), 'the base reached the wire')
      const operands = new Set(ids.filter(id => id !== '1').map(id => id.match(/[\d.]+/g)![1]))
      assert.ok(operands.size > 1, `a replayed pair carries fresh operands: ${ids.join(' | ')}`)
      if (twin === 'clean') {
        assert.equal(out.confirmed, false)
        assert.equal(out.reasonCode, 'false_arm_not_differs', 'the kernel judged the fresh pair')
      }
    })

test('a boolean arm never admits server-side code in an upload', () => {
  const mint = (kind: 'booleanTrue' | 'mathChallenge') => ({ handle: kind, kind, plaintext: kind })
  const mints = new Map([mint('booleanTrue'), mint('mathChallenge')].map(m => [m.handle, m]))
  assert.deepEqual(execMintsWireOf({ mints }), {
    execMints: [{ mintKind: 'template_eval', text: 'mathChallenge' }],
  })
})
