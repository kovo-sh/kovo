/**
 * `kovo.mint('booleanPair', { sqlBreakout })` is the live producer of the kernel's host-minted SQL breakout frame
 * (`HostMintedOracle.mintBooleanPair` `sqlBreakout`, post-merge review pmr-0389c3a60b57): the frame must reach the
 * stamped challenge through the real prove host, a cast-framed vulnerable twin confirms, its clean twin rejects
 * (0 FP), and malformed frames fail closed. Loopback-only (`127.0.0.1`), `< 5s`, `$0`.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, before, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'

const ROWS = [{ id: 1, label: 'alpha-record' }]
const received: string[] = []
let origin = ''
let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>
let close: (() => Promise<void>) | null = null

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

/** Vulnerable twin: a cast-wrapped concatenated filter honouring the predicate; clean twin binds the parameter. */
function rows(variant: string, url: URL, res: ServerResponse): void {
  const raw = url.searchParams.get('id') ?? ''
  received.push(raw)
  if (variant === 'clean') return sendJson(res, 200, { rows: raw === '1' ? ROWS : [] })
  const literal = /^(\d+)(?:::\w+)?\)*(?:\s|$)/.exec(raw)?.[1]
  const predicate = /AND (\d+)=(\d+)/.exec(raw)
  const holds = !predicate || predicate[1] === predicate[2]
  return sendJson(res, 200, { rows: literal === '1' && holds ? ROWS : [] })
}

before(async () => {
  const srv = createServer((req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? '/', 'http://loopback')
    const [, variant, route] = url.pathname.split('/')
    if ((variant !== 'vuln' && variant !== 'clean') || route !== 'rows')
      return sendJson(res, 404, { error: 'nf' })
    rows(variant, url, res)
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  origin = `http://127.0.0.1:${addr.port}`
  close = () =>
    new Promise<void>(resolve => {
      srv.closeAllConnections()
      srv.close(() => resolve())
    })
  rt = await createSeamScanRuntime({ target: origin })
})

after(async () => {
  await rt?.dispose()
  await close?.()
})

const http = (arm: string, extra = '', role?: string): string => {
  const call = `kovo.http('anonymous', { method: 'GET', url: kovo.args.base + '/rows?id=' + encodeURIComponent(bp.${arm})${extra} })`
  return role === undefined ? `await ${call};` : `kovo.bind({ ${role}: await ${call} });`
}

const script = (frame: string): string => `
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric', sqlBreakout: ${frame} });
  ${http('base', '', 'baseline')}
  ${http('trueArm')}
  ${http('falseArm')}
`

function run(frame: string, variant: 'vuln' | 'clean'): Promise<ProofScriptOutcome> {
  return rt.kernel.runProofScript({
    oracle: 'query_differential',
    mode: 'sqli_boolean',
    script: script(frame),
    args: { base: `/${variant}` },
  })
}

const CAST_FRAME = "{ castType: 'text', closeParens: ')' }"

describe('kovo.mint booleanPair sqlBreakout is the live producer of the kernel breakout frame', () => {
  it('the host-minted arms carry the cast + close-paren frame and the vulnerable twin confirms', async () => {
    received.length = 0
    const out = await run(CAST_FRAME, 'vuln')
    assert.equal(out.confirmed, true, JSON.stringify({ rc: out.reasonCode, fs: out.failedStage }))
    assert.ok(out.receiptId, 'the confirmed receipt is persisted')
    const framed = received.filter(v => v.startsWith('1::text) AND '))
    assert.ok(framed.length >= 2, `framed arms reached the wire: ${JSON.stringify(received)}`)
    assert.ok(
      framed.every(v => v.endsWith('--')),
      'the default comment tail closes a framed numeric pair',
    )
  })

  it('the clean twin rejects the same framed proof (0 FP)', async () => {
    const out = await run(CAST_FRAME, 'clean')
    assert.equal(out.confirmed, false)
    assert.equal(out.receiptId, undefined)
  })

  // Shape misuse and kernel-grammar rejections both surface as a typed sandbox misuse; the kernel
  // mint stays the one grammar authority.
  for (const [label, frame] of [
    ['unknown key', "{ castType: 'text', suffix: 'x' }"],
    ['non-string value', '{ closeParens: 2 }'],
    ['non-object frame', "'::text'"],
    ['frame outside the kernel grammar', "{ castType: 'text; x' }"],
  ] as const) {
    it(`a malformed frame fails closed (${label})`, async () => {
      received.length = 0
      const out = await run(frame, 'vuln')
      assert.equal(out.confirmed, false)
      assert.equal(out.receiptId, undefined)
      assert.deepEqual(received, [], 'no arm is sent on a rejected mint')
      assert.equal(out.reasonCode, 'sandbox_api_misuse')
    })
  }
})
