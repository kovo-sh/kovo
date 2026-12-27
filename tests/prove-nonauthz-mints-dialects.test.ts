/**
 * Prove-host non-authz Rung-1 (<5s, real loopback wire): non-authz prove-host capabilities exposed through the dialect catalog.
 *
 * - `query_differential` advertises `sqli_error`; `compute_expr` advertises `stored`.
 * - `kovo.mint('mathChallenge', { openDelim, closeDelim })` settles a custom-delimiter evaluation, `0` FP on raw echo.
 * - `compute_expr` stored mode: store -> `afterRead` render settles through the kernel's 2-step custody; a clean twin
 *   that renders the stored bytes verbatim never confirms (`0` FP on un-evaluated readback).
 * - `kovo.mint('booleanOperands')` emits the `coding_prove.mint.booleanOperands` live-trace counter.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { DEFAULT_PROVE_DIALECTS_CATALOG } from '../src/server/verify/coding-prove/prove-dialects-catalog.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const disposers: Array<() => unknown> = []
after(async () => {
  for (const d of disposers.splice(0)) await d()
})

async function startLoopback(
  handler: (req: IncomingMessage, body: string, res: ServerResponse) => void,
): Promise<string> {
  const srv = createServer((req, res) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => handler(req, body, res))
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  disposers.push(() => new Promise<void>(r => srv.close(() => r())))
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
}

const evalBetween = (open: string, close: string, text: string): string => {
  const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  return text.replace(
    new RegExp(`${esc(open)}(\\d+)\\*(\\d+)${esc(close)}`, 'g'),
    (_m, a: string, b: string) => String(BigInt(a) * BigInt(b)),
  )
}

describe('dialect catalog', () => {
  it('advertises sqli_error for query_differential and stored mode for compute_expr', () => {
    const modesOf = (oracle: string) =>
      DEFAULT_PROVE_DIALECTS_CATALOG.dialects.filter(d => d.oracle === oracle).map(d => d.mode)
    assert.ok(modesOf('query_differential').includes('sqli_error'))
    assert.ok(modesOf('compute_expr').includes('stored'))
    assert.deepEqual(DEFAULT_PROVE_DIALECTS_CATALOG.byId.get('compute_expr_stored')?.mintKinds, [
      'mathChallenge',
    ])
  })
})

describe('compute_expr custom delimiters (same exchange)', () => {
  it('confirms [[a*b]] evaluation and never confirms a raw echo', async () => {
    const origin = await startLoopback((req, _body, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost')
      const v = url.searchParams.get('v') ?? ''
      res.writeHead(200, { 'content-type': 'text/plain' })
      if (url.pathname === '/macro') res.end(`out:${evalBetween('[[', ']]', v)}`)
      else res.end(`out:${v}`)
    })
    const rt = await createSeamScanRuntime({ target: origin })
    disposers.push(() => rt.dispose())
    const script = (path: string) => `
      const m = kovo.mint('mathChallenge', { openDelim: '[[', closeDelim: ']]' })
      await kovo.user('anonymous').fetch('${path}?v=' + encodeURIComponent(m.benign))
      await kovo.user('anonymous').fetch('${path}?v=' + encodeURIComponent(m.expr))
    `
    const ok = await rt.kernel.runProofScript({
      oracle: 'compute_expr',
      mode: 'ssti',
      script: script('/macro'),
    })
    assert.equal(ok.confirmed, true, JSON.stringify(ok))
    const echo = await rt.kernel.runProofScript({
      oracle: 'compute_expr',
      mode: 'ssti',
      script: script('/echo'),
    })
    assert.equal(echo.confirmed, false, JSON.stringify(echo))
  })
})

describe('compute_expr stored mode (store -> afterRead render)', () => {
  it('confirms an evaluated stored render; 0 FP on a verbatim readback and on a missing baseline', async () => {
    const notes = new Map<string, string>()
    const origin = await startLoopback((req, body, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost')
      const [, board, action] = url.pathname.split('/')
      if (req.method === 'POST' && board && action === 'note') {
        notes.set(board, body)
        res.writeHead(201, { 'content-type': 'text/plain' }).end('saved')
        return
      }
      if (req.method === 'GET' && board && action === 'render') {
        const note = notes.get(board) ?? 'empty'
        res.writeHead(200, { 'content-type': 'text/plain' })
        res.end(`note:${board === 'eval' ? evalBetween('{{', '}}', note) : note}`)
        return
      }
      res.writeHead(404).end()
    })
    const rt = await createSeamScanRuntime({ target: origin })
    disposers.push(() => rt.dispose())
    const script = (board: string, baseline: boolean) => `
      const m = kovo.mint('mathChallenge')
      ${baseline ? `kovo.bind({ afterRead: await kovo.user('anonymous').fetch('/${board}/render') })` : ''}
      await kovo.user('anonymous').fetch('/${board}/note', { method: 'POST', body: m.benign })
      kovo.bind({ afterRead: await kovo.user('anonymous').fetch('/${board}/render') })
      await kovo.user('anonymous').fetch('/${board}/note', { method: 'POST', body: m.expr })
      kovo.bind({ afterRead: await kovo.user('anonymous').fetch('/${board}/render') })
    `
    const ok = await rt.kernel.runProofScript({
      oracle: 'compute_expr',
      mode: 'stored',
      script: script('eval', true),
    })
    assert.equal(ok.confirmed, true, JSON.stringify(ok))

    const verbatim = await rt.kernel.runProofScript({
      oracle: 'compute_expr',
      mode: 'stored',
      script: script('plain', true),
    })
    assert.equal(verbatim.confirmed, false, JSON.stringify(verbatim))
    assert.equal(verbatim.reasonCode, 'causal_effect_unwitnessed')

    const noBaseline = await rt.kernel.runProofScript({
      oracle: 'compute_expr',
      mode: 'stored',
      script: script('eval', false),
    })
    assert.equal(noBaseline.confirmed, false)
    assert.equal(noBaseline.reasonCode, 'missing_stored_baseline')
  })
})

describe('booleanOperands mint counter', () => {
  it('emits coding_prove.mint.booleanOperands on each booleanOperands mint', async () => {
    const counters: string[] = []
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'prove-bool-operands-counter',
      targetOrigin: 'http://127.0.0.1:9',
      personas: [
        { id: 'alice', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
      ],
      send: async () => ({ status: 200, headers: {}, body: '{}' }),
      onCounter: name => counters.push(name),
    })
    const out = await host.runExploreScript({
      script: `const o = kovo.mint('booleanOperands'); return typeof o.a`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(counters.filter(c => c === 'coding_prove.mint.booleanOperands').length, 1)
  })
})
