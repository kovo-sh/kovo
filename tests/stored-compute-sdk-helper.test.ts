/**
 * `kovo.storedCompute` Rung-1 (<5s, real loopback wire, untouched `compute_expr` stored kernel): the helper drives the
 * script's `store` / `read` callbacks in kernel order (baseline < benign store + render < expr A store + render < expr
 * B store + render), so stored custody settles without a hand-sequenced 7-exchange script.
 *
 * - Overwrite target (fixed render URL): evaluating twin confirms; literal-echo clean twin never confirms (`0` FP).
 * - Id-allocating target (`POST /items` -> `{ id }` -> `GET /items/:id`): `read(created)` receives `store`'s return.
 * - Misuse (a `read` that never sends, a `store` that drops the value) fails closed before settlement.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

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

/** The vulnerable twin's template engine: `{{a*b}}` renders the product. */
const evaluate = (text: string): string =>
  text.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a: string, b: string) => String(BigInt(a) * BigInt(b)))

async function runtimeFor(handler: Parameters<typeof startLoopback>[0]) {
  const rt = await createSeamScanRuntime({ target: await startLoopback(handler) })
  disposers.push(() => rt.dispose())
  return rt
}

const prove = (rt: Awaited<ReturnType<typeof runtimeFor>>, script: string) =>
  rt.kernel.runProofScript({ oracle: 'compute_expr', mode: 'stored', script })

describe('kovo.storedCompute on an overwrite target', () => {
  const notes = new Map<string, string>()
  const handler = (req: IncomingMessage, body: string, res: ServerResponse): void => {
    const [, board, action] = new URL(req.url ?? '/', 'http://x').pathname.split('/')
    if (req.method === 'POST' && board && action === 'note') {
      notes.set(board, body)
      res.writeHead(201, { 'content-type': 'text/plain' }).end('saved')
    } else if (req.method === 'GET' && board && action === 'render') {
      const note = notes.get(board) ?? 'empty'
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end(`note:${board === 'eval' ? evaluate(note) : note}`)
    } else res.writeHead(404).end()
  }
  const script = (board: string) => `
    const out = await kovo.storedCompute({
      store: v => kovo.post('anonymous', '/${board}/note', { body: v }),
      read: () => kovo.get('anonymous', '/${board}/render'),
    })
    kovo.note('statuses', [out.baseline.status, out.control.status, out.challengeA.status, out.challengeB.status])
  `

  it('confirms the evaluating twin and rejects the literal-echo clean twin (0 FP)', async () => {
    const rt = await runtimeFor(handler)
    const ok = await prove(rt, script('eval'))
    assert.equal(ok.confirmed, true, JSON.stringify(ok))
    assert.ok(
      (rt.counters()['coding_prove.stored_compute_helper.calls'] ?? 0) > 0,
      JSON.stringify(rt.counters()),
    )
    const clean = await prove(rt, script('plain'))
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
    assert.notEqual(clean.reasonCode, 'order_violation')
    assert.equal(clean.reasonCode, 'raw_expression_echoed')
  })
})

describe('kovo.storedCompute on an id-allocating target', () => {
  const items = new Map<string, { board: string; body: string }>()
  const handler = (req: IncomingMessage, body: string, res: ServerResponse): void => {
    const [, board, kind, id] = new URL(req.url ?? '/', 'http://x').pathname.split('/')
    if (req.method === 'POST' && board && kind === 'items' && id === undefined) {
      const newId = `i${items.size + 1}`
      items.set(newId, { board, body: (JSON.parse(body) as { body: string }).body })
      res.writeHead(201, { 'content-type': 'application/json' }).end(JSON.stringify({ id: newId }))
      return
    }
    const item = id ? items.get(id) : undefined
    if (req.method === 'GET' && kind === 'items' && id === 'i0') {
      res.writeHead(200, { 'content-type': 'text/plain' }).end('item:welcome')
    } else if (req.method === 'GET' && kind === 'items' && item && item.board === board) {
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end(`item:${board === 'eval' ? evaluate(item.body) : item.body}`)
    } else res.writeHead(404).end()
  }
  const script = (board: string) => `
    await kovo.storedCompute({
      store: async v => (await kovo.post('anonymous', '/${board}/items', { json: { body: v } })).json(),
      read: created => kovo.get('anonymous', '/${board}/items/' + created.id),
      baselineRead: () => kovo.get('anonymous', '/${board}/items/i0'),
    })
  `

  it('confirms the evaluating twin and rejects the literal-echo clean twin (0 FP)', async () => {
    const rt = await runtimeFor(handler)
    const ok = await prove(rt, script('eval'))
    assert.equal(ok.confirmed, true, JSON.stringify(ok))
    const clean = await prove(rt, script('plain'))
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
    assert.notEqual(clean.reasonCode, 'order_violation')
  })

  it('fails closed when read never sends or store drops the value', async () => {
    const rt = await runtimeFor(handler)
    const noBaseline = await prove(
      rt,
      `await kovo.storedCompute({
        store: async v => (await kovo.post('anonymous', '/eval/items', { json: { body: v } })).json(),
        read: () => null,
      })`,
    )
    assert.equal(noBaseline.confirmed, false)
    assert.match(JSON.stringify(noBaseline), /baselineRead must await at least one/)
    const noRead = await prove(
      rt,
      `await kovo.storedCompute({
        store: async v => (await kovo.post('anonymous', '/eval/items', { json: { body: v } })).json(),
        read: () => null,
        baselineRead: () => kovo.get('anonymous', '/eval/items/i0'),
      })`,
    )
    assert.equal(noRead.confirmed, false)
    assert.match(JSON.stringify(noRead), /read must await exactly one/)
    const dropped = await prove(
      rt,
      `await kovo.storedCompute({
        store: async () => (await kovo.post('anonymous', '/eval/items', { json: { body: 'x' } })).json(),
        read: created => kovo.get('anonymous', '/eval/items/' + (created ? created.id : 'i0')),
      })`,
    )
    assert.equal(dropped.confirmed, false)
    assert.match(
      JSON.stringify(dropped),
      /store\(value\) must await a kovo.http request that sends value/,
    )
  })
})
