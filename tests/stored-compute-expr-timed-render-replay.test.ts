/**
 * Rung-1 (<5s, real loopback wire, untouched kernel): stored `compute_expr` over a TIME-deferred render worker.
 * The render of a stored note is `202` pending until ~150ms after its store, then the evaluated render. The script
 * reads each render through `kovo.settle` (polls every `PROVE_SETTLE_POLL_INTERVAL_MS`), so its recorded series is
 * `202 pending -> 200 render -> 200 render` (converged). The host's twin auto-replay (`replayTwinnedChallenge`)
 * re-sends each store and then the render read `renderReads` times back-to-back with no spacing, so on a live
 * deferred worker every replayed render is still pending. Correct behavior: the evaluating twin confirms; the
 * never-evaluating echo twin rejects (0 FP).
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Handler = (req: IncomingMessage, body: string, res: ServerResponse) => void

const RENDER_DELAY_MS = 150

const json = (res: ServerResponse, status: number, body: unknown): void =>
  void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))

const evaluate = (text: string): string =>
  text.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a: string, b: string) => String(BigInt(a) * BigInt(b)))

/** `/<board>/notes` stores a note; its render is `202` pending until {@link RENDER_DELAY_MS} after the store. */
function timedNotesApp(): Handler {
  const notes = new Map<string, { body: string; at: number }>()
  let next = 13
  return (req, body, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    const [, board = '', kind] = url.pathname.split('/')
    if (req.method === 'POST' && kind === 'notes') {
      const id = String(next++)
      notes.set(`${board}:${id}`, {
        body: (JSON.parse(body) as { body: string }).body,
        at: Date.now(),
      })
      return json(res, 201, { id: Number(id) })
    }
    if (req.method !== 'GET' || kind !== 'render') return void res.writeHead(404).end()
    const note = notes.get(`${board}:${url.searchParams.get('signature')}`)
    if (note === undefined) return void res.writeHead(200).end('note:welcome')
    if (Date.now() - note.at < RENDER_DELAY_MS) return json(res, 202, { state: 'pending' })
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end(`note:${board === 'eval' ? evaluate(note.body) : note.body}`)
  }
}

async function runtimeFor(t: TestContext, handler: Handler) {
  const listener = await listenDisposable(t, (req, res) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => handler(req, body, res))
  })
  const rt = await createSeamScanRuntime({ target: listener.origin })
  t.after(() => rt.dispose())
  return rt
}

/** Baseline render, then benign / A / B stores, each rendered through one `kovo.settle` series (every read bound). */
const storedScript = (board: string) => `
  const m = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
  const n = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
  const read = id => kovo.user('anonymous').fetch('/${board}/render?signature=' + id).then(x => (kovo.bind({ afterRead: x }), x))
  const render = async id => {
    const s = await kovo.settle(() => read(id), { windowMs: 3000 })
    return Promise.all(s.reads.map(r => r.value.status))
  }
  const series = [await render(0)]
  for (const v of [m.benign, m.expr, n.expr]) {
    const { id } = (await (await kovo.user('anonymous').fetch('/${board}/notes', { method: 'POST', json: { body: v } })).json())
    series.push(await render(id))
  }
  return JSON.stringify(series)
`

describe('stored compute_expr over a time-deferred render worker (host twin replay spacing)', () => {
  it('the evaluating twin confirms after its recorded 202 -> 200 settle series; the echo twin rejects', async t => {
    const rt = await runtimeFor(t, timedNotesApp())
    const prove = (board: string) =>
      rt.kernel.runProofScript({
        oracle: 'compute_expr',
        mode: 'stored',
        script: storedScript(board),
      })
    const clean = await prove('plain')
    assert.equal(clean.confirmed, false, `clean twin must reject (0 FP): ${JSON.stringify(clean)}`)
    const ok = await prove('eval')
    assert.equal(
      ok.confirmed,
      true,
      `a settled stored eval (recorded series 202 pending -> 200 render) must confirm: ${JSON.stringify(ok)}`,
    )
  })
})
