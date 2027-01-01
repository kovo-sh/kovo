/**
 * Rung-1 ($0) regression guard: a page that references an unreachable third-party asset still loads at once, and the
 * stored execution proof on it settles (real Chromium, real broker, real prove host, untouched kernel; loopback app).
 *
 * The run's scope policy names every origin its pages may reach, so the broker refuses any other asset before it dials:
 * the page's `load` never waits for a dead host. Each page here references two assets outside that scope, both as a
 * stylesheet and a script: a TEST-NET-1 address nothing answers on, and a loopback listener that takes a connection and
 * never replies, which would hold `load` until the script's own `goto` timeout if a hop were ever sent to it.
 * `browser-round-dead-asset-origin.test.ts` covers the other side: an approved asset origin is still loaded.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { liveChromiumProver, userOf } from './helpers/live-chromium-prover.ts'

/** A listener that accepts every connection and answers none; `dialed` counts them. */
async function silentAssetHost(t: TestContext) {
  let dialed = 0
  const server = createServer(socket => {
    dialed += 1
    t.after(() => socket.destroy())
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const { port } = server.address() as AddressInfo
  return { origin: `http://127.0.0.1:${port}`, dialed: () => dialed }
}

/** The `goto` timeout fails the round if any asset holds `load`. */
const SCRIPT = `
  const n = kovo.mint('browserExecNonce')
  const [writer, viewer] = [kovo.user('alice'), kovo.user('bob')]
  await kovo.setup(() => viewer.fetch('/comments'))
  const text = '<script>__kovoAttestExecution("' + n + '")</script>'
  await kovo.probe(() => writer.fetch('/comments', { method: 'POST', json: { text } }), {
    observe: async () => {
      const page = await viewer.newPage()
      await page.goto('/comments', { timeout: 4000 })
    },
  })`

const prover = liveChromiumProver('kovo-offline-cdn-')

async function prove(t: TestContext, escapes: boolean) {
  const silent = await silentAssetHost(t)
  const assets = ['https://192.0.2.1', silent.origin]
    .map(
      o => `<link rel="stylesheet" href="${o}/font.css"><script src="${o}/widget.js"></script>`,
    )
    .join('')
  const comments: string[] = []
  const written: string[] = []
  const { origin } = await listenDisposable(t, async (req, res) => {
    let body = ''
    for await (const chunk of req) body += String(chunk)
    if (userOf(req.headers.cookie) === 'anonymous') return void res.writeHead(401).end()
    if (req.method === 'POST') {
      written.push(body)
      comments.push((JSON.parse(body) as { text: string }).text)
      return void res.writeHead(201, { 'content-type': 'application/json' }).end('{"ok":true}')
    }
    const shown = comments.map(c => `<li>${escapes ? c.replaceAll('<', '&lt;') : c}</li>`).join('')
    res
      .writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      .end(`<!doctype html><head><title>comments</title>${assets}</head><ul>${shown}</ul>`)
  })
  const { host } = prover.hostFor({
    runId: `run-offline-cdn-${escapes ? 'clean' : 'vulnerable'}`,
    origin,
    lastWrittenBody: () => written.at(-1) ?? null,
  })
  const out = await host.runProofScript({ oracle: 'xss_stored', script: SCRIPT })
  return { out, dialed: silent.dialed() }
}

describe('a page with unreachable third-party assets (real Chromium)', () => {
  it('confirms the stored execution, and no asset outside the scope was dialed', async t => {
    if (prover.gap() !== null) return t.skip(prover.gap() ?? '')
    const { out, dialed } = await prove(t, false)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(dialed, 0)
  })

  it('never confirms on the escaping twin (0 FP)', async t => {
    if (prover.gap() !== null) return t.skip(prover.gap() ?? '')
    const { out, dialed } = await prove(t, true)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'binding_not_invoked', JSON.stringify(out))
    assert.equal(dialed, 0)
  })
})
