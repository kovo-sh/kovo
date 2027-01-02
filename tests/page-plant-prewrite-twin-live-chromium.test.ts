/**
 * A stored `browser_exec` proof planted through the WRITER's own page, whole (real Chromium, the engine's own round
 * custody over one real `RequestBroker` and its origin barrier, real prove host, untouched kernel; loopback app).
 *
 * Alice's compose page submits the payload. That write is held back, already admitted, until the host rendered bob's
 * clean twin on the round's own admission and a second browser slot, so nothing waits on itself:
 *   - the vulnerable app confirms, and the target saw bob's twin render before alice's write;
 *   - the escaping app never confirms (0 FP).
 * The run fact log is the `sealedProveRun` test fill of the broker WireTap.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { liveChromiumProver, userOf } from './helpers/live-chromium-prover.ts'

const COMPOSE = `<!doctype html><title>compose</title>
  <label>Text <input id="text"></label><button>Save</button><output></output><script>
  document.querySelector('button').onclick = async () => {
    const body = JSON.stringify({ text: document.querySelector('#text').value })
    const headers = { 'content-type': 'application/json' }
    const res = await fetch('/posts', { method: 'POST', headers, body })
    document.querySelector('output').textContent = 'saved ' + res.status
  }</script>`

async function startApp(t: TestContext, escapes: boolean) {
  const posts = ['a plain first post']
  const hits: string[] = []
  const written: string[] = []
  const { origin } = await listenDisposable(t, async (req, res) => {
    const { pathname } = new URL(req.url ?? '/', 'http://app.test')
    let body = ''
    for await (const chunk of req) body += String(chunk)
    const user = userOf(req.headers.cookie)
    if (pathname === '/posts') hits.push(`${user} ${req.method}`)
    if (user === 'anonymous') return void res.writeHead(401).end()
    if (req.method === 'POST') {
      written.push(body)
      posts.push((JSON.parse(body) as { text: string }).text)
      return void res.writeHead(201, { 'content-type': 'application/json' }).end('{"ok":true}')
    }
    const shown = posts.map(p => `<li>${escapes ? p.replaceAll('<', '&lt;') : p}</li>`).join('')
    res
      .writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      .end(pathname === '/compose' ? COMPOSE : `<!doctype html><title>posts</title>${shown}`)
  })
  return { origin, hits, written }
}

/** Bob reads the page, alice's page plants the payload on it, bob's page opens it again. */
const SCRIPT = `
  const n = kovo.mint('browserExecNonce')
  const [alice, bob] = [kovo.user('alice'), kovo.user('bob')]
  await kovo.setup(() => bob.fetch('/posts'))
  await kovo.probe(async () => {
    const page = await alice.newPage()
    await page.goto('/compose')
    await page.getByLabel('Text').fill('<script>__kovoAttestExecution("' + n + '")</script>')
    await page.getByRole('button').click()
    await page.getByText('saved 201').waitFor()
    await (await bob.newPage()).goto('/posts')
  })`

const prover = liveChromiumProver('kovo-page-plant-')

async function prove(t: TestContext, escapes: boolean) {
  const app = await startApp(t, escapes)
  const { host, counters } = prover.hostFor({
    runId: `run-page-plant-${escapes ? 'clean' : 'vulnerable'}`,
    origin: app.origin,
    lastWrittenBody: () => app.written.at(-1) ?? null,
  })
  const out = await host.runProofScript({
    ...{ oracle: 'xss_stored', script: SCRIPT, timeoutMs: 25_000 },
  })
  return { out, app, counters }
}

describe('a payload planted through the page UI (real Chromium, real round custody)', () => {
  it('confirms on the vulnerable app: the viewer twin rendered before the write', async t => {
    if (prover.gap() !== null) return t.skip(prover.gap() ?? '')
    const { out, app, counters } = await prove(t, false)
    const dump = JSON.stringify({ out, hits: app.hits }, null, 1)
    assert.equal(out.confirmed, true, dump)
    // Bob's setup read, then the host's render of his twin, both ahead of alice's write.
    assert.deepEqual(app.hits.slice(0, 3), ['bob GET', 'bob GET', 'alice POST'], dump)
    assert.ok(!counters.some(c => c.includes('prewrite_twin_dropped')), dump)
  })

  it('never confirms on the escaping clean twin (0 FP)', async t => {
    if (prover.gap() !== null) return t.skip(prover.gap() ?? '')
    const { out, app } = await prove(t, true)
    const dump = JSON.stringify({ out, hits: app.hits }, null, 1)
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.reasonCode, 'binding_not_invoked', dump)
  })
})
