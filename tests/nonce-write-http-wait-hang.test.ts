/**
 * A page that never settles must not keep a planting write off the wire (real Chromium, real round custody, untouched
 * kernel, loopback app).
 *
 * Bob's pages render as clean twins before Alice's nonce-carrying write leaves. `/live` holds an event request open, so
 * it never settles. The script also has a slow request in flight, which stops the round clock: on that clock alone the
 * hung page could take its whole visit without any of it being spent.
 */
import assert from 'node:assert/strict'
import type { ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'

import { listenDisposable } from './helpers/disposable.ts'
import { liveChromiumProver, userOf } from './helpers/live-chromium-prover.ts'

const ROUND_TIMEOUT_MS = 4_500
const HOLDS_A_REQUEST = `<script>fetch('/events')</script>`

interface AppOptions {
  readonly escapes: boolean
  /** Pages that hold `/events` open: until the plant arrives, or for good. */
  readonly hangs?: { readonly paths: readonly string[]; readonly until: 'planted' | 'never' }
}

async function startApp(t: TestContext, { escapes, hangs }: AppOptions) {
  const posts = ['a plain first post']
  const writes: { readonly body: string; readonly at: number }[] = []
  const held: ServerResponse[] = []
  const planted = () => writes.some(w => w.body.includes('__kovoAttestExecution'))
  const { origin } = await listenDisposable(t, async (req, res) => {
    const { pathname } = new URL(req.url ?? '/', 'http://app.test')
    let body = ''
    for await (const chunk of req) body += String(chunk)
    if (userOf(req.headers.cookie) === 'anonymous') return void res.writeHead(401).end()
    if (req.method === 'POST') {
      writes.push({ body, at: Date.now() })
      posts.push((JSON.parse(body) as { text: string }).text)
      if (planted()) for (const waiting of held.splice(0)) waiting.end('done')
      const headers = { 'content-type': 'application/json' }
      return void res.writeHead(201, headers).end(JSON.stringify({ id: posts.length }))
    }
    if (pathname === '/events' || pathname === '/slow') {
      res.writeHead(200, { 'content-type': 'text/plain' })
      const forGood = pathname === '/events' && hangs?.until === 'never'
      if (planted() && !forGood) return void res.end('done')
      res.write('waiting ')
      if (!forGood) held.push(res)
      return
    }
    const one = /^\/posts\/(\d+)$/.exec(pathname)
    const shown = one ? posts.slice(Number(one[1]) - 1, Number(one[1])) : posts
    const items = shown.map(p => `<li>${escapes ? p.replaceAll('<', '&lt;') : p}</li>`).join('')
    const hold = hangs?.paths.includes(pathname) ? HOLDS_A_REQUEST : ''
    res
      .writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      .end(`<!doctype html><title>posts</title>${pathname === '/live' ? '' : items}${hold}`)
  })
  return { origin, writes }
}

const prover = liveChromiumProver('kovo-p88-')
let runs = 0

async function prove(t: TestContext, opts: AppOptions, script: string) {
  const app = await startApp(t, opts)
  const { host, counters } = prover.hostFor({
    runId: `run-p88-${++runs}`,
    origin: app.origin,
    lastWrittenBody: () => app.writes.at(-1)?.body ?? null,
  })
  const out = await host.runProofScript({
    ...{ oracle: 'xss_stored', script, timeoutMs: ROUND_TIMEOUT_MS },
  })
  const [plain, nonced] = app.writes
  const dump = JSON.stringify({ out, writes: app.writes, counters }, null, 1)
  assert.ok(plain && nonced, `both writes reached the app: ${dump}`)
  return { out, dump, heldMs: nonced.at - plain.at }
}

/** Bob reads `paths`; Alice posts plain text, then the payload while a slow request of the script is in flight. */
const plantAfterReading = (...paths: readonly string[]) => `
  const n = kovo.mint('browserExecNonce')
  const [alice, bob] = [kovo.user('alice'), kovo.user('bob')]
  for (const path of ${JSON.stringify(paths)}) await bob.fetch(path)
  await alice.fetch('/posts', { method: 'POST', json: { text: 'a plain second post' } })
  const slow = bob.fetch('/slow')
  const text = '<script>__kovoAttestExecution("' + n + '")</script>'
  await alice.fetch('/posts', { method: 'POST', json: { text } })
  await slow`

/** Bob reads the plain record `/posts/2`; Alice's plant creates `/posts/3`, which Bob then opens. */
const PLANT_NEW_RECORD = `
  const n = kovo.mint('browserExecNonce')
  const [alice, bob] = [kovo.user('alice'), kovo.user('bob')]
  await kovo.setup(async () => {
    const made = await alice.fetch('/posts', { method: 'POST', json: { text: 'harmless sibling' } })
    await bob.fetch('/posts/' + (await made.json()).id)
  })
  await kovo.probe(async () => {
    const text = '<script>__kovoAttestExecution("' + n + '")</script>'
    const made = await alice.fetch('/posts', { method: 'POST', json: { text } })
    const page = await bob.newPage()
    await page.goto('/posts/' + (await made.json()).id)
  })`

const chromiumIt = (name: string, body: (t: TestContext) => Promise<void>) =>
  it(name, async t => (prover.gap() === null ? body(t) : t.skip(prover.gap() ?? '')))

describe('a hung twin page and the planting write', { concurrency: true }, () => {
  const HUNG_SIBLING = { paths: ['/live'], until: 'never' } as const

  chromiumIt('the write leaves within half the round, and the settled page confirms', async t => {
    const app = { escapes: false, hangs: HUNG_SIBLING }
    const { out, dump, heldMs } = await prove(t, app, plantAfterReading('/live', '/posts'))
    assert.ok(heldMs < ROUND_TIMEOUT_MS / 2, `held ${heldMs}ms: ${dump}`)
    assert.equal(out.confirmed, true, dump)
  })

  chromiumIt('clean twin: the escaping app is refuted, never confirmed', async t => {
    const app = { escapes: true, hangs: { paths: ['/live'], until: 'planted' } } as const
    const { out, dump, heldMs } = await prove(t, app, plantAfterReading('/live', '/posts'))
    assert.ok(heldMs < ROUND_TIMEOUT_MS / 2, `held ${heldMs}ms: ${dump}`)
    assert.deepEqual([out.confirmed, out.reasonCode], [false, 'binding_not_invoked'], dump)
  })

  chromiumIt('a twin that never settled fails closed, though the page executes later', async t => {
    const app = { escapes: false, hangs: { paths: ['/posts'], until: 'planted' } } as const
    const { out, dump, heldMs } = await prove(t, app, plantAfterReading('/posts'))
    assert.ok(heldMs < ROUND_TIMEOUT_MS * 0.6, `held ${heldMs}ms: ${dump}`)
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.reasonCode, 'browser_exec_twin_hydration_unsettled', dump)
  })
})

describe('a create-only route and its harmless sibling', { concurrency: true }, () => {
  chromiumIt('the settled sibling is the clean twin of the created page', async t => {
    const { out, dump } = await prove(t, { escapes: false }, PLANT_NEW_RECORD)
    assert.equal(out.confirmed, true, dump)
  })

  chromiumIt('clean twin: the escaping app never confirms', async t => {
    const { out, dump } = await prove(t, { escapes: true }, PLANT_NEW_RECORD)
    assert.equal(out.confirmed, false, dump)
  })

  chromiumIt('a sibling that never settled fails closed', async t => {
    const app = { escapes: false, hangs: { paths: ['/posts/2'], until: 'never' } } as const
    const { out, dump } = await prove(t, app, PLANT_NEW_RECORD)
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.reasonCode, 'browser_exec_twin_hydration_unsettled', dump)
  })
})
