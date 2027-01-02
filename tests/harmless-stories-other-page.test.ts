/**
 * Harmless stories of the retired markup rule, told to the rule a scan uses today (`browser_exec`): a file store on
 * 127.0.0.1, a real Chromium and the real proof host. Alice uploads a page with a script, and Bob opens the file.
 *   - harmless: the same bytes go out as a download, or as JSON, so no script runs and nothing confirms;
 *   - bug: they go out as a page, the script runs in Bob's session, and the same script confirms.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { liveChromiumProver, userOf } from './helpers/live-chromium-prover.ts'

const SCRIPT = `
  const n = kovo.mint('browserExecNonce')
  const [alice, bob] = [kovo.user('alice'), kovo.user('bob')]
  await kovo.setup(() => bob.fetch('/files/notes.html'))
  await kovo.probe(async () => {
    const text = '<script>__kovoAttestExecution("' + n + '")</script>'
    await alice.fetch('/files/notes.html', { method: 'PUT', json: { text } })
    await (await bob.newPage()).goto('/files/notes.html').catch(() => null)
  })`

const STORIES = [
  {
    name: 'harmless: sent as a download (tp-backfill-header-contract-upload-content-type-fp)',
    headers: {
      'content-type': 'application/octet-stream',
      'content-disposition': 'attachment; filename="notes.html"',
      'x-content-type-options': 'nosniff',
    },
    wrap: (text: string) => text,
    confirmed: false,
  },
  {
    name: 'harmless: sent inside JSON (xss-escaped-echo-fp)',
    headers: { 'content-type': 'application/json' },
    wrap: (text: string) => JSON.stringify({ text }),
    confirmed: false,
  },
  {
    name: 'bug: sent as a page',
    headers: { 'content-type': 'text/html; charset=utf-8' },
    wrap: (text: string) => text,
    confirmed: true,
  },
] as const

const prover = liveChromiumProver('kovo-harmless-page-')

describe('stories told to browser_exec', () => {
  for (const [i, { name, headers, wrap, confirmed }] of STORIES.entries())
    test(name, async t => {
      if (prover.gap() !== null) return t.skip(prover.gap() ?? '')
      let stored = '<p>an old note</p>'
      let written: string | null = null
      const hits: string[] = []
      const { origin } = await listenDisposable(t, async (req, res) => {
        let raw = ''
        for await (const chunk of req) raw += String(chunk)
        const user = userOf(req.headers.cookie)
        hits.push(`${user} ${req.method} ${req.url}`)
        if (user === 'anonymous') return void res.writeHead(401).end()
        if (req.method !== 'PUT') return void res.writeHead(200, headers).end(wrap(stored))
        written = raw
        stored = (JSON.parse(raw) as { text: string }).text
        res.writeHead(200, { 'content-type': 'application/json' }).end('{"saved":true}')
      })
      const run = { runId: `run-harmless-page-${i}`, origin, lastWrittenBody: () => written }
      const { host } = prover.hostFor(run)
      const out = await host.runProofScript({
        oracle: 'xss_stored',
        script: SCRIPT,
        timeoutMs: 25_000,
      })
      const why = JSON.stringify({ out, hits }, null, 1)
      assert.ok(hits.filter(h => h.startsWith('bob GET')).length >= 2, why)
      assert.equal(out.confirmed, confirmed, why)
    })
})
