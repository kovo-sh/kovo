/**
 * Rung-1 (<5s) proof: pages the viewer loaded earlier in the run, all of which settle normally, must not spend the script
 * clock the planting write still needs.
 *
 * Alice posts a comment that `/comments` prints. Bob reads that page in the proof round; earlier in the run he browsed
 * the shop's item pages. Before Alice's write leaves, the host renders Bob's pages as clean twins. Everything between
 * the script and the verdict is the production chain over a real 127.0.0.1 app; only Chromium is a double.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'

import { escapeHtml, renderSweepApp, verbatim } from './helpers/render-sweep-app.ts'

/** The round clock, scaled down from the 30s default together with the cost of one page render. */
const ROUND_TIMEOUT_MS = 1_000
/** More settled item pages than the scaled clock can render before the write; `FEW` fit easily. */
const MANY = 120
const FEW = 2

async function prove(t: TestContext, print: (text: string) => string, itemPages: number) {
  let comment = 'plain comment'
  let provedFrom = Number.POSITIVE_INFINITY
  let writeArrivedAfterMs: number | null = null
  const { host, visits } = await renderSweepApp(t, {
    runId: 'render-sweep-many-settled-pages-before-write',
    personas: ['alice', 'bob'],
    roundTimeoutMs: ROUND_TIMEOUT_MS,
    answer: ({ method, path, body }) => {
      if (method === 'POST') {
        writeArrivedAfterMs ??= Date.now() - provedFrom
        comment = String((JSON.parse(body) as { text: unknown }).text)
        return { status: 201, body: '{"ok":true}', headers: { 'content-type': 'application/json' } }
      }
      return {
        status: 200,
        body: path === '/comments' ? `<p>${print(comment)}</p>` : '<p>item</p>',
      }
    },
  })
  const explored = await host.runExploreScript({
    script: `for (let i = 1; i <= ${itemPages}; i++) await kovo.user('bob').fetch('/items/' + i)`,
  })
  assert.equal(explored.ok, true, JSON.stringify(explored))
  provedFrom = Date.now()
  const out = await host.runProofScript({
    oracle: 'xss_stored',
    timeoutMs: ROUND_TIMEOUT_MS,
    script: `
  const n = kovo.mint('browserExecNonce')
  await kovo.user('bob').fetch('/comments')
  const text = '<script>__kovoAttestExecution("' + n + '")</script>'
  await kovo.user('alice').fetch('/comments', { method: 'POST', json: { text } })`,
  })
  const seen = `writeArrivedAfterMs=${writeArrivedAfterMs} visits=${visits.length} out=${JSON.stringify(out)}`
  assert.equal(visits[0], 'bob /comments', `the page the round read gets its twin first: ${seen}`)
  return { out, seen }
}

describe(
  'render sweep: settled pages of the run leave the write its clock',
  { concurrency: true },
  () => {
    it('baseline: confirms when Bob browsed only a few item pages', async t => {
      const { out, seen } = await prove(t, verbatim, FEW)
      assert.equal(out.confirmed, true, seen)
    })

    it('TP twin: it still confirms when Bob browsed many item pages', async t => {
      const { out, seen } = await prove(t, verbatim, MANY)
      assert.equal(out.confirmed, true, seen)
    })

    it('clean twin baseline: the escaped page is judged silent, not merely unreached', async t => {
      const { out, seen } = await prove(t, escapeHtml, FEW)
      assert.equal(out.confirmed, false, seen)
      if (out.confirmed === false) assert.equal(out.reasonCode, 'binding_not_invoked', seen)
    })

    it('clean twin: the page escapes the comment, so many item pages confirm nothing', async t => {
      const { out, seen } = await prove(t, escapeHtml, MANY)
      assert.equal(out.confirmed, false, seen)
    })
  },
)
