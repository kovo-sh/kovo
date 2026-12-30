/**
 * Rung-1 (<5s) guard: once a render with its own pre-write twin executes, the sweep stops, so pages the run merely
 * loaded cannot spend the settlement clock and drop the confirmation it already holds.
 *
 * Alice posts a comment that `/comments` prints. Bob reads that page in the proof round; earlier in the run he opened two
 * tabs of a dashboard that never settles.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'

import { nonceReflectionOf } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import { escapeHtml, renderSweepApp, TICKING, verbatim } from './helpers/render-sweep-app.ts'

/** The round clock, scaled down from the 30s default: a page that never settles takes all but 1s of whatever is left. */
const ROUND_TIMEOUT_MS = 2_500

async function prove(t: TestContext, print: (text: string) => string) {
  let comment = 'plain comment'
  const { host, visits } = await renderSweepApp(t, {
    runId: 'render-sweep-tail-after-paired-execution',
    personas: ['alice', 'bob'],
    roundTimeoutMs: ROUND_TIMEOUT_MS,
    answer: ({ method, path, body }) => {
      if (method === 'POST') {
        comment = String((JSON.parse(body) as { text: unknown }).text)
        return { status: 201, body: '{"ok":true}', headers: { 'content-type': 'application/json' } }
      }
      return { status: 200, body: path === '/comments' ? `<p>${print(comment)}</p>` : TICKING }
    },
  })
  const explored = await host.runExploreScript({
    script: `
  await kovo.user('bob').fetch('/dashboard?tab=today')
  await kovo.user('bob').fetch('/dashboard?tab=week')`,
  })
  assert.equal(explored.ok, true, JSON.stringify(explored))
  const out = await host.runProofScript({
    oracle: 'xss_stored',
    timeoutMs: ROUND_TIMEOUT_MS,
    script: `
  const n = kovo.mint('browserExecNonce')
  await kovo.user('bob').fetch('/comments')
  const text = '<script>__kovoAttestExecution("' + n + '")</script>'
  await kovo.user('alice').fetch('/comments', { method: 'POST', json: { text } })`,
  })
  return { out, visits, seen: `visits=${JSON.stringify(visits)} out=${JSON.stringify(out)}` }
}

describe('render sweep: a twin-paired execution ends it', { concurrency: true }, () => {
  it('TP twin: confirms, and opens no page after the hit', async t => {
    const { out, visits, seen } = await prove(t, verbatim)
    assert.equal(out.confirmed, true, seen)
    assert.equal(visits[0], 'bob /comments', 'the page the round read gets its twin first')
    assert.equal(visits.at(-1), 'bob /comments', seen)
    // Its first tab spent the capture's clock; the second would have spent the write's.
    assert.equal(visits.includes('bob /dashboard?tab=week'), false, seen)
  })

  it('clean twin: the page escapes the comment, so nothing confirms or is called absent', async t => {
    const { out, seen } = await prove(t, escapeHtml)
    assert.equal(out.confirmed, false, seen)
    if (out.confirmed === false) assert.notEqual(nonceReflectionOf(out), 'absent', seen)
  })
})
