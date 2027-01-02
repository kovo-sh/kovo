/**
 * Rung-1 (<5s) guard: when the script's own `control` page ran the code, a stored browser round proves nothing, even if
 * the host's extra visit (the sweep) brings a silent page of its own from before the write.
 *
 * Alice posts a comment whose harmless text carries the nonce, Bob opens the page as the tagged control, then Alice posts
 * the script. The production prove host, the sweep and the kernel run over a 127.0.0.1 app; only Chromium is a double.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'

import { renderSweepApp, verbatim } from './helpers/render-sweep-app.ts'

/** The app itself turns `run:<word>` into running code, for everybody. */
const runsHarmlessText = (text: string): string =>
  text.replace(/^run:(\S+)$/, '<script>__kovoAttestExecution("$1")</script>')

async function prove(
  t: TestContext,
  print: (text: string) => string,
  readBeforeWrite: 'bob_read_the_page' | 'nobody_read_the_page',
) {
  let comment = 'plain comment'
  const { host, visits } = await renderSweepApp(t, {
    runId: 'sweep-control-ran-the-code',
    personas: ['alice', 'bob'],
    roundTimeoutMs: 10_000,
    answer: ({ method, path, body }) => {
      if (method === 'POST') {
        comment = String((JSON.parse(body) as { text: unknown }).text)
        return { status: 201, body: '{"ok":true}', headers: { 'content-type': 'application/json' } }
      }
      return { status: 200, body: path === '/comments' ? `<p>${print(comment)}</p>` : 'home' }
    },
  })
  const out = await host.runProofScript({
    oracle: 'xss_stored',
    script: `
  const n = kovo.mint('browserExecNonce')
  const post = text => kovo.user('alice').fetch('/comments', { method: 'POST', json: { text } })
  ${readBeforeWrite === 'bob_read_the_page' ? "await kovo.user('bob').fetch('/comments')" : ''}
  await post('run:' + n)
  await kovo.control(async () => { await (await kovo.user('bob').newPage()).goto('/comments') })
  await post('<script>__kovoAttestExecution("' + n + '")</script>')`,
  })
  return { out, visits, seen: `visits=${JSON.stringify(visits)} out=${JSON.stringify(out)}` }
}

/** Bob's page before the first write (the sweep's own silent page), the control, and the swept page. */
const WITH_SWEEP_PAGE = ['bob /comments', 'bob /comments', 'bob /comments']

describe(
  'a control page that ran the code blocks the swept browser proof',
  { concurrency: true },
  () => {
    it('clean twin: it wins over the silent page of the sweep (0 FP)', async t => {
      const { out, visits, seen } = await prove(t, runsHarmlessText, 'bob_read_the_page')
      assert.deepEqual(visits, WITH_SWEEP_PAGE, seen)
      assert.equal(out.confirmed, false, seen)
      assert.equal(out.reasonCode, 'clean_twin_fired', seen)
    })

    it('TP twin: the same round with a silent control confirms', async t => {
      const { out, visits, seen } = await prove(t, verbatim, 'bob_read_the_page')
      // A confirmation is reproduced in a second round with the same three pages.
      assert.deepEqual(visits, [...WITH_SWEEP_PAGE, ...WITH_SWEEP_PAGE], seen)
      assert.equal(out.confirmed, true, seen)
    })

    it('clean twin: it blocks a round whose sweep has no page of its own (0 FP)', async t => {
      const { out, visits, seen } = await prove(t, runsHarmlessText, 'nobody_read_the_page')
      assert.deepEqual(visits, WITH_SWEEP_PAGE.slice(1), seen)
      assert.equal(out.confirmed, false, seen)
      assert.equal(out.reasonCode, 'clean_twin_fired', seen)
    })
  },
)
