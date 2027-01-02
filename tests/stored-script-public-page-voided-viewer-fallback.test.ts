/**
 * A stored script on a public page, seen by an account that names no check page. The host cannot tell that account's
 * living session from a dead one there, so its views count for nobody (`voidSessionGaps`). The page shows the script to a
 * visitor without any credential too, and that visitor's own pre-write twin and view must carry the proof.
 *
 * Real loopback Chromium over the production spine (`createSeamScanRuntime` -> real broker -> `CodingProveHost` ->
 * untouched kernel). Defensive QA verification only: a synthetic app and a benign execution canary.
 */
import assert from 'node:assert/strict'
import { before, describe, it, type TestContext } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { nonceReflectionOf } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import { SESSION_GAP_VOIDED } from '../src/server/verify/coding-prove/prove-session-gap.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ALICE_SID = 'sid-alice-5d20c7'
const escapeHtml = (s: string): string => s.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)

interface AppOptions {
  /** The page prints stored comments as text. */
  readonly isEscaped?: boolean
  /** Who `/feed` answers: everybody, or any caller that sends a cookie, dead or alive. */
  readonly feed?: 'public' | 'any_cookie'
  /** Alice is an administrator, and nobody else may write. */
  readonly isAdminOnly?: boolean
}

/** `/feed` shows every comment; what `GET /draft` was sent shows there too, to callers without a cookie only. */
async function open(t: TestContext, options: AppOptions) {
  const { isEscaped = false, feed = 'public', isAdminOnly = false } = options
  const comments: string[] = []
  const drafts: string[] = []
  const guestViews: number[] = []
  const app = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const url = new URL(req.url ?? '/', 'http://app-a.example')
    const html = (status: number, body: string): void =>
      void res
        .writeHead(status, { 'content-type': 'text/html; charset=utf-8' })
        .end(`<!doctype html><html><head><title>Feed</title></head><body>${body}</body></html>`)
    if (url.pathname === '/api/comments' && req.method === 'POST') {
      if (isAdminOnly && req.headers.cookie !== `sid=${ALICE_SID}`) return html(403, 'admins only')
      comments.push(String((JSON.parse(raw) as { text: unknown }).text))
      return void res.writeHead(201, { 'content-type': 'application/json' }).end('{"id":1}')
    }
    if (url.pathname === '/draft') {
      drafts.push(url.searchParams.get('q') ?? '')
      return html(200, 'ok')
    }
    if (url.pathname !== '/feed') return html(404, 'not found')
    const isGuest = req.headers.cookie === undefined
    if (isGuest) guestViews.push(feed === 'public' ? 200 : 401)
    if (isGuest && feed === 'any_cookie') return html(401, 'sign in')
    const shown = [...comments, ...(isGuest ? drafts : [])]
    html(200, `<ul>${shown.map(c => `<li>${isEscaped ? escapeHtml(c) : c}</li>`).join('')}</ul>`)
  })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    browser: true,
    personas: {
      alice: {
        cookies: { sid: ALICE_SID },
        tenant: 'tenant-a',
        role: isAdminOnly ? 'admin' : 'member',
      },
      bob: { cookies: { sid: 'sid-bob-81fe3a' }, tenant: 'tenant-a', role: 'member' },
    },
  })
  t.after(() => rt.dispose())
  return { rt, guestViews }
}

/** The refused request puts the viewer's session in doubt, whatever the page itself asks for. */
const LIVE_VIEW = `const page = await kovo.user('bob').newPage()
await page.goto('/feed')
await kovo.user('bob').fetch('/missing')`

const scriptOf = ({ writer = 'alice', view = LIVE_VIEW, first = '' } = {}): string => `
const n = kovo.mint('browserExecNonce')
const text = '<img src=x onerror="__kovoAttestExecution(\\'' + n + '\\')">'
const writer = kovo.user('${writer}')
await writer.fetch('/feed')
await kovo.user('bob').fetch('/feed')
${first}
await writer.fetch('/api/comments', { method: 'POST', json: { text } })
${view}`

let gap: string | null = null
before(async () => {
  try {
    const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
    await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
  } catch (err) {
    gap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})

async function prove(t: TestContext, options: AppOptions, script: string) {
  const { rt, guestViews } = await open(t, options)
  const out = await rt.kernel.runProofScript({ oracle: 'xss_stored', script })
  const counters = rt.counters()
  const isVoided = (counters[SESSION_GAP_VOIDED] ?? 0) > 0
  return {
    out,
    guestViews,
    isVoided,
    fallback: counters['coding_prove.browser_render_sweep.probe_supplied'] ?? 0,
  }
}

describe('a stored script on a public page whose signed-in viewer was voided', () => {
  it('TP: confirms through the visitor without a credential', async t => {
    if (gap) return t.skip(gap)
    const { out, guestViews, isVoided, fallback } = await prove(t, {}, scriptOf())
    assert.ok(isVoided, "the viewer's session was voided")
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(fallback > 0, 'the visitor supplied the judged view')
    assert.ok(guestViews.length >= 2, 'the visitor saw the page before and after the write')
  })

  const rejected: readonly (readonly [string, AppOptions, string, string])[] = [
    ['the page prints the comment as text', { isEscaped: true }, scriptOf(), 'binding_not_invoked'],
    [
      'the page is closed to a visitor without a cookie',
      { feed: 'any_cookie' },
      scriptOf(),
      'writer_viewer_persona_unattested',
    ],
    [
      'the script already ran for the visitor before the write',
      {},
      scriptOf({ first: `await writer.fetch('/draft?q=' + encodeURIComponent(text))` }),
      'clean_twin_fired',
    ],
    // The broker attests the write carried no credential, so its writer is a known `anon` and passes the writer check. The
    // voided viewer then names nobody, and the visitor cannot stand in: writer and visitor may be one person.
    ['the writer is nobody', {}, scriptOf({ writer: 'anonymous' }), 'viewer_not_attested_persona'],
    [
      'the writer is an administrator',
      { isAdminOnly: true },
      scriptOf(),
      'xss_stored_privileged_writer',
    ],
  ]
  for (const [name, options, script, code] of rejected)
    it(`clean twin: ${name}`, async t => {
      if (gap) return t.skip(gap)
      const { out, isVoided } = await prove(t, options, script)
      assert.ok(isVoided, "the viewer's session was voided")
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, code, JSON.stringify(out))
    })

  it('a page that refuses the visitor leaves the refutation by the signed-in viewer whole', async t => {
    if (gap) return t.skip(gap)
    const options = { isEscaped: true, feed: 'any_cookie' } as const
    const { out, guestViews } = await prove(t, options, scriptOf({ view: '' }))
    assert.equal(out.confirmed, false)
    if (out.confirmed !== false) return
    assert.equal(out.reasonCode, 'binding_not_invoked', JSON.stringify(out))
    assert.equal(nonceReflectionOf(out), 'absent', JSON.stringify(out))
    assert.deepEqual([...new Set(guestViews)], [401], 'the visitor was refused before the write')
  })
})
