/**
 * SDK v2 W0: `user.newPage()` is standard Playwright, and proves what `kovo.browser.visit` proves.
 *
 * Real loopback Chromium over the production spine (`createSeamScanRuntime` -> real broker -> `CodingProveHost` ->
 * untouched kernel); every app has a vulnerable and a clean (escaping) build.
 *   (a) title / clear / all / filter / console / page errors / `buffer` uploads / history work, and leak no secret;
 *   (b) page code (`evaluate`, `addInitScript`, `context`, ...) is refused at run time with a runnable replacement, and
 *       a misspelled option is refused before any round runs;
 *   (c) reflected, DOM and stored execution confirm through `newPage()`; the escaped builds reject
 *       `binding_not_invoked`; an uncontrolled, always-executing or driven page never confirms.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, rmSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { join } from 'node:path'
import { before, describe, it, type TestContext } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import {
  deniedPageMethodMessage,
  KOVO_PAGE_POLICY,
  renderKovoPagePolicyDts,
} from '../src/server/verify/coding-prove/prove-page-policy.ts'
import { checkProofTypeScript } from '../src/server/verify/coding-prove/prove-ts-check.ts'
import { proveTypeSurface } from '../src/server/verify/coding-prove/prove-type-surface.ts'
import { PAGE_FORM_WRITE_RECIPE } from '../src/server/verify/coding-prove/sdk-docs-recipes.ts'
import { UNBOUND_PERSONAS } from '../src/server/verify/coding-prove/sdk-persona-ids.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ALICE_SID = 'sid-alice-pageparity-7c1e93'
const PERSONAS = {
  alice: { cookies: { sid: ALICE_SID }, tenant: 'tenant-a', role: 'member' },
  bob: { cookies: { sid: 'sid-bob-pageparity-4f9a02' }, tenant: 'tenant-a', role: 'member' },
} as const

const escapeHtml = (s: string): string => s.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)
const doc = (title: string, body: string): string =>
  `<!doctype html><html><head><title>${title}</title></head><body>${body}</body></html>`

type Build = 'vulnerable' | 'clean'

/** The loopback app: `/search` reflects `q`, `/app/` routes on its fragment, `/feed` renders stored comments. */
function appOf(build: Build, uploads: string[]) {
  const show = build === 'vulnerable' ? (s: string) => s : escapeHtml
  const sink = build === 'vulnerable' ? 'innerHTML' : 'textContent'
  const comments: string[] = []
  return (req: IncomingMessage, res: ServerResponse): void => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('latin1')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://loopback')
      const html = (body: string, title = 'Page') =>
        void res
          .writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
          .end(doc(title, body))
      const q = url.searchParams.get('q') ?? ''
      switch (url.pathname) {
        case '/search':
          return html(`<main>Results for ${show(q)}</main>`)
        case '/remember':
          comments.push(q)
          return html('<p>ok</p>')
        case '/replay':
          // Executes what `/remember` was sent, whatever its own `q` is: never attributable to the probe's URL.
          return html(`<main>${escapeHtml(q)}</main>${comments.at(-1) ?? ''}`)
        case '/app/':
          return html(`<main id="v"></main><script>
            const q = new URLSearchParams(location.hash.split('?')[1] || '').get('q') || ''
            document.getElementById('v').${sink} = 'Results for ' + q</script>`)
        case '/feed':
          return html(`<ul>${comments.map(c => `<li>${show(c)}</li>`).join('')}</ul>`)
        case '/api/comments':
          comments.push(String((JSON.parse(raw || '{}') as { text?: unknown }).text ?? ''))
          return void res.writeHead(201, { 'content-type': 'application/json' }).end('{"id":1}')
        case '/upload':
          uploads.push(raw)
          return void res
            .writeHead(200, { 'content-type': 'application/json' })
            .end('{"saved":true}')
        case '/widgets':
          return html(
            `<input aria-label="Name" value="old"><input type="checkbox" aria-label="Agree" checked>
            <ul><li>one <a href="#">open</a></li><li>two</li></ul><input type="file" id="f">
            <button id="send">Send</button>
            <script>document.getElementById('send').onclick = async () => {
              const file = await document.getElementById('f').files[0].text()
              const headers = { 'content-type': 'application/json' }
              await fetch('/upload', { method: 'POST', headers, body: JSON.stringify({ file }) })
            }</script>
            <script>console.log('q=' + new URLSearchParams(location.search).get('q'), '${ALICE_SID}')
            setTimeout(() => { throw new Error('boom ${ALICE_SID}') }, 0)</script>`,
            `Widgets ${escapeHtml(q)} ${ALICE_SID}`,
          )
        default:
          return void res.writeHead(404, { 'content-type': 'text/plain' }).end('not found')
      }
    })
  }
}

let gap: string | null = null
before(async () => {
  try {
    const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
    await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
  } catch (err) {
    gap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})

async function open(t: TestContext, build: Build) {
  const uploads: string[] = []
  const app = await listenDisposable(t, appOf(build, uploads))
  const rt = await createSeamScanRuntime({ target: app.origin, browser: true, personas: PERSONAS })
  t.after(() => rt.dispose())
  return { rt, uploads }
}

const PAYLOAD = `const n = kovo.mint('browserExecNonce')
const payload = '<img src=x onerror="__kovoAttestExecution(\\'' + n + '\\')">'
const alice = kovo.user('alice')
const visit = async (user, url) => {
  const page = await user.newPage()
  await page.goto(url)
}
`
const REFLECTED = `${PAYLOAD}await visit(alice, '/search?q=plain')
await visit(alice, '/search?q=' + encodeURIComponent(payload))`
const DOM = `${PAYLOAD}await visit(alice, '/app/#/s?q=plain')
await visit(alice, '/app/#/s?q=' + encodeURIComponent(payload))`
const blocksOf = (
  route: string,
): string => `${PAYLOAD}await kovo.control(() => visit(alice, '${route}?q=plain'))
await kovo.probe(() => visit(alice, '${route}?q=' + encodeURIComponent(payload)))`
const STORED = `${PAYLOAD}const bob = kovo.user('bob')
// Both principals are attested on the wire before the write, so the host can render bob's clean twin first.
await alice.fetch('/feed')
await bob.fetch('/feed')
await alice.fetch('/api/comments', { method: 'POST', json: { text: payload } })
await visit(bob, '/feed')`

describe('(c) execution proofs through user.newPage()', () => {
  for (const [oracle, form, script] of [
    ['xss_reflected', 'pages', REFLECTED],
    ['xss_reflected', 'kovo.control / kovo.probe blocks', blocksOf('/search')],
    ['xss_dom', 'pages', DOM],
    ['xss_dom', 'kovo.control / kovo.probe blocks', blocksOf('/app/#/s')],
    ['xss_stored', 'pages', STORED],
  ] as const) {
    it(`${oracle} (${form}): the vulnerable build confirms`, async t => {
      if (gap) return t.skip(gap)
      const { rt } = await open(t, 'vulnerable')
      const out = await rt.kernel.runProofScript({ oracle, script })
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.match(JSON.stringify(out.receipt), new RegExp(`"vulnClass":"${oracle}"`))
      if (oracle === 'xss_stored') return
      const counters = rt.counters()
      assert.ok((counters['coding_prove.browser_live_witness.reflected_probe_supplied'] ?? 0) > 0)
      assert.ok((counters['coding_prove.browser_exec.inert_control.silent'] ?? 0) > 0)
    })

    it(`${oracle} (${form}): the escaped clean twin rejects binding_not_invoked`, async t => {
      if (gap) return t.skip(gap)
      const { rt } = await open(t, 'clean')
      const out = await rt.kernel.runProofScript({ oracle, script })
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'binding_not_invoked', JSON.stringify(out))
    })
  }

  const rejected: readonly (readonly [name: string, script: string, code: string])[] = [
    [
      'no control page',
      `${PAYLOAD}await visit(alice, '/search?q=' + encodeURIComponent(payload))`,
      'browser_exec_clean_twin_missing',
    ],
    [
      "another user's page is no control",
      `${PAYLOAD}await visit(kovo.user('bob'), '/search?q=plain')
await visit(alice, '/search?q=' + encodeURIComponent(payload))`,
      'browser_exec_clean_twin_missing',
    ],
    [
      'a page that executes whatever its own input is',
      `${PAYLOAD}await alice.fetch('/remember?q=' + encodeURIComponent(payload))
await visit(alice, '/replay?q=plain')
await visit(alice, '/replay?q=' + encodeURIComponent(payload))`,
      'browser_exec_inert_control_fired',
    ],
    [
      'a control block of another route is no control',
      `${PAYLOAD}await kovo.control(() => visit(alice, '/feed'))
await kovo.probe(() => visit(alice, '/search?q=' + encodeURIComponent(payload)))`,
      'browser_exec_clean_twin_missing',
    ],
    [
      'a control block whose requests the script rewrote is no control',
      `${PAYLOAD}await kovo.control(async () => {
  const page = await alice.newPage()
  await page.route('**/*', r => r.continue())
  await page.goto('/search?q=plain')
})
await kovo.probe(() => visit(alice, '/search?q=' + encodeURIComponent(payload)))`,
      'browser_exec_clean_twin_missing',
    ],
    [
      'the script drove the page after the nonce URL',
      `${PAYLOAD}await visit(alice, '/search?q=plain')
const page = await alice.newPage()
await page.goto('/search?q=' + encodeURIComponent(payload))
await page.keyboard.press('Tab')`,
      'browser_exec_live_witness_self_tainted',
    ],
    [
      'the script rewrote requests with page.route',
      `${PAYLOAD}await visit(alice, '/search?q=plain')
const page = await alice.newPage()
await page.route('**/*', r => r.continue())
await page.goto('/search?q=' + encodeURIComponent(payload))`,
      'browser_exec_live_witness_self_tainted',
    ],
  ]
  it('an uncontrolled, driven or rewritten page never confirms, even on the vulnerable build', async t => {
    if (gap) return t.skip(gap)
    const { rt } = await open(t, 'vulnerable')
    for (const [name, script, code] of rejected) {
      const out = await rt.kernel.runProofScript({ oracle: 'xss_reflected', script })
      assert.equal(out.confirmed, false, `${name}: ${JSON.stringify(out)}`)
      assert.equal(out.reasonCode, code, `${name}: ${JSON.stringify(out)}`)
    }
  })
})

describe('(a) the standard page surface', () => {
  it('title, console, errors, locators, uploads and history work and leak no host secret', async t => {
    if (gap) return t.skip(gap)
    const { rt, uploads } = await open(t, 'clean')
    const scratchDir = storeScratchDir('kovo-psdk2-')
    t.after(() => rmSync(scratchDir, { recursive: true, force: true }))
    const out = await rt.kernel.runExploreScript({
      archive: {
        scratchDir,
        shared: { dir: join(scratchDir, 'shared'), containerDir: '/kovo-shared' },
        runTag: 'r1',
      },
      script: `
        const c = String(kovo.mint('victimCanary'))
        const page = await kovo.user('alice').newPage({ viewport: { width: 390, height: 844 }, locale: 'de-DE' })
        const heard = []
        page.on('console', m => heard.push(m.type() + ':' + m.text()))
        page.on('pageerror', e => heard.push('error:' + e.message))
        await page.goto('/widgets?q=' + c)
        await page.waitForLoadState('networkidle')
        const name = page.getByLabel('Name')
        await name.clear()
        const cleared = await name.inputValue()
        await name.pressSequentially('hi')
        const agree = page.getByLabel('Agree')
        const before = await agree.isChecked()
        await agree.uncheck()
        const rows = await page.locator('li').all()
        await page.locator('#f').setInputFiles({ name: 'a.txt', mimeType: 'text/plain', buffer: Buffer.from('file ' + c) })
        const [res] = await Promise.all([
          page.waitForResponse('**/upload'), page.getByRole('button', { name: 'Send' }).click(),
        ])
        const state = {
          c, title: await page.title(), heard, cleared, typed: await name.inputValue(),
          checked: [before, await agree.isChecked()], rows: rows.length, second: await rows[1].textContent(),
          texts: await page.locator('li').allTextContents(),
          has: await page.locator('li').filter({ has: page.getByRole('link') }).count(),
          hasText: await page.locator('li', { hasText: 'two' }).count(),
          hidden: await page.locator('#nope').isHidden(), enabled: await name.isEnabled(),
          body: Buffer.from(await res.body()).toString('utf8'),
          console: (await page.consoleMessages()).map(m => m.text()),
          errors: (await page.pageErrors()).map(e => e.message),
        }
        // Two rows match 'li': a page shorthand acts on the first, as Playwright's does.
        const row = await page.waitForSelector('li')
        await page.fill('[aria-label="Name"]', 'short')
        state.shorthands = [await page.textContent('li'), await page.innerText('li'), await page.getAttribute('a', 'href'),
          await row.textContent(), await name.inputValue()]
        await Promise.all([page.waitForResponse('**/upload'), page.click('button')])
        await page.goto('/search?q=second')
        await page.goBack()
        state.back = new URL(page.url()).pathname
        await page.goForward()
        state.forward = new URL(page.url()).pathname
        return state`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const r = out.returnValue as Record<string, unknown>
    const c = String(r.c)
    assert.match(c, /__KOVO_MINT_/)
    assert.ok(!JSON.stringify(r).includes(ALICE_SID), `a vault cookie leaked: ${JSON.stringify(r)}`)
    assert.ok(String(r.title).startsWith(`Widgets ${c} `), 'the minted value reads as its handle')
    const heard = r.heard as string[]
    assert.ok(
      heard.some(h => h.startsWith(`log:q=${c} `)),
      JSON.stringify(heard),
    )
    assert.ok(
      heard.some(h => h.startsWith('error:boom ')),
      JSON.stringify(heard),
    )
    assert.ok((r.console as string[]).some(m => m.startsWith(`q=${c} `)))
    assert.ok((r.errors as string[]).some(m => m.startsWith('boom ')))
    assert.deepEqual([r.cleared, r.typed, r.checked], ['', 'hi', [true, false]])
    assert.deepEqual([r.rows, r.second, r.texts], [2, 'two', ['one open', 'two']])
    assert.deepEqual([r.has, r.hasText, r.hidden, r.enabled], [1, 1, true, true])
    assert.equal(r.body, '{"saved":true}')
    assert.deepEqual(r.shorthands, ['one open', 'one open', '#', 'one open', 'short'])
    assert.deepEqual([r.back, r.forward], ['/widgets', '/search'])
    assert.equal(uploads.length, 2)
    assert.match(
      uploads[0]!,
      /^\{"file":"file (?!__KOVO_MINT_)\S+"\}$/,
      'the target received the plaintext',
    )
    // The same capture files an isolated visit writes.
    const files = readdirSync(join(scratchDir, 'browser'))
    const har = files.find(f => f.endsWith('.jsonl'))
    assert.ok(har !== undefined && files.some(f => f.endsWith('.meta.json')), files.join(', '))
    const frames = readFileSync(join(scratchDir, 'browser', har), 'utf8')
    assert.match(frames, /"method":"POST"[^\n]*\/upload/)
    assert.ok(!frames.includes(ALICE_SID), 'no vault cookie in the capture')
  })
})

describe('the documented form write', () => {
  const USERS = `const { owner, outsider } = kovo.users
if (!owner || !outsider) throw new Error('needs two tenants')\n`
  for (const clean of [false, true])
    it(`runs verbatim: ${clean ? 'the clean twin refuses the write' : 'the write lands and is left open for policy review'}`, async t => {
      if (gap) return t.skip(gap)
      let title = 'first'
      const writes: string[] = []
      const { origin } = await listenDisposable(t, async (req, res) => {
        let raw = ''
        for await (const chunk of req) raw += String(chunk)
        const by = /sid=(\w+)/.exec(req.headers.cookie ?? '')?.[1]
        const reply = (status: number, type: string, body: string) =>
          void res.writeHead(status, { 'content-type': type }).end(body)
        if (by === undefined) return reply(401, 'application/json', '{"error":"unauthorized"}')
        if (req.method === 'POST') {
          if (clean && by !== 'ann') return reply(403, 'application/json', '{"error":"forbidden"}')
          title = new URLSearchParams(raw).get('title') ?? ''
          writes.push(by)
          return reply(200, 'application/json', JSON.stringify({ id: 42, title }))
        }
        if (req.url === '/api/items/42')
          return clean && by !== 'ann'
            ? reply(404, 'application/json', '{"error":"not_found"}')
            : reply(200, 'application/json', JSON.stringify({ id: 42, title, owner: 'ann' }))
        const form = `<form method="POST" action="/items/42"><input name="title"><button type="submit">Save</button></form>`
        reply(200, 'text/html', doc('Edit', form))
      })
      const rt = await createSeamScanRuntime({
        target: origin,
        browser: true,
        personas: {
          ann: { cookies: { sid: 'ann' }, tenant: 'tenant-a', role: 'member' },
          ben: { cookies: { sid: 'ben' }, tenant: 'tenant-b', role: 'member' },
        },
      })
      t.after(() => rt.dispose())
      const script = USERS + PAGE_FORM_WRITE_RECIPE.join('\n')
      const out = await rt.kernel.runProofScript({ oracle: 'cross_tenant_write', script })
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(writes.includes('ben'), !clean, JSON.stringify(out))
      assert.equal(out.reasonCode === 'effect_policy_open', !clean, JSON.stringify(out))
      assert.equal(out.errorClass, undefined, JSON.stringify(out))
    })
})

describe('(b) refusals say what to run instead', () => {
  it('page code is refused at run time, past any type check', async t => {
    if (gap) return t.skip(gap)
    const { rt } = await open(t, 'clean')
    const out = await rt.kernel.runExploreScript({
      script: `
        const page = await kovo.user('alice').newPage()
        await page.goto('/widgets')
        const any = page as any
        const refused = {}
        for (const name of ['evaluate', 'addInitScript', 'exposeFunction', 'exposeBinding', 'setContent', 'context',
          'request', 'screenshot']) {
          try { await any[name](() => 1); refused[name] = 'RAN' } catch (e) { refused[name] = e.message }
        }
        try { await (page.locator('li') as any).evaluate(() => 1) } catch (e) { refused['locator.evaluate'] = e.message }
        return refused`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const refused = out.returnValue as Record<string, string>
    assert.equal(Object.keys(refused).length, 9)
    for (const [name, message] of Object.entries(refused)) {
      assert.match(message, /is not available in proof scripts/, name)
      assert.match(message, /`[^`]+`/, `${name} names a runnable replacement`)
    }
  })

  const refusal = (script: string): string => {
    const out = checkProofTypeScript(script, 'body', UNBOUND_PERSONAS, proveTypeSurface())
    assert.equal(out.ok, false, script)
    return out.hardErrors.map(e => e.message).join('\n')
  }
  const PAGE = `const page = await kovo.users.owner!.newPage()\n`

  it('a near-miss option key is refused before a round runs', () => {
    for (const call of [
      `page.goto('/x', { timeoutMs: 5 })`,
      `page.waitForURL('/x', { timeoutMs: 5 })`,
      `page.waitForLoadState('load', { timeoutMs: 5 })`,
      `page.waitForResponse('/x', { timeoutMs: 5 })`,
      `page.waitForRequest('/x', { timeoutMs: 5 })`,
      `page.waitForEvent('popup', { timeoutMs: 5 })`,
      `page.locator('a').click({ timeoutMs: 5 })`,
    ])
      assert.match(refusal(`${PAGE}await ${call}`), /timeoutMs[^]*'timeout'/, call)
  })

  it('names the flag, the replacement or the right receiver', () => {
    assert.match(
      refusal(`await kovo.probe(() => kovo.users.anon.fetch('/x'), { hypothesis: 'h' })`),
      /--hypothesis/,
    )
    assert.match(refusal(`${PAGE}await page.evaluate(() => 1)`), /textContent\(\)/)
    assert.match(refusal(`${PAGE}await page.hover('#a')`), /'hover' is a member of KovoLocator/)
  })

  it('standard calls pass the preflight', () => {
    const out = checkProofTypeScript(
      `${PAGE}await page.goto('/x', { timeout: 5, waitUntil: 'commit' })
page.on('console', m => console.log(m.text(), m.location().url)); page.on('pageerror', e => console.log(e.message))
page.on('dialog', d => d.accept())
await page.locator('#f').setInputFiles([{ name: 'a', mimeType: 'text/plain', buffer: Buffer.from('a') }])
await page.fill('#a', 'b')
for (const row of await page.locator('li', { hasText: /a/ }).filter({ has: page.getByText('b') }).all()) await row.isHidden()
const req = await page.waitForRequest('**/x'); console.log(req.postDataJSON()?.id, await page.title())
await kovo.users.anon.newPage({ viewport: { width: 1, height: 1 }, locale: 'de' })`,
      'body',
      UNBOUND_PERSONAS,
      proveTypeSurface(),
    )
    assert.deepEqual(out.hardErrors, [])
  })
})

describe('one policy table', () => {
  it('declares every allowed method and no refused one, except a refusal scripts catch', () => {
    const dts = renderKovoPagePolicyDts()
    for (const [key, policy] of Object.entries(KOVO_PAGE_POLICY)) {
      const denied = deniedPageMethodMessage(key)
      assert.equal(denied !== null, policy.deny !== undefined, key)
      if (policy.dts !== undefined)
        assert.ok(dts.includes(`${key.split('.').at(-1)}${policy.dts}`), key)
      else assert.ok(denied !== null, `${key} is neither declared nor refused`)
    }
    assert.equal(deniedPageMethodMessage('goto'), null)
    assert.equal(deniedPageMethodMessage('toString'), null)
    assert.match(deniedPageMethodMessage('route.fetch') ?? '', /route\.continue\(\)/)
  })
})
