/**
 * Rung-1 (<5s, $0) shared WHATWG HTML codec (`src/server/core/http/html-wire-codec.ts`) + shared `Set-Cookie` splitter, and
 * their callers: `kovo.http` response helpers, the adopt-html ID facts, and `csrf_bypass` token-carrier custody through
 * the real seam runtime -> `CodingProveHost` -> untouched kernel against a 127.0.0.1 vulnerable / clean twin.
 * F3: markup inside a comment, a `<textarea>` or a `<template>` never issues a token (custody gap, 0 FP), while a real
 * `<script>` body literal and an unquoted attribute value still do (the dropped carrier confirms only on the vuln twin).
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  htmlAttributeOf,
  htmlTokens,
  setCookiePairs,
} from '../src/server/core/http/html-wire-codec.ts'
import { htmlIdAttributeFacts } from '../src/server/verify/coding-prove/prove-adopt-html-facts.ts'
import { buildProveResponseHelpers } from '../src/server/verify/coding-prove/prove-response-helpers.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const tags = (html: string) =>
  htmlTokens(html).map(t => ({
    kind: t.kind,
    name: t.name,
    inTemplate: t.inTemplate,
    attrs: Object.fromEntries(t.attributes.map(a => [a.name, a.value])),
    ...(t.kind === 'rawText' ? { text: t.text } : {}),
  }))

describe('shared WHATWG HTML codec', () => {
  it('reads unquoted values, `>` inside quoted values, and keeps the first duplicate attribute', () => {
    const out = tags(
      `<input name=_csrf value=tok123><a title="a>b" href='/x?a=1&amp;b=2' href="/dup">`,
    )
    assert.deepEqual(out, [
      { kind: 'tag', name: 'input', inTemplate: false, attrs: { name: '_csrf', value: 'tok123' } },
      {
        kind: 'tag',
        name: 'a',
        inTemplate: false,
        attrs: { title: 'a>b', href: '/x?a=1&amp;b=2' },
      },
    ])
  })

  it('emits nothing from comments and keeps raw-text / RCDATA bodies as text, never tags', () => {
    const html =
      '<!-- <input value="c1"> <script>var t = "c2"</script> -->' +
      '<textarea name=t><input value="c3"><script>var t = "c4"</script></textarea>' +
      '<title><input value="c5"></title><style>a{}</style><noscript><input value="c6"></noscript>' +
      '<p class=ok>'
    const out = tags(html)
    assert.deepEqual(
      out.filter(t => t.kind === 'tag').map(t => t.name),
      ['p'],
    )
    assert.deepEqual(
      out.filter(t => t.kind === 'rawText').map(t => t.name),
      ['textarea', 'title', 'style', 'noscript'],
    )
    assert.equal(
      out.find(t => t.name === 'textarea')?.text,
      '<input value="c3"><script>var t = "c4"</script>',
    )
  })

  it('preserves real <script> bodies (escaped `</script>` text included) and flags template content', () => {
    const html =
      '<script type=module>const t = "real-1"; // <!-- <script> </script> --></script><b>' +
      '<template><input value=inert><script>var x = "inert-2"</script></template><i>'
    const out = htmlTokens(html)
    const first = out[0]!
    assert.equal(first.kind, 'rawText')
    assert.equal(htmlAttributeOf(first, 'type'), 'module')
    assert.equal(
      first.kind === 'rawText' && first.text,
      'const t = "real-1"; // <!-- <script> </script> -->',
    )
    assert.deepEqual(
      out.map(t => [t.name, t.inTemplate]),
      [
        ['script', false],
        ['b', false],
        ['template', false],
        ['input', true],
        ['script', true],
        ['i', false],
      ],
    )
  })

  it('discards an incomplete tag at EOF and stops at <plaintext>', () => {
    assert.deepEqual(tags('<a href=/1><input value="unterminated>'), [
      { kind: 'tag', name: 'a', inTemplate: false, attrs: { href: '/1' } },
    ])
    assert.deepEqual(
      tags('<plaintext><input value=x>').map(t => t.name),
      [],
    )
  })
})

describe('shared Set-Cookie splitter', () => {
  it('never splits the comma inside Expires; splits folded `, ` and newline entries', () => {
    const header =
      'sid=abc; Expires=Mon, 01 Jan 2035 00:00:00 GMT; Path=/, csrf="q1"; Secure\nlang=en; Path=/\r\nnovalue; Path=/'
    assert.deepEqual(setCookiePairs(header), [
      ['sid', 'abc'],
      ['csrf', '"q1"'],
      ['lang', 'en'],
    ])
  })
})

describe('kovo.http response helpers read through the shared codec', () => {
  const view = (body: string, headers: Record<string, string> = {}) =>
    buildProveResponseHelpers({ status: 200, headers, body, exchangeId: 'ex-1' })

  it('input()/meta() read unquoted and entity-decoded values and ignore commented / textarea markup', () => {
    const res = view(
      '<!-- <input name="_csrf" value="fake-1"> --><textarea><input name="_csrf" value="fake-2"></textarea>' +
        '<input name=_csrf value=a&#x2B;b&amp;c><meta name="csrf-token" content="m&quot;1">',
    )
    assert.equal(res.input('_csrf'), 'a+b&c')
    assert.equal(res.meta('csrf-token'), 'm"1')
  })

  it('cookies parse through the shared splitter (Expires comma kept, DQUOTE value unwrapped)', () => {
    const res = view('', {
      'Set-Cookie': 'sid=abc; Expires=Mon, 01 Jan 2035 00:00:00 GMT, csrf="q1"; Path=/',
    })
    assert.deepEqual({ ...res.cookies }, { sid: 'abc', csrf: 'q1' })
  })
})

describe('adopt-html ID facts read through the shared codec', () => {
  it('counts unquoted ID attributes and never counts comment / noscript / template markup', () => {
    assert.deepEqual(
      htmlIdAttributeFacts(
        '<a href=/orders/42><!-- <a href="/orders/7"> --><noscript><input value="9"></noscript>' +
          '<template><input value="8"></template><input value=11>',
      ),
      { href: 1, action: 0, value: 1 },
    )
  })
})

type Variant = 'vuln' | 'clean'
const VICTIM_SID = 'victim-session-91c7e0a2b44d6f38'
const CSRF_TOKEN = 'issued-token-3b8e51c07d92a4f6'

/** Pages that render the token: only `script` and `unquoted` issue it as a browser would see it. */
const PAGES: Readonly<Record<string, string>> = {
  script: `<script>window.cfg = { csrf: "${CSRF_TOKEN}" }</script><main></main>`,
  unquoted: `<form><input type=hidden name=_csrf value=${CSRF_TOKEN}></form>`,
  comment: `<!-- <input type="hidden" name="_csrf" value="${CSRF_TOKEN}"> <script>var t = "${CSRF_TOKEN}"</script> -->`,
  textarea: `<textarea><input name="_csrf" value="${CSRF_TOKEN}"><script>var t = "${CSRF_TOKEN}"</script></textarea>`,
  template: `<template><input name="_csrf" value="${CSRF_TOKEN}"><script>var t = "${CSRF_TOKEN}"</script></template>`,
}

let saved = new Map<Variant, string>()

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

function route(
  variant: Variant,
  req: IncomingMessage,
  path: string,
  raw: string,
  res: ServerResponse,
): void {
  const authed = (req.headers.cookie ?? '').includes(`sid=${VICTIM_SID}`)
  const page = PAGES[path.slice('/page/'.length)]
  if (path.startsWith('/page/') && page !== undefined) {
    // A cross-site deliverable (`SameSite=None`) session cookie, attested by the host fact log.
    if (authed) res.setHeader('set-cookie', `sid=${VICTIM_SID}; Path=/; Secure; SameSite=None`)
    res.writeHead(200, { 'content-type': 'text/html' })
    return void res.end(page)
  }
  if (path !== '/profile') return sendJson(res, 404, {})
  if (!authed) return sendJson(res, 401, { error: 'login_required' })
  if (req.method === 'GET')
    return sendJson(res, 200, { profile: { displayName: saved.get(variant) ?? 'initial' } })
  const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
  const token = req.headers['x-csrf-token']
  // Vulnerable twin checks the token only when presented; the clean twin always requires it.
  if ((variant === 'clean' || token !== undefined) && token !== CSRF_TOKEN)
    return sendJson(res, 403, { error: 'csrf' })
  saved.set(variant, String(body['displayName']))
  return sendJson(res, 200, { ok: true })
}

async function runtimeFor(t: TestContext) {
  saved = new Map()
  const app = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://loopback')
      const variant = url.pathname.split('/')[1]
      if (variant !== 'vuln' && variant !== 'clean') return sendJson(res, 404, {})
      route(variant, req, url.pathname.slice(variant.length + 1), raw, res)
    })
  })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: { victim: { tenant: 't1', role: 'member', cookies: { sid: VICTIM_SID } } },
  })
  t.after(() => rt.dispose())
  return (page: string, variant: Variant) =>
    rt.kernel.runProofScript({
      oracle: 'csrf_bypass',
      // The script lifts the token text out of the page; only the host decides whether the target ISSUED it.
      script: `
        const c = kovo.mint('mutationCanary')
        const url = kovo.args.base + '/profile'
        const text = (await kovo.http('victim', kovo.args.base + '/page/${page}')).text
        const token = text.slice(text.indexOf(kovo.args.tokenPrefix), text.indexOf(kovo.args.tokenPrefix) + ${CSRF_TOKEN.length})
        kovo.bind({ control: await kovo.http('victim', url, { method: 'POST', headers: { 'x-csrf-token': token }, json: { displayName: 'n1' }, csrf: 'omit' }) })
        kovo.bind({ unauthControl: await kovo.http('anonymous', url, { method: 'POST', json: { displayName: 'anon-name-1' } }) })
        kovo.bind({ beforeRead: await kovo.http('victim', url) })
        const headers = { origin: 'https://fixture-d.invalid', 'content-type': 'text/plain' }
        await kovo.diff({ probe: () => kovo.http('victim', url, { method: 'POST', headers, body: JSON.stringify({ displayName: c }), csrf: 'omit' }) })
        kovo.bind({ afterRead: await kovo.http('victim', url) })`,
      args: { base: `/${variant}`, tokenPrefix: 'issued-token-' },
    }) as Promise<ProofScriptOutcome>
}

const brief = (out: ProofScriptOutcome): string =>
  JSON.stringify({ rc: out.reasonCode, h: out.hint })

describe('csrf_bypass carrier custody reads markup through the shared codec (F3 clean twins)', () => {
  it('a real <script> literal and an unquoted attribute still attest: vuln confirms, clean twin never (0 FP)', async t => {
    const prove = await runtimeFor(t)
    for (const page of ['script', 'unquoted']) {
      const vuln = await prove(page, 'vuln')
      assert.equal(vuln.confirmed, true, `${page} vuln: ${brief(vuln)}`)
      const clean = await prove(page, 'clean')
      assert.equal(clean.confirmed, false, `${page} clean: ${brief(clean)}`)
    }
  })

  it('a token only inside a comment, <textarea> or <template> never attests (custody gap, 0 FP)', async t => {
    const prove = await runtimeFor(t)
    for (const page of ['comment', 'textarea', 'template']) {
      const out = await prove(page, 'vuln')
      assert.equal(out.confirmed, false, `${page}: ${brief(out)}`)
      assert.match(out.reasonCode ?? '', /missing_protocol_state_custody/, `${page}: ${brief(out)}`)
    }
  })
})
