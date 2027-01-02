/**
 * Form carriers + read-only DOM fidelity (`prove-form-carriers.ts`, `prove-dom-linkedom.ts`).
 *
 * Failure classes pinned:
 *   1. `user.fetch(..., { form: fd })` copied the realm `FormData` to `{}` at the membrane and sent an EMPTY body (a
 *      `Blob` at `form` / `query` likewise); `new URLSearchParams(fd)` iterated realm objects on the host and sent a
 *      `File` as `[object File]`. Now: one url-encoded projection of the host snapshot, a non-empty `File` fails closed.
 *   2. `{ body: fd }` over a parsed form with an unfilled `<input type=file>` was refused as `invalid_multipart`.
 *   3. HTML form-control spec drift: `form=` owners, `form.elements` vs image buttons, `datalist` barring, disabled
 *      `optgroup`s, list-box selectedness, unknown `type`s, `input` value modes / sanitization, `<textarea>` leading
 *      newline + character references, nested `<form>` start tags (ignored), exclusive radio groups.
 *   4. A non-plain realm shim no carrier reads (a realm `URL` / `TextEncoder`) at `form` / `query` / `body` was copied to
 *      `{}` and sent an EMPTY carrier; now `sandbox_api_misuse` with zero requests sent.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { describe, it } from 'node:test'
import { Script } from 'node:vm'

import {
  type CodingProveHostOptions,
  createCodingProveHost,
} from '../src/server/verify/coding-prove/index.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import { buildProveSandboxGlobals } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { INERT_PROVE_SCRIPT_GLOBALS } from './helpers/inert-prove-script-globals.ts'
import {
  ProveRoundClock,
  settleFromRealm,
} from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const LINKEDOM_MISSING = (() => {
  try {
    createRequire(import.meta.url).resolve('linkedom')
    return false
  } catch {
    return 'linkedom is not installed in node_modules (run npm ci)'
  }
})()

interface Sent {
  readonly url: string
  readonly headers: Readonly<Record<string, string>>
  readonly body: string | undefined
  readonly multipartParts: unknown
}

async function run(script: string) {
  const sent: Sent[] = []
  const send = (async (_persona: string, req: Parameters<CodingProveHostOptions['send']>[1]) => {
    sent.push({
      url: req.url,
      headers: { ...req.headers },
      body: req.body,
      multipartParts: req.multipartParts,
    })
    return { status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }
  }) as CodingProveHostOptions['send']
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'form-carriers-fidelity',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send,
  })
  const out = await host.runProofScript({ oracle: 'tenancy_canary', script })
  return { out, sent }
}

const contentType = (s: Sent): string | undefined =>
  Object.entries(s.headers).find(([k]) => k.toLowerCase() === 'content-type')?.[1]

async function inRealm(src: string): Promise<unknown> {
  const ctx = buildProveSandboxGlobals(
    Object.freeze({}),
    Object.freeze({ log: () => undefined }),
    new ProveRoundClock(liveHostRuntime),
    INERT_PROVE_SCRIPT_GLOBALS,
  )
  return settleFromRealm(ctx, new Script(`(async () => {${src}})()`).runInContext(ctx))
}

describe('user.fetch form carriers', { skip: LINKEDOM_MISSING }, () => {
  it('{ form: fd } / { query: fd } url-encode, { body: fd } is multipart; an unfilled file input is skipped', async () => {
    const { out, sent } = await run(`
      const doc = new DOMParser().parseFromString(
        '<form><input name=a value="1 2"><input type=file name=up><input name=b value=x></form>', 'text/html')
      const fd = new FormData(doc.forms[0])
      console.log(new URLSearchParams(fd).toString())
      await kovo.user('alice').fetch('/form', { method: 'POST', form: fd })
      await kovo.user('alice').fetch('/query', { query: fd })
      await kovo.user('alice').fetch('/multi', { method: 'POST', body: fd })
    `)
    assert.deepEqual(out.console?.['round1'], ['a=1+2&b=x'])
    const [form, query, multi] = sent as [Sent, Sent, Sent]
    assert.equal(sent.length, 3)
    assert.equal(contentType(form), 'application/x-www-form-urlencoded')
    assert.equal(form.body, 'a=1+2&b=x')
    assert.ok(query.url.endsWith('/query?a=1+2&b=x'), query.url)
    assert.deepEqual(multi.multipartParts, [
      { name: 'a', value: '1 2' },
      { name: 'b', value: 'x' },
    ])
  })

  it('a non-empty File in { form: fd } is sandbox_api_misuse with zero requests sent', async () => {
    const { out, sent } = await run(`
      const fd = new FormData()
      fd.append('a', '1')
      fd.append('avatar', new File(['png'], 'a.png'))
      await kovo.user('alice').fetch('/x', { method: 'POST', form: fd })
    `)
    assert.equal(out.reasonCode, 'sandbox_api_misuse')
    assert.match(
      out.hint ?? '',
      /FormData entry "avatar" is a File .* send the FormData as \{ body: fd \}/,
    )
    assert.equal(sent.length, 0)
  })

  for (const [key, value] of [
    ['form', "new URL('http://x/?a=1')"],
    ['query', "new URL('http://x/?a=1')"],
    ['body', "new URL('http://x/?a=1')"],
    ['form', 'new TextEncoder()'],
  ] as const) {
    it(`a non-plain object at ${key} (${value.split('(')[0]}) fails closed, never an empty carrier`, async () => {
      const { out, sent } = await run(
        `await kovo.user('alice').fetch('/x', { method: 'POST', ${key}: ${value} })`,
      )
      assert.equal(out.reasonCode, 'sandbox_api_misuse')
      assert.match(
        out.hint ?? '',
        /object is not a request carrier; pass a plain object, URLSearchParams or FormData/,
      )
      assert.equal(sent.length, 0)
    })
  }

  it('a plain record at form / query / body still encodes (the refusal is non-plain objects only)', async () => {
    const { out, sent } = await run(`
      await kovo.user('alice').fetch('/f', { method: 'POST', form: { a: '1' } })
      await kovo.user('alice').fetch('/q', { query: Object.assign(Object.create(null), { b: '2' }) })
      await kovo.user('alice').fetch('/j', { method: 'POST', body: [{ c: 3 }] })`)
    assert.notEqual(out.reasonCode, 'sandbox_api_misuse', out.hint ?? '')
    assert.deepEqual(
      sent.map(s => [s.url.slice(s.url.lastIndexOf('/')), s.body]),
      [
        ['/f', 'a=1'],
        ['/q?b=2', undefined],
        ['/j', '[{"c":3}]'],
      ],
    )
  })

  for (const key of ['form', 'query'] as const) {
    it(`a Blob at ${key} fails closed (never the empty carrier a plain copy sent)`, async () => {
      const { out, sent } = await run(
        `await kovo.user('alice').fetch('/x', { method: 'POST', ${key}: new Blob(['x']) })`,
      )
      assert.equal(out.reasonCode, 'sandbox_api_misuse')
      assert.match(out.hint ?? '', /a Blob \/ File has no url-encoded form/)
      assert.equal(sent.length, 0)
    })
  }

  it('new URLSearchParams(fd) throws a TypeError on a File entry (never "[object File]")', async () => {
    const out = await inRealm(`
      const fd = new FormData()
      fd.append('f', new File(['x'], 'n.txt'))
      try { return String(new URLSearchParams(fd)) } catch (e) { return e instanceof TypeError && e.message }`)
    assert.match(
      String(out),
      /^new URLSearchParams\(formData\): FormData entry "f" is a File \(1 bytes\)/,
    )
  })
})

describe('read-only DOM: HTML form-control fidelity', { skip: LINKEDOM_MISSING }, () => {
  it('form owners, form.elements, datalist, optgroup, list boxes and input value modes follow HTML', async () => {
    const out = await inRealm(`
      const html = '<div id="f2">not a form</div><form id="f2"></form>' +
        '<form id="f"><input type="image" name="img"><input type="FOO" name="u" value="v">' +
        '<input type="file" name="up" value="C:/x"><input name="t" value="a\\nb">' +
        '<input type="number" name="n" value="1e">' +
        '<input type="color" name="c" value="#ABCDEF"><input type="color" name="c2" value="red">' +
        '<input type="url" name="w" value="  http://x/  "><datalist><span><input name="dl" value="1"></span></datalist>' +
        '<select name="g"><optgroup disabled><option selected>og</option></optgroup><option>ok</option></select>' +
        '<select name="lb" size="3"><option>l1</option></select></form>' +
        '<input form="f2" name="orphan" value="1"><input form="f" name="outside" value="2">'
      const doc = new DOMParser().parseFromString(html, 'text/html')
      const form = doc.getElementById('f')
      const fd = new FormData(form)
      return JSON.stringify({
        f2: doc.getElementById('f2').tagName,
        orphan: doc.querySelector('[name=orphan]').form,
        elements: form.elements.map(e => e.name),
        entries: [...fd].map(([k, v]) => k + '=' + (typeof v === 'string' ? v : 'File')),
        type: doc.querySelector('[name=u]').type,
        file: doc.querySelector('[name=up]').value,
        option: [doc.querySelector('optgroup option').disabled, doc.querySelector('optgroup option').form === form],
      })`)
    assert.deepEqual(JSON.parse(String(out)), {
      f2: 'DIV',
      orphan: null,
      elements: ['u', 'up', 't', 'n', 'c', 'c2', 'w', 'dl', 'g', 'lb', 'outside'],
      entries: [
        'u=v',
        'up=File',
        't=ab',
        'n=',
        'c=#abcdef',
        'c2=#000000',
        'w=http://x/',
        'outside=2',
      ],
      type: 'text',
      file: '',
      option: [true, true],
    })
  })

  it('<textarea> drops ONE leading newline (CRLF / CR normalized) and decodes character references once', async () => {
    const out = await inRealm(`
      const html = '<form><textarea name="a">\\nline&amp;&lt;x&amp;lt;</textarea>' +
        '<textarea name="b">\\r\\n\\nkeep</textarea><textarea name="c">plain</textarea></form>'
      const doc = new DOMParser().parseFromString(html, 'text/html')
      return JSON.stringify([[...new FormData(doc.forms[0])], doc.querySelector('[name=a]').value])`)
    assert.deepEqual(JSON.parse(String(out)), [
      [
        ['a', 'line&<x&lt;'],
        ['b', '\nkeep'],
        ['c', 'plain'],
      ],
      'line&<x&lt;',
    ])
  })

  it('a nested <form> start tag is ignored: the outer form owns its controls, its </form> closes the outer', async () => {
    const out = await inRealm(`
      const html = '<form id="outer"><input name="a" value="1">' +
        '<form id="nested"><input name="b" value="2"></form>' +
        '<input name="after" value="3"><form id="second"><input name="c" value="4"></form>'
      const doc = new DOMParser().parseFromString(html, 'text/html')
      const entries = f => [...new FormData(f)].map(([k, v]) => k + '=' + v)
      return JSON.stringify({
        outer: entries(doc.getElementById('outer')),
        second: entries(doc.getElementById('second')),
        after: doc.querySelector('[name=after]').form,
        b: doc.querySelector('[name=b]').form === doc.getElementById('outer'),
      })`)
    assert.deepEqual(JSON.parse(String(out)), {
      outer: ['a=1', 'b=2'],
      second: ['c=4'],
      after: null,
      b: true,
    })
  })

  it('radio groups are exclusive per (form owner, name): the last checked radio wins', async () => {
    const out = await inRealm(`
      const html = '<form id="f"><input type="radio" name="r" value="1" checked>' +
        '<input type="radio" name="r" value="2" checked><input type="radio" name="s" value="x" checked>' +
        '<input type="radio" name="" value="e1" checked><input type="radio" name="" value="e2" checked></form>' +
        '<form id="g"><input type="radio" name="r" value="3" checked></form>' +
        '<input type="radio" name="r" value="4" form="f">'
      const doc = new DOMParser().parseFromString(html, 'text/html')
      const entries = f => [...new FormData(f)].map(([k, v]) => k + '=' + v)
      const radios = [...doc.querySelectorAll('input')].map(r => r.checked)
      return JSON.stringify({ f: entries(doc.getElementById('f')), g: entries(doc.getElementById('g')), radios })`)
    assert.deepEqual(JSON.parse(String(out)), {
      f: ['r=2', 's=x'],
      g: ['r=3'],
      radios: [false, true, true, true, true, true, false],
    })
  })

  it('form= owners resolve in linear time (one per-document owner index, not a form scan per control)', async () => {
    const out = await inRealm(`
      const html = '<form id="a"></form>' + '<input form="a" name="x" value="1">'.repeat(3000) + '<form></form>'.repeat(3000)
      const doc = new DOMParser().parseFromString(html, 'text/html')
      const t0 = Date.now()
      const n = [...new FormData(doc.forms[0])].length + doc.forms[0].elements.length
      return [n, Date.now() - t0]`)
    const [n, ms] = out as [number, number]
    assert.equal(n, 6000)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'form-owner-index-6000',
      ms,
      budgetMs: 2000,
    })
  })
})

describe('agent-facing DOM / FormData surface', () => {
  it('kovo.d.ts names FormData only in the FormData carriers', () => {
    const dts = renderKovoSdkDts()
    // A second `FormData` value beside lib.dom.d.ts is `Cannot redeclare block-scoped variable` under tsc --strict.
    assert.doesNotMatch(dts, /\b(?:const|var) FormData\b/)
    assert.match(
      dts,
      /form\?: Record<string, string \| number \| boolean \| readonly \(string \| number \| boolean\)\[\] \| null \| undefined> \| URLSearchParams \| FormData/,
    )
    assert.doesNotMatch(dts, /formPost/)
  })

  it('04-dom-and-forms.md documents { form: fd } and { body: fd }', () => {
    const page = renderProveSdkDocs().find(d => d.file === '04-dom-and-forms.md')?.markdown ?? ''
    assert.match(page, /method: 'POST', form: fd/)
    assert.match(page, /`\{ body: fd \}` is multipart\/form-data/)
  })
})
