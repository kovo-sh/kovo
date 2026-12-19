/**
 * Form carriers + read-only DOM fidelity (`prove-form-carriers.ts`, `prove-dom-linkedom.ts`).
 *
 * Failure classes pinned:
 *   1. `kovo.http(..., { form: fd })` copied the realm `FormData` to `{}` at the membrane and sent an EMPTY body (a
 *      `Blob` at `form` / `query` likewise); `new URLSearchParams(fd)` iterated realm objects on the host and sent a
 *      `File` as `[object File]`. Now: one url-encoded projection of the host snapshot, a non-empty `File` fails closed.
 *   2. `{ body: fd }` over a parsed form with an unfilled `<input type=file>` was refused as `invalid_multipart`.
 *   3. HTML form-control spec drift: `form=` owners, `form.elements` vs image buttons, `datalist` barring, disabled
 *      `optgroup`s, list-box selectedness, unknown `type`s, `input` value modes / sanitization.
 */
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { describe, it } from 'node:test'
import { Script } from 'node:vm'

import {
  type CodingProveHostOptions,
  createCodingProveHost,
} from '../src/server/verify/coding-prove/index.ts'
import {
  DOM_FORM_DECLARATIONS,
  renderKovoSdkDts,
} from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import {
  buildProveSandboxGlobals,
  INERT_PROVE_SCRIPT_GLOBALS,
} from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import {
  ProveRoundClock,
  settleFromRealm,
} from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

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
}

async function run(script: string) {
  const sent: Sent[] = []
  const send = (async (_persona: string, req: Parameters<CodingProveHostOptions['send']>[1]) => {
    sent.push({ url: req.url, headers: { ...req.headers }, body: req.body })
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
    new ProveRoundClock(),
    INERT_PROVE_SCRIPT_GLOBALS,
  )
  return settleFromRealm(ctx, new Script(`(async () => {${src}})()`).runInContext(ctx))
}

describe('kovo.http form carriers', { skip: LINKEDOM_MISSING }, () => {
  it('{ form: fd } / { query: fd } url-encode, { body: fd } is multipart; an unfilled file input is skipped', async () => {
    const { out, sent } = await run(`
      const doc = new DOMParser().parseFromString(
        '<form><input name=a value="1 2"><input type=file name=up><input name=b value=x></form>', 'text/html')
      const fd = new FormData(doc.forms[0])
      console.log(new URLSearchParams(fd).toString())
      await kovo.http('alice', 'POST /form', { form: fd })
      await kovo.http('alice', 'GET /query', { query: fd })
      await kovo.http('alice', 'POST /multi', { body: fd })
    `)
    assert.deepEqual(out.console?.['round1'], ['a=1+2&b=x'])
    const [form, query, multi] = sent as [Sent, Sent, Sent]
    assert.equal(sent.length, 3)
    assert.equal(contentType(form), 'application/x-www-form-urlencoded')
    assert.equal(form.body, 'a=1+2&b=x')
    assert.ok(query.url.endsWith('/query?a=1+2&b=x'), query.url)
    assert.match(contentType(multi) ?? '', /^multipart\/form-data; boundary=/)
    assert.match(multi.body ?? '', /name="a"\r\n\r\n1 2\r\n/)
    assert.doesNotMatch(multi.body ?? '', /name="up"/)
  })

  it('a non-empty File in { form: fd } is sandbox_api_misuse with zero requests sent', async () => {
    const { out, sent } = await run(`
      const fd = new FormData()
      fd.append('a', '1')
      fd.append('avatar', new File(['png'], 'a.png'))
      await kovo.http('alice', 'POST /x', { form: fd })
    `)
    assert.equal(out.reasonCode, 'sandbox_api_misuse')
    assert.match(
      out.hint ?? '',
      /FormData entry "avatar" is a File .* send the FormData as \{ body: fd \}/,
    )
    assert.equal(sent.length, 0)
  })

  for (const key of ['form', 'query'] as const) {
    it(`a Blob at ${key} fails closed (never the empty carrier a plain copy sent)`, async () => {
      const { out, sent } = await run(
        `await kovo.http('alice', 'POST /x', { ${key}: new Blob(['x']) })`,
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

  it('form= owners resolve in linear time (one per-document owner index, not a form scan per control)', async () => {
    const out = await inRealm(`
      const html = '<form id="a"></form>' + '<input form="a" name="x" value="1">'.repeat(3000) + '<form></form>'.repeat(3000)
      const doc = new DOMParser().parseFromString(html, 'text/html')
      const t0 = Date.now()
      const n = [...new FormData(doc.forms[0])].length + doc.forms[0].elements.length
      return [n, Date.now() - t0]`)
    const [n, ms] = out as [number, number]
    assert.equal(n, 6000)
    assert.ok(ms < 2000, `form read took ${ms}ms`)
  })
})

describe('agent-facing DOM / FormData surface', () => {
  it('kovo.d.ts carries the compact (< 1.1 KB) DOM / FormData declarations and the FormData carriers', () => {
    assert.ok(
      Buffer.byteLength(DOM_FORM_DECLARATIONS) < 1100,
      `${Buffer.byteLength(DOM_FORM_DECLARATIONS)} bytes`,
    )
    const dts = renderKovoSdkDts()
    assert.ok(dts.includes(DOM_FORM_DECLARATIONS))
    assert.match(
      dts,
      /form\?: Record<string, string \| number \| boolean> \| URLSearchParams \| FormData/,
    )
    assert.doesNotMatch(dts, /formPost/)
  })

  it('04-dom-and-forms.md documents { form: fd } and { body: fd }', () => {
    const page = renderProveSdkDocs().find(d => d.file === '04-dom-and-forms.md')?.markdown ?? ''
    assert.match(page, /method: 'POST', form: fd/)
    assert.match(page, /`\{ body: fd \}` is multipart\/form-data/)
  })
})
