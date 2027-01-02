/**
 * Prove-sandbox binary / multipart globals (`Buffer`, `Uint8Array`, `Blob`, `File`, `FormData`):
 *   1. a proof script builds `FormData` + `new File([Buffer.from(...)], ...)` + `Uint8Array` without ReferenceError,
 *      while `process` / `require` / `fs` / `child_process` stay unreachable and every new global's
 *      `.constructor.constructor` lands on the code-generation-disabled realm `Function`;
 *   2. a realm `FormData` / `Blob` `user.fetch` body rides the existing multipart / byte carrier (never a silent `{}`),
 *      text and byte transports alike, and a second carrier beside it is `sandbox_api_misuse`.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { Script } from 'node:vm'

import {
  type CodingProveHostOptions,
  createCodingProveHost,
} from '../src/server/verify/coding-prove/index.ts'
import { buildProveSandboxGlobals } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { INERT_PROVE_SCRIPT_GLOBALS } from './helpers/inert-prove-script-globals.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import {
  ProveRoundClock,
  settleFromRealm,
} from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'

const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
] as const
const ESCAPE_FLAG = '__kovoBinaryRealmEscape'
const ESCAPE_BODY = `return (globalThis.${ESCAPE_FLAG} = typeof process)`

interface Sent {
  readonly headers: Readonly<Record<string, string>>
  readonly body: string | undefined
  readonly bodyBase64: string | undefined
  readonly multipartParts: unknown
}

function realm() {
  const kovo = Object.freeze({ http: async () => Object.freeze({ status: 200 }) })
  return buildProveSandboxGlobals(
    kovo,
    Object.freeze({ log: () => undefined }),
    new ProveRoundClock(liveHostRuntime),
    INERT_PROVE_SCRIPT_GLOBALS,
  )
}

function hostWith(sent: Sent[]) {
  const send: CodingProveHostOptions['send'] = async (
    _persona: string,
    req: Parameters<CodingProveHostOptions['send']>[1],
  ) => {
    sent.push({
      headers: { ...req.headers },
      body: req.body,
      bodyBase64: req.bodyBase64,
      multipartParts: req.multipartParts,
    })
    return { status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }
  }
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'multipart-globals',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([...PERSONAS]),
    send,
  })
}

function headerOf(req: Sent, name: string): string | undefined {
  const key = Object.keys(req.headers).find(k => k.toLowerCase() === name)
  return key === undefined ? undefined : req.headers[key]
}

describe('prove sandbox binary / multipart globals', () => {
  it('builds FormData + File([Buffer]) + Uint8Array; forbidden host globals stay unreachable', async () => {
    const ctx = realm()
    const out = (await settleFromRealm(
      ctx,
      new Script(`(async () => {
      const bytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47])
      const buf = Buffer.from('hello', 'utf8')
      const file = new File([buf, bytes], 'pic.png', { type: 'IMAGE/PNG' })
      const fd = new FormData()
      fd.append('caption', 'hi')
      fd.append('file', file)
      fd.append('raw', new Blob([bytes]), 'raw.bin')
      const got = fd.get('file')
      return [
        buf instanceof Uint8Array, Buffer.isBuffer(buf), buf.toString('base64'), Buffer.from('aGk=', 'base64').toString(),
        Buffer.concat([buf, Buffer.alloc(2, 'ab')]).toString('hex'), Buffer.byteLength('é'),
        got instanceof File, got.name, got.type, got.size, (await got.slice(0, 5).text()),
        fd.get('raw').name, [...fd.keys()].join(','), fd.has('caption'),
        typeof process, typeof require, typeof fs, typeof child_process, typeof module, typeof fetch,
      ].join('|')
    })()`).runInContext(ctx),
    )) as string
    assert.equal(
      out,
      'true|true|aGVsbG8=|hi|68656c6c6f6162|2|true|pic.png|image/png|9|hello|raw.bin|caption,file,raw|true|' +
        'undefined|undefined|undefined|undefined|undefined|function',
    )
  })

  const VECTORS: Record<string, string> = {
    Buffer: `Buffer.constructor('${ESCAPE_BODY}')()`,
    'Buffer.from bytes': `Buffer.from('x').toString.constructor('${ESCAPE_BODY}')()`,
    'Buffer bad-encoding error': `(() => { try { Buffer.from('x', 'nope') } catch (e) {
      return e.constructor.constructor('${ESCAPE_BODY}')() } })()`,
    'File instance': `new File(['x'], 'a').constructor.constructor('${ESCAPE_BODY}')()`,
    'FormData method': `new FormData().append.constructor('${ESCAPE_BODY}')()`,
    'Blob.text promise': `new Blob(['x']).text().constructor.constructor('${ESCAPE_BODY}')()`,
  }
  for (const [name, src] of Object.entries(VECTORS)) {
    it(`blocks ${name} -> host Function`, () => {
      assert.throws(
        () => new Script(src).runInContext(realm()),
        (err: unknown) => /Code generation from strings disallowed/.test(String(err)),
      )
      assert.equal((globalThis as Record<string, unknown>)[ESCAPE_FLAG], undefined)
    })
  }

  it('user.fetch FormData body -> structured multipart parts (never a JSON {})', async () => {
    const sent: Sent[] = []
    await hostWith(sent).runProofScript({
      oracle: 'tenancy_canary',
      script: `
        const fd = new FormData()
        fd.append('title', 'doc')
        fd.append('file', new File([Buffer.from('<svg/>')], 'a.svg', { type: 'image/svg+xml' }))
        await kovo.user('alice').fetch('/upload', { method: 'POST', body: fd, headers: { 'content-type': 'application/json' } })
        await kovo.user('alice').fetch('/blob', { method: 'PUT', body: new Blob([new Uint8Array([104, 105])], { type: 'text/plain' }) })
      `,
    })
    assert.equal(sent.length, 2)
    const [form, blob] = sent as [Sent, Sent]
    assert.equal(headerOf(form, 'content-type'), undefined, 'the broker owns the boundary')
    assert.deepEqual(form.multipartParts, [
      { name: 'title', value: 'doc' },
      {
        name: 'file',
        value: '<svg/>',
        filename: 'a.svg',
        contentType: 'image/svg+xml',
      },
    ])
    assert.equal(headerOf(blob, 'content-type'), 'text/plain')
    assert.equal(blob.bodyBase64, Buffer.from('hi').toString('base64'))
  })

  it('a script-set content type (any case) wins over the Blob type; an untyped Blob adds none', async () => {
    const sent: Sent[] = []
    await hostWith(sent).runProofScript({
      oracle: 'tenancy_canary',
      script: `
        const hi = new Uint8Array([104, 105])
        await kovo.user('alice').fetch('/blob', {
          method: 'PUT',
          body: new Blob([hi], { type: 'text/plain' }),
          headers: { 'Content-Type': 'image/png' },
        })
        await kovo.user('alice').fetch('/blob', { method: 'PUT', body: new Blob([hi]) })
      `,
    })
    assert.equal(sent.length, 2)
    const [set, untyped] = sent as [Sent, Sent]
    assert.equal(headerOf(set, 'content-type'), 'image/png')
    assert.ok(!Object.values(set.headers ?? {}).includes('text/plain'))
    assert.equal(untyped.bodyBase64, Buffer.from('hi').toString('base64'))
    assert.notEqual(headerOf(untyped, 'content-type'), 'text/plain')
  })

  it('non-UTF-8 File bytes ride as structured multipart parts', async () => {
    const sent: Sent[] = []
    await hostWith(sent).runProofScript({
      oracle: 'tenancy_canary',
      script: `
        const fd = new FormData()
        fd.append('file', new Blob([new Uint8Array([0x89, 0xff, 0x00])]), 'x.png')
        await kovo.user('alice').fetch('/upload', { method: 'POST', body: fd })
      `,
    })
    assert.deepEqual(sent[0]!.multipartParts, [
      {
        name: 'file',
        contentBase64: 'if8A',
        filename: 'x.png',
        contentType: 'application/octet-stream',
      },
    ])
  })

  it('a second carrier beside a FormData body is sandbox_api_misuse', async () => {
    const sent: Sent[] = []
    const out = await hostWith(sent).runProofScript({
      oracle: 'tenancy_canary',
      script: `
        const fd = new FormData()
        fd.append('a', '1')
        await kovo.user('alice').fetch('/upload', { method: 'POST', body: fd, json: { a: 1 } })
      `,
    })
    assert.equal(out.reasonCode, 'sandbox_api_misuse')
    assert.match(out.hint ?? '', /set only one body carrier/)
    assert.equal(sent.length, 0)
  })
})
