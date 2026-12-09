// @kernel
/**
 * Wire-envelope round-trip parity: the Operation IR (`decodeProtocolRequest`, confirmation-kernel) and the bidirectional
 * slot codec (`decodeWireEnvelope` / `encodeWireEnvelope`) decode `multipart/*` through ONE RFC 2046 envelope decoder
 * (`decodeMultipartEnvelope`, `protocol/codecs/rest.ts`).
 *
 *  - Seeded property: `encode(decode(x)) === x` byte-exact across REST JSON, form-urlencoded, multipart (CRLF / LF,
 *    quoted / unquoted boundary, file + JSON parts, preamble / epilogue), GraphQL, tRPC, Next.js Server Action and
 *    Engine.IO polling; the IR decode of the re-encoded request equals the IR decode of the original.
 *  - Parity: every named multipart field the kernel decodes is exactly the part set the slot codec frames, and a slot-codec
 *    patch is read back by the kernel (one parser, never two).
 *  - Clean-twin FP pins: epilogue / boundary-lookalike / unterminated / body-inferred-boundary smuggling never adds kernel
 *    args or a multiplexed operation id; a 2xx error envelope (non-English text included) is never `ok`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { decodeMultipartEnvelope } from '../src/server/protocol/index.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  decodeRequestArgsMeta,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'
import {
  decodeWireEnvelope,
  encodeWireEnvelope,
  patchWireSlot,
  type WireEnvelopeInput,
} from '../src/server/protocol/slot-codec.ts'

const ORIGIN = 'http://127.0.0.1:1'
const SEED = 0x42_08

function mulberry32(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296
  }
}

type Rng = () => number
const pick = <T>(r: Rng, xs: readonly T[]): T => xs[Math.floor(r() * xs.length)]!
const word = (r: Rng): string =>
  pick(r, ['alpha', 'beta', 'gamma', 'delta', 'n_51c2', 'inv_8Tz3', 'x y', 'ünï', '42'])
const fieldName = (r: Rng): string =>
  pick(r, ['note', 'title', 'ownerRef', 'qty', 'tags', 'payload'])

interface MultipartSpec {
  readonly boundary: string
  readonly quoted: boolean
  readonly eol: '\r\n' | '\n'
  readonly preamble: string
  readonly epilogue: string
  readonly parts: ReadonlyArray<{ name: string; value: string; filename?: string; json?: boolean }>
}

function multipartBody(s: MultipartSpec): string {
  let out = s.preamble
  for (const p of s.parts) {
    const disp = `Content-Disposition: form-data; name="${p.name}"${p.filename !== undefined ? `; filename="${p.filename}"` : ''}`
    const ct = p.json
      ? `${s.eol}Content-Type: application/json`
      : p.filename !== undefined
        ? `${s.eol}Content-Type: text/plain`
        : ''
    out += `--${s.boundary}${s.eol}${disp}${ct}${s.eol}${s.eol}${p.value}${s.eol}`
  }
  return `${out}--${s.boundary}--${s.epilogue}`
}
const multipartCt = (s: Pick<MultipartSpec, 'boundary' | 'quoted'>): string =>
  `multipart/form-data; boundary=${s.quoted ? `"${s.boundary}"` : s.boundary}`

function randomMultipart(r: Rng): MultipartSpec {
  const eol = pick(r, ['\r\n', '\n'] as const)
  const n = 1 + Math.floor(r() * 4)
  const parts = Array.from({ length: n }, (_, i) => {
    const kind = pick(r, ['text', 'text', 'file', 'json'] as const)
    const name = `${fieldName(r)}${i}`
    if (kind === 'file')
      return { name, value: `file ${word(r)}${eol}line two`, filename: `${word(r)}.txt` }
    if (kind === 'json') return { name, value: JSON.stringify({ id: word(r), n: i }), json: true }
    return { name, value: word(r) }
  })
  return {
    boundary: `----kovoB${Math.floor(r() * 1e9).toString(36)}`,
    quoted: r() < 0.5,
    eol,
    preamble: r() < 0.3 ? `preamble ${word(r)}${eol}` : '',
    epilogue: pick(r, ['', eol, `${eol}trailing epilogue${eol}`]),
    parts,
  }
}

function randomRequest(r: Rng, family: string): WireEnvelopeInput {
  switch (family) {
    case 'rest-json':
      return {
        method: pick(r, ['POST', 'PUT', 'PATCH']),
        path: `/api/${fieldName(r)}/${word(r).replace(/\W/g, '')}?view=${encodeURIComponent(word(r))}`,
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          [fieldName(r)]: word(r),
          nested: { ownerRef: word(r), list: [1, word(r)] },
        }),
      }
    case 'form': {
      const pairs = Array.from(
        { length: 1 + Math.floor(r() * 4) },
        () => `${fieldName(r)}=${encodeURIComponent(word(r))}`,
      )
      return {
        method: 'POST',
        path: '/forms/submit',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: pairs.join('&'),
      }
    }
    case 'multipart': {
      const s = randomMultipart(r)
      return {
        method: 'POST',
        path: '/upload',
        headers: { 'content-type': multipartCt(s) },
        body: multipartBody(s),
      }
    }
    case 'graphql':
      return {
        method: 'POST',
        path: '/graphql',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          query: 'query Note($id: ID!) { note(id: $id) { id body } }',
          operationName: 'Note',
          variables: { id: word(r) },
        }),
      }
    case 'graphql-multipart': {
      const s = randomMultipart(r)
      const ops = JSON.stringify({
        query: 'mutation Up($f: Upload!) { upload(file: $f) { id } }',
        variables: { f: null },
      })
      const spec = {
        ...s,
        parts: [
          { name: 'operations', value: ops },
          { name: 'map', value: '{"0":["variables.f"]}' },
          { name: '0', value: word(r), filename: 'a.txt' },
        ],
      }
      return {
        method: 'POST',
        path: '/graphql',
        headers: { 'content-type': multipartCt(spec) },
        body: multipartBody(spec),
      }
    }
    case 'trpc':
      return r() < 0.5
        ? {
            method: 'GET',
            path: `/api/trpc/note.byId?input=${encodeURIComponent(JSON.stringify({ json: { id: word(r) } }))}`,
          }
        : {
            method: 'POST',
            path: '/api/trpc/note.update,note.touch?batch=1',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              0: { json: { id: word(r), body: word(r) } },
              1: { json: { id: word(r) } },
            }),
          }
    case 'next-action': {
      const s = randomMultipart(r)
      return {
        method: 'POST',
        path: '/dashboard/notes',
        headers: { 'content-type': multipartCt(s), 'next-action': '7f3a9c01aa' },
        body: multipartBody({ ...s, parts: [{ name: '1_note', value: word(r) }, ...s.parts] }),
      }
    }
    case 'engine-io':
      return {
        method: 'POST',
        path: `/socket.io/?EIO=4&transport=polling&sid=${word(r).replace(/\W/g, '')}`,
        headers: { 'content-type': 'text/plain;charset=UTF-8' },
        body: `42${JSON.stringify([fieldName(r), { id: word(r) }])}\x1e42/admin,7${JSON.stringify(['update', word(r)])}`,
      }
    default:
      throw new Error(`unknown family ${family}`)
  }
}

const FAMILIES = [
  'rest-json',
  'form',
  'multipart',
  'graphql',
  'graphql-multipart',
  'trpc',
  'next-action',
  'engine-io',
] as const
const EXPECTED_TRANSPORT: Readonly<Record<(typeof FAMILIES)[number], string>> = {
  'rest-json': 'rest',
  form: 'rest',
  multipart: 'rest',
  graphql: 'graphql',
  'graphql-multipart': 'graphql',
  trpc: 'trpc',
  'next-action': 'next-action',
  'engine-io': 'socketio',
}

const irInput = (req: WireEnvelopeInput): ProtocolRequestInput => ({
  origin: ORIGIN,
  method: req.method,
  path: req.path,
  ...(req.headers ? { headers: req.headers } : {}),
  ...(req.body !== undefined ? { body: req.body } : {}),
})

describe('wire envelope: encode(decode(x)) === x across transports (seeded property)', () => {
  const rng = mulberry32(SEED)
  for (const family of FAMILIES) {
    test(`${family}: GetPut is byte-exact and the IR decode is stable across the round trip`, () => {
      for (let i = 0; i < 40; i += 1) {
        const req = randomRequest(rng, family)
        const tree = decodeWireEnvelope(req)
        const out = encodeWireEnvelope(tree)
        assert.equal(out.path, req.path, `${family}#${i} path`)
        assert.equal(out.body, req.body, `${family}#${i} body`)
        for (const [k, v] of Object.entries(req.headers ?? {}))
          assert.equal(out.headers[k], v, `${family}#${i} header ${k}`)
        const before = decodeProtocolRequest(irInput(req))
        const after = decodeProtocolRequest(
          irInput({
            ...req,
            path: out.path,
            headers: out.headers,
            ...(out.body !== undefined ? { body: out.body } : {}),
          }),
        )
        assert.deepEqual(after, before, `${family}#${i} IR drift`)
        assert.equal(before.transport, EXPECTED_TRANSPORT[family], `${family}#${i} transport`)
      }
    })
  }

  test('multipart: the kernel field set is exactly the slot-codec part set (one RFC 2046 parser)', () => {
    const r = mulberry32(SEED + 1)
    for (let i = 0; i < 60; i += 1) {
      const s = randomMultipart(r)
      const req: WireEnvelopeInput = {
        method: 'POST',
        path: '/upload',
        headers: { 'content-type': multipartCt(s) },
        body: multipartBody(s),
      }
      const tree = decodeWireEnvelope(req)
      const slotParts = tree.framing.multipart?.parts.map(p => p.name) ?? []
      const ir = decodeProtocolRequest(irInput(req))
      const irBody = ir.argSlots.filter(sl => sl.location === 'body')
      assert.deepEqual(irBody.map(sl => sl.name).sort(), [...slotParts].sort(), `case ${i}`)
      for (const p of s.parts) {
        assert.equal(
          irBody.find(sl => sl.name === p.name)?.valueType === 'file',
          p.filename !== undefined,
          `case ${i} ${p.name} file typing`,
        )
        assert.equal(ir.args[p.name], p.value, `case ${i} ${p.name} value`)
      }
    }
  })

  test('multipart: a slot-codec text-part patch is read back by the kernel decode', () => {
    const s: MultipartSpec = {
      boundary: 'kovoPatchB',
      quoted: false,
      eol: '\r\n',
      preamble: '',
      epilogue: '\r\n',
      parts: [
        { name: 'note', value: 'before' },
        { name: 'doc', value: 'bytes', filename: 'd.txt' },
      ],
    }
    const req: WireEnvelopeInput = {
      method: 'POST',
      path: '/upload',
      headers: { 'content-type': multipartCt(s) },
      body: multipartBody(s),
    }
    const out = encodeWireEnvelope(patchWireSlot(decodeWireEnvelope(req), 'body.note', 'after'))
    const ir = decodeProtocolRequest(
      irInput({ ...req, ...(out.body !== undefined ? { body: out.body } : {}) }),
    )
    assert.equal(ir.args.note, 'after')
    assert.equal(ir.args.doc, 'bytes')
  })
})

describe('wire envelope: multipart smuggling never adds kernel args or a multiplexed operation (clean-twin FP pins)', () => {
  const B = 'kovoSmugB'
  const CT = `multipart/form-data; boundary=${B}`
  const part = (name: string, value: string): string =>
    `--${B}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`
  const close = `--${B}--\r\n`
  const rest = (
    body: string,
    headers: Record<string, string> = { 'content-type': CT },
  ): ProtocolRequestInput => ({
    origin: ORIGIN,
    method: 'POST',
    path: '/api/notes/share',
    headers,
    body,
  })
  const SMUGGLED = {
    epilogue: part('note', 'n_1') + close + part('targetRef', 'victim_obj') + close,
    lookalike: `--${B}\r\nContent-Disposition: form-data; name="note"\r\n\r\nline\r\n--${B}X\r\nContent-Disposition: form-data; name="targetRef"\r\n\r\nvictim_obj\r\n${close}`,
  }

  test('clean twin: a well-formed envelope decodes every named field', () => {
    const req = rest(part('note', 'n_1') + part('targetRef', 'own_obj') + close)
    assert.deepEqual(decodeProtocolRequest(req).args, { note: 'n_1', targetRef: 'own_obj' })
  })

  for (const [shape, body] of Object.entries(SMUGGLED)) {
    test(`${shape}: the smuggled field is body text / epilogue to both decoders, never a kernel arg`, () => {
      const req = rest(body)
      const d = decodeProtocolRequest(req)
      assert.equal(Object.hasOwn(d.args, 'targetRef'), false, JSON.stringify(d.args))
      assert.deepEqual(
        decodeMultipartEnvelope(CT, body)?.parts.map(p => p.name),
        ['note'],
      )
    })
  }

  test('unterminated / boundary-mismatched / body-inferred envelopes decode zero fields (never a partial set)', () => {
    const unterminated = part('note', 'n_1') + part('targetRef', 'victim_obj')
    assert.equal(decodeMultipartEnvelope(CT, unterminated), null)
    assert.deepEqual(decodeProtocolRequest(rest(unterminated)).args, {})
    const mismatched =
      part('targetRef', 'victim_obj').replaceAll(B, 'otherB') + close.replace(B, 'otherB')
    assert.deepEqual(decodeProtocolRequest(rest(mismatched)).args, {})
    // A header-less boundary is slot-codec framing provenance only; the kernel never decodes body-inferred fields.
    const inferred = part('targetRef', 'victim_obj') + close
    assert.equal(decodeMultipartEnvelope('multipart/form-data', inferred)?.boundarySource, 'body')
    assert.deepEqual(
      decodeProtocolRequest(rest(inferred, { 'content-type': 'multipart/form-data' })).args,
      {},
    )
  })

  test('next-action: an epilogue-smuggled $ACTION_ID_ field never names the operation', () => {
    const real = rest(part('$ACTION_ID_7f3a9c01aa', '') + part('note', 'n_1') + close)
    assert.equal(decodeProtocolRequest(real).opId, 'next-action:7f3a9c01aa')
    const smuggled = rest(part('note', 'n_1') + close + part('$ACTION_ID_7f3a9c01aa', '') + close)
    assert.equal(decodeProtocolRequest(smuggled).transport, 'rest')
    const unterminated = rest(part('note', 'x') + part('$ACTION_ID_7f3a9c01aa', ''), {
      'content-type': CT,
      'next-action': '7f3a9c01aa',
    })
    const d = decodeProtocolRequest(unterminated)
    assert.equal(d.transport, 'next-action')
    assert.equal(decodeRequestArgsMeta(unterminated, d).decodeSucceeded, false)
  })

  test('R3-05: disposition / boundary params are quoted-string aware; ambiguous params decode zero fields', () => {
    const cd = (disposition: string, value = 'victim_obj'): string =>
      `--${B}\r\nContent-Disposition: form-data; ${disposition}\r\n\r\n${value}\r\n${close}`
    // A name inside another parameter's quoted value is not the part name (server parsers read `note`).
    const quoted = cd('filename="x; name=targetRef"; name="note"')
    assert.deepEqual(
      decodeMultipartEnvelope(CT, quoted)?.parts.map(p => p.name),
      ['note'],
    )
    const action = rest(cd('filename="x; name=$ACTION_ID_7f3a9c01aa"; name="note"', ''))
    assert.equal(decodeProtocolRequest(action).transport, 'rest')
    const ambiguous = {
      repeatedDisposition: `--${B}\r\nContent-Disposition: form-data; name="note"\r\nContent-Disposition: form-data; name="targetRef"\r\n\r\nv\r\n${close}`,
      extendedName: cd(`name*=UTF-8''note; name="targetRef"`),
      repeatedName: cd('name="note"; name="targetRef"'),
      unterminatedQuote: cd('name="targetRef'),
    }
    for (const [shape, body] of Object.entries(ambiguous)) {
      assert.equal(decodeMultipartEnvelope(CT, body), null, shape)
      assert.deepEqual(decodeProtocolRequest(rest(body)).args, {}, shape)
    }
    const good = part('targetRef', 'own_obj') + close
    for (const ct of [
      `multipart/form-data; charset="x; boundary=${B}"; boundary=otherB`,
      `${CT}; boundary=otherB`,
    ]) {
      assert.deepEqual(decodeProtocolRequest(rest(good, { 'content-type': ct })).args, {}, ct)
    }
    assert.deepEqual(
      decodeProtocolRequest(rest(good, { 'content-type': `multipart/form-data; boundary="${B}"` }))
        .args,
      {
        targetRef: 'own_obj',
      },
    )
  })

  test('graphql multipart upload: an epilogue-smuggled operations field is not a GraphQL operation', () => {
    const ops = JSON.stringify({ query: 'query Me { me { id } }' })
    const real = { ...rest(part('operations', ops) + part('map', '{}') + close), path: '/graphql' }
    assert.equal(decodeProtocolRequest(real).transport, 'graphql')
    const smuggled = {
      ...rest(part('map', '{}') + close + part('operations', ops) + close),
      path: '/graphql',
    }
    assert.equal(decodeProtocolRequest(smuggled).transport, 'rest')
  })
})

describe('wire envelope: 2xx error envelopes stay fail-closed (never ok, never substantive)', () => {
  const req: ProtocolRequestInput = {
    origin: ORIGIN,
    method: 'GET',
    path: '/api/invoices/inv_8Tz3',
  }
  const bodies = [
    '{"ok":false,"error":"Zugriff verweigert"}',
    '{"success":false,"message":"アクセスが拒否されました"}',
    '{"ok":false,"error":{"message":"拒绝访问"},"data":{"id":"inv_8Tz3","amount":42}}',
    '{"error":"forbidden"}',
    '{"errors":[{"message":"Accès refusé"}]}',
  ]
  for (const body of bodies) {
    test(`200 ${body} folds to a non-ok outcome`, () => {
      const d = decodeProtocolResponse(req, {
        status: 200,
        headers: { 'content-type': 'application/json' },
        body,
      })
      assert.notEqual(d.outcome, 'ok')
      assert.equal(d.hasSubstantiveData, false)
    })
  }
  test('clean twin: a 200 data body is ok + substantive', () => {
    const d = decodeProtocolResponse(req, {
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: '{"id":"inv_8Tz3","amount":42}',
    })
    assert.equal(d.outcome, 'ok')
    assert.equal(d.hasSubstantiveData, true)
  })
})
