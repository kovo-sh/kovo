/**
 * Codec differential fuzz: seeded mutations of every wire encoding the protocol codecs
 * (`src/server/protocol/codecs/*.ts`) and the broker cookie codec (`broker-jar-cookies.ts`) read, judged against the
 * Web Platform / Node reading of the same bytes (`JSON.parse`, `URL`, `URLSearchParams`, `Headers`, `Response`,
 * `MIMEType`, `Date.parse`). There is no reference parser here: the standard library is the reference.
 *
 * One law per codec: when a codec claims a full decode, the standard parser accepts the bytes and reads the same values;
 * anything ambiguous (a repeated name the server may resolve last-wins) or malformed fails closed. Every sweep asserts its
 * accept AND refuse buckets are populated, so neither side holds vacuously. Where a codec is knowingly more lenient than
 * the standard, the exact leniency is pinned by a `leniency:` test: shrink-only, so a stricter codec turns it red.
 * Defensive QA verification only: synthetic bytes, no network.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { MIMEType } from 'node:util'
import {
  normalizeCookiePath,
  parseCookieHeaderPairs,
  parseSetCookieHeaderEntries,
} from '../src/server/boundary/transport/broker-jar-cookies.ts'
import {
  decodeGraphqlWsFrame,
  decodeGraphqlWsResponse,
} from '../src/server/protocol/codecs/graphql-ws.ts'
import { encodeWsFramesJson, wsTextFramesOf } from '../src/server/protocol/codecs/jsonrpc-ws.ts'
import { nextActionArgsDecodable } from '../src/server/protocol/codecs/next-action.ts'
import { decodeMultipartEnvelope } from '../src/server/protocol/codecs/multipart-envelope.ts'
import { hasMediaType } from '../src/server/protocol/codecs/rest.ts'
import { parseSocketIoPacket } from '../src/server/protocol/codecs/socketio-packet.ts'
import { wsArrayFrameArgs } from '../src/server/protocol/codecs/ws-array-frame.ts'
import { decodeRequestArgsMeta } from '../src/server/protocol/operation-args.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
} from '../src/server/protocol/operation-ir.ts'
import { jsonValueOf, wireBodyOf } from '../src/server/protocol/wire-payload.ts'
import { codecRequestView } from './helpers/codec-request-view.ts'
import { createRng, type Rng } from './kernel-prop/generators.ts'

const RUNS = 600
type Json = null | boolean | number | string | Json[] | { [key: string]: Json }
type Parsed = { readonly ok: true; readonly value: Json } | { readonly ok: false }

/** The standard reading of JSON text. */
function std(text: string): Parsed {
  try {
    return { ok: true, value: JSON.parse(text) as Json }
  } catch {
    return { ok: false }
  }
}
const isObject = (v: Json | undefined): v is { [key: string]: Json } =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** One or two seeded edits: insert a grammar token, delete, repeat or truncate. */
function mutate(rng: Rng, text: string, tokens: readonly string[]): string {
  let out = text
  for (let edits = rng.int(1, 2); edits > 0; edits--) {
    const at = rng.int(0, out.length)
    const [head, tail] = [out.slice(0, at), out.slice(at)]
    const kind = rng.int(0, 9)
    if (kind < 4) out = head + rng.pick(tokens) + tail
    else if (kind < 7) out = head + tail.slice(rng.int(1, 3))
    else if (kind < 9) out = head + tail.slice(0, 8) + tail
    else out = head
  }
  return out
}
const JSON_TOKENS = [
  '"',
  ',',
  '{',
  '}',
  '[',
  ']',
  ':',
  '\\',
  '0',
  '1',
  'null',
  '"a":2,',
  '\\u0061',
  'x',
  ' ',
  '\n',
]

/** Runs `law` over seeded cases; it returns whether the codec claimed a full decode, and both answers must occur. */
async function sweep(seed: number, law: (rng: Rng) => boolean | Promise<boolean>): Promise<void> {
  const root = createRng(seed)
  const seen = { accepted: 0, refused: 0 }
  for (let i = 0; i < RUNS; i++) seen[(await law(root.fork(i))) ? 'accepted' : 'refused'] += 1
  assert.ok(seen.accepted > 0 && seen.refused > 0, `vacuous sweep ${JSON.stringify(seen)}`)
}

interface Wire {
  readonly method: string
  readonly path: string
  readonly headers?: Record<string, string>
  readonly body?: string
}
const postOf = (path: string, contentType: string, body: string): Wire => ({
  ...{ method: 'POST', path, body },
  headers: { 'content-type': contentType },
})
const jsonPost = (path: string, body: string): Wire => postOf(path, 'application/json', body)
/** The production decode: transport, args, and whether the codec claims it read all of them. */
function decode(wire: Wire) {
  const op = decodeProtocolRequest(wire)
  const { args, decodeSucceeded } = decodeRequestArgsMeta(wire, op)
  return { transport: op.transport, args, ok: decodeSucceeded }
}
/** The JSON value behind a claimed decode; `null` for a refusal, or for blank text (no argument was sent: none is read). */
function claimedValue(
  got: ReturnType<typeof decode>,
  text: string,
): { readonly value: Json } | null {
  if (!got.ok) return null
  if (text.trim() === '') {
    assert.deepEqual({ ...got.args }, {}, 'blank text carries no argument')
    return null
  }
  const ref = std(text)
  return ref.ok ? ref : assert.fail(`malformed text decoded: ${JSON.stringify(text)}`)
}
const queryOf = (path: string): [string, string][] => [
  ...new URL(path, 'http://app.example.test').searchParams,
]
const hasRepeat = (keys: readonly string[]): boolean => new Set(keys).size !== keys.length

describe('codec differential fuzz: REST bodies and queries', () => {
  test('JSON text equals JSON.parse; malformed text is never a value', () =>
    sweep(11, rng => {
      const seedText = JSON.stringify(
        rng.pick([{ a: 1, b: [1, { c: null }] }, [1, 'x'], 's', -1.5e3]),
      )
      const text = mutate(rng, seedText, JSON_TOKENS)
      const [ref, got] = [std(text), jsonValueOf(text)]
      assert.deepEqual(got, ref.ok ? ref.value : undefined, JSON.stringify(text))
      return got !== undefined
    }))

  test('leniency: JSON text drops a BOM (as Response.json does) and Unicode padding JSON.parse refuses', async () => {
    assert.deepEqual(jsonValueOf('\uFEFF{"id":1}'), await new Response('\uFEFF{"id":1}').json())
    for (const pad of ['\u00a0', '\u2028', '\v']) {
      assert.equal(std(`${pad}{"id":1}`).ok, false)
      assert.deepEqual(jsonValueOf(`${pad}{"id":1}`), { id: 1 })
    }
  })

  test('a duplicated JSON key, spelled plainly or escaped, fails closed', () => {
    for (const body of ['{"id":1,"id":2}', '{"id":1,"\\u0069d":2}', '{"a":{"id":1,"id":1}}']) {
      assert.equal(std(body).ok, true, 'JSON.parse silently resolves last-wins')
      assert.equal(decode(jsonPost('/records', body)).ok, false, body)
    }
    assert.equal(decode(jsonPost('/records', '{"id":1,"a":{"id":2}}')).ok, true)
  })

  test('form body + query equal URLSearchParams; a repeated name or bad escape fails closed', () =>
    sweep(12, rng => {
      const base = rng.pick(['a=1&b=2', 'a=%41&c=+x', 'id=7&id=8', 'x%5By%5D=1'])
      const body = mutate(rng, base, [
        '&',
        '=',
        '%',
        '%zz',
        '+',
        'a=',
        '#',
        ';',
        '\n',
        ' ',
        '?',
        'é',
      ])
      const path = rng.pick(['/x', '/x', '/x?q=9', '/x?a=9', '/x?q=1&q=2'])
      const got = decode(postOf(path, 'application/x-www-form-urlencoded', body))
      const pairs = [...queryOf(path), ...new URLSearchParams(body)]
      const at = JSON.stringify({ path, body, args: got.args })
      if (hasRepeat(pairs.map(([k]) => k))) assert.equal(got.ok, false, `ambiguous: ${at}`)
      if (/%(?![0-9a-f]{2})/i.test(body)) assert.equal(got.ok, false, `bad escape: ${at}`)
      if (got.ok) assert.deepEqual({ ...got.args }, Object.fromEntries(pairs), at)
      return got.ok
    }))

  test('media type equals MIMEType', () =>
    sweep(13, rng => {
      const types = ['application/json', 'multipart/form-data', 'application/x-www-form-urlencoded']
      const value = mutate(
        rng,
        rng.pick([
          'application/json; charset=utf-8',
          'multipart/form-data; boundary="a b"',
          types[2]!,
        ]),
        [';', ' ', '\t', '"', '/', ',', 'A'],
      )
      let essence: string | null = null
      try {
        essence = new MIMEType(value).essence
      } catch {
        // not a media type
      }
      const got = types.filter(t => hasMediaType({ 'Content-Type': value }, t))
      assert.deepEqual(
        got,
        types.filter(t => t === essence),
        JSON.stringify(value),
      )
      return got.length > 0
    }))
})

describe('codec differential fuzz: multipart envelopes', () => {
  const CT = 'multipart/form-data; boundary=XbY'
  const part = (name: string, value: string, disposition = 'form-data'): string =>
    `--XbY\r\nContent-Disposition: ${disposition}; name="${name}"\r\n\r\n${value}\r\n`
  const formData = async (body: string, contentType = CT): Promise<[string, string][] | null> => {
    try {
      const form = await new Response(body, { headers: { 'content-type': contentType } }).formData()
      return Promise.all(
        [...form].map(async ([k, v]): Promise<[string, string]> => [
          k,
          typeof v === 'string' ? v : await v.text(),
        ]),
      )
    } catch {
      return null
    }
  }

  /**
   * The closed set of bodies the codec reads and `Response.formData()` refuses: no body, a preamble, the boundary token
   * inside a value (RFC 2046 body text), and a part header block other than one plain `form-data` disposition.
   */
  const lenient = (body: string): boolean => {
    if (body.trim() === '') return true
    const envelope =
      decodeMultipartEnvelope(CT, body) ?? assert.fail('no envelope behind a claimed decode')
    return (
      envelope.preamble !== '' ||
      envelope.parts.some(
        ({ rawHeaders, rawBody, name }) =>
          rawBody.includes('XbY') ||
          rawHeaders !== `Content-Disposition: form-data; name="${name}"`,
      )
    )
  }

  test('fields equal Response.formData(); repeated names and broken framing fail closed', () =>
    sweep(21, async rng => {
      const parts = Array.from({ length: rng.int(1, 3) }, () =>
        part(rng.pick(['a', 'b', 'c d', 'é']), rng.pick(['1', 'x\r\ny', '--Xb', '', 'é'])),
      )
      const whole = `${parts.join('')}--XbY--\r\n`
      const tokens = ['\r\n', '--XbY', '"', ';', '--', '\n', ' ', '\\', '=', ':', 'name="z"']
      const body = rng.bool(0.7) ? mutate(rng, whole, tokens) : whole
      const [ref, got] = [await formData(body), decode(postOf('/x', CT, body))]
      const at = JSON.stringify({ body, args: got.args, ref })
      if (body === whole) assert.notEqual(ref, null, `the unmutated form is standard: ${at}`)
      if (ref !== null && hasRepeat(ref.map(([k]) => k))) assert.equal(got.ok, false, at)
      if (got.ok && ref !== null) assert.deepEqual({ ...got.args }, Object.fromEntries(ref), at)
      if (got.ok && ref === null) assert.ok(lenient(body), `an unnamed leniency: ${at}`)
      return got.ok
    }))

  test('framing the standard parser refuses fails closed', async () => {
    const refused = {
      'no close delimiter': [CT, part('a', '1')],
      'another boundary': ['multipart/form-data; boundary=Q', `${part('a', '1')}--XbY--\r\n`],
      'no boundary parameter': ['multipart/form-data', `${part('a', '1')}--XbY--\r\n`],
      'no disposition': [CT, '--XbY\r\nX-A: 1\r\n\r\n1\r\n--XbY--\r\n'],
    } as const
    for (const [title, [contentType, body]] of Object.entries(refused)) {
      assert.equal(await formData(body, contentType), null, title)
      assert.equal(decode(postOf('/x', contentType, body)).ok, false, title)
    }
  })

  test('a part whose field name parsers may read two ways fails closed', () => {
    const named = (params: string): string =>
      `--XbY\r\nContent-Disposition: form-data; ${params}\r\n\r\n1\r\n--XbY--\r\n`
    assert.equal(decode(postOf('/x', CT, named('name="a"'))).ok, true)
    for (const params of [
      'name="a"; name="b"',
      'name="a"; Name="b"',
      `name="a"; name*=UTF-8''b`,
      'name="a',
    ])
      assert.equal(decode(postOf('/x', CT, named(params))).ok, false, params)
  })

  test('leniency: a non-form-data disposition and a boundary-prefixed text line still decode', async () => {
    for (const body of [part('a', '1', 'attachment'), part('a', '1\r\n--XbYjunk\r\n2')]) {
      assert.equal(await formData(`${body}--XbY--\r\n`), null)
      assert.equal(decode(postOf('/x', CT, `${body}--XbY--\r\n`)).ok, true, JSON.stringify(body))
    }
  })
})

describe('codec differential fuzz: RPC envelopes', () => {
  test('tRPC query input equals JSON.parse of the URL parameter', () =>
    sweep(31, rng => {
      const input = mutate(
        rng,
        JSON.stringify(rng.pick([{ json: { id: '7', n: 1 } }, { id: '8' }])),
        JSON_TOKENS,
      )
      const path = `/trpc/rec.get?input=${encodeURIComponent(input)}`
      const got = decode({ method: 'GET', path })
      const ref = claimedValue(got, queryOf(path)[0]![1])
      if (ref === null) return false
      const wrapped =
        isObject(ref.value) && Object.keys(ref.value).every(k => k === 'json' || k === 'meta')
      const value =
        wrapped && isObject(ref.value) && 'json' in ref.value ? ref.value.json! : ref.value
      assert.deepEqual({ ...got.args }, isObject(value) ? value : { input: value }, input)
      return true
    }))

  test('JSON-RPC params equal JSON.parse', () =>
    sweep(32, rng => {
      const params = rng.pick<Json>([{ id: '7' }, { a: { b: 1 } }])
      const body = mutate(
        rng,
        JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'a.b', params }),
        JSON_TOKENS,
      )
      const got = decode(jsonPost('/rpc', body))
      const ref = claimedValue(got, body)
      if (ref === null) return false
      if (got.transport === 'jsonrpc' && isObject(ref.value) && isObject(ref.value.params))
        assert.deepEqual({ ...got.args }, ref.value.params, body)
      return true
    }))

  test('GraphQL variables equal JSON.parse; a URL document or operation name beside the body fails closed', () =>
    sweep(33, rng => {
      const whole = JSON.stringify({
        query: 'query Q($id: ID!) { rec(id: $id) { id } }',
        variables: { id: '7' },
      })
      const body = rng.bool(0.8) ? mutate(rng, whole, JSON_TOKENS) : whole
      const path = rng.pick([
        '/graphql',
        '/graphql',
        '/graphql?query=%7Bother%7D',
        '/graphql?operationName=Z',
      ])
      const got = decode(jsonPost(path, body))
      if (body === whole) assert.equal(got.ok, path === '/graphql', path)
      const ref = claimedValue(got, body)
      if (ref === null) return false
      if (got.transport === 'graphql' && isObject(ref.value) && isObject(ref.value.variables))
        for (const [k, v] of Object.entries(ref.value.variables))
          assert.deepEqual(got.args[k], v, body)
      return true
    }))

  test('JSON-RPC replies read ok iff they answer exactly the request ids (HTTP and WebSocket)', () =>
    sweep(34, rng => {
      const ids = rng.shuffle<Json>([1, '1', 7, 'b']).slice(0, rng.int(1, 3))
      const replies: Json[] = rng.shuffle(ids)
      const edit = rng.int(0, 5)
      if (edit === 0) replies.pop()
      if (edit === 1) replies.push(rng.pick(ids))
      if (edit === 2) replies[0] = rng.pick<Json>([9, '7', null])
      const body = JSON.stringify(ids.map(id => ({ jsonrpc: '2.0', id, method: 'm', params: {} })))
      const reply = JSON.stringify(replies.map(id => ({ jsonrpc: '2.0', id, result: { x: 1 } })))
      const multiset = (xs: readonly Json[]): string[] => xs.map(x => JSON.stringify(x)).sort()
      const matched = JSON.stringify(multiset(ids)) === JSON.stringify(multiset(replies))
      const method = rng.pick(['POST', 'WS'])
      const { outcome } = decodeProtocolResponse(
        { ...jsonPost('/rpc', body), method },
        { status: method === 'WS' ? 101 : 200, headers: {}, body: reply },
      )
      assert.equal(outcome === 'ok', matched, JSON.stringify({ method, body, reply, outcome }))
      return matched
    }))

  test('a malformed JSON reply to an RPC request is never ok', () =>
    sweep(35, rng => {
      const [wire, whole] = rng.pick([
        [
          jsonPost('/rpc', '{"jsonrpc":"2.0","id":1,"method":"m"}'),
          '{"jsonrpc":"2.0","id":1,"result":{"x":1}}',
        ],
        [jsonPost('/graphql', '{"query":"{ rec { id } }"}'), '{"data":{"rec":{"id":"7"}}}'],
        [{ method: 'GET', path: '/trpc/rec.get?input=%7B%7D' }, '{"result":{"data":{"id":"7"}}}'],
      ] as const)
      const body = rng.bool(0.8) ? mutate(rng, whole, JSON_TOKENS) : whole
      const headers = { 'content-type': 'application/json' }
      const { outcome } = decodeProtocolResponse(wire, { status: 200, headers, body })
      if (!std(body).ok) assert.notEqual(outcome, 'ok', `${wire.path}: ${body}`)
      if (body === whole) assert.equal(outcome, 'ok', `${wire.path}: ${body}`)
      return outcome === 'ok'
    }))

  test('Server Action arguments: multipart names equal formData, repeated names and long lists fail closed', async () => {
    const id = 'a'.repeat(40)
    const send = async (fields: readonly (readonly [string, string])[]) => {
      const form = new FormData()
      for (const [k, v] of fields) form.append(k, v)
      const encoded = new Response(form)
      const headers = { 'content-type': encoded.headers.get('content-type')!, 'next-action': id }
      const wire = { method: 'POST', path: '/p', headers, body: await encoded.text() }
      return {
        ...decode(wire),
        decodable: nextActionArgsDecodable({ headers, body: wireBodyOf(wire.body) }),
      }
    }
    await sweep(36, async rng => {
      const fields = Array.from(
        { length: rng.int(1, 4) },
        () =>
          [
            rng.pick(['1_id', '1_note', '0', 'x', 'y']),
            rng.pick(['7', 'a\r\nb', 'é', '"q"']),
          ] as const,
      )
      const got = await send(fields)
      const distinct = !hasRepeat(fields.map(([k]) => k))
      assert.deepEqual([got.ok, got.decodable], [distinct, distinct], JSON.stringify(fields))
      if (distinct) assert.deepEqual({ ...got.args }, Object.fromEntries(fields))
      return got.ok
    })
    const list = (n: number) => {
      const body = wireBodyOf(Array.from({ length: n }, (_, i) => i))
      return nextActionArgsDecodable({ headers: { 'next-action': id }, body })
    }
    assert.deepEqual(
      [list(32), list(33)],
      [true, false],
      'an argument list past the decoded prefix',
    )
  })
})

describe('codec differential fuzz: WebSocket and Socket.IO frames', () => {
  test('Socket.IO packet payload equals JSON.parse of its suffix', () =>
    sweep(41, rng => {
      const prefix = rng.pick(['2', '2/admin,', '213', '3/a,1', '451-'])
      const suffix = mutate(
        rng,
        JSON.stringify(
          rng.pick<Json>([
            ['ev', { id: 1 }],
            ['m', 1, 2],
          ]),
        ),
        ['"', ',', '{', '}', '[', ']', ':', '\\', 'null', 'x'],
      )
      const [ref, got] = [std(suffix), parseSocketIoPacket(prefix + suffix)]
      if (got === null) return false
      assert.ok(ref.ok && Array.isArray(ref.value), `malformed packet decoded: ${prefix}${suffix}`)
      assert.deepEqual(got.payload, ref.value, prefix + suffix)
      return true
    }))

  test('a frame conversation equals JSON.parse per frame, or keeps every frame text verbatim', () =>
    sweep(42, rng => {
      const texts = Array.from({ length: rng.int(1, 3) }, () => {
        const text = JSON.stringify(rng.pick<Json>([{ type: 'a', id: 1 }, [1, 't'], { frames: 1 }]))
        return rng.bool() ? mutate(rng, text, JSON_TOKENS) : text
      })
      const encoded = encodeWsFramesJson(texts)
      const verbatim = wsTextFramesOf(encoded)
      const at = JSON.stringify(texts)
      // A frame is one JSON document, else newline-delimited JSON documents.
      const documents = texts.flatMap(text =>
        std(text).ok ? [text] : text.split('\n').filter(line => line.trim() !== ''),
      )
      if (verbatim !== null) assert.deepEqual(verbatim, texts, at)
      else if (encoded === undefined)
        assert.ok(texts.length === 1 && !std(texts[0]!).ok && !texts[0]!.includes('\n'), at)
      else {
        const values = documents.map(d => JSON.parse(d) as Json)
        const lone = texts.length === 1 && std(texts[0]!).ok
        assert.deepEqual(encoded, lone ? values[0] : { frames: values }, at)
      }
      return verbatim === null && encoded !== undefined
    }))

  // The wrapper of a multi-frame conversation is itself a legal single frame, so the encoding is not injective there.
  test('leniency: one frame spelling the conversation wrapper encodes like the conversation', () => {
    const conversation = encodeWsFramesJson(['{"a":1}', '{"b":2}'])
    assert.deepEqual(encodeWsFramesJson(['{"frames":[{"a":1},{"b":2}]}']), conversation)
  })

  test('a tuple frame keeps every JSON.parse member at its position', () => {
    const rng = createRng(43)
    for (let i = 0; i < RUNS; i++) {
      const members = rng.subset<Json>([1, 'topic', null, { id: '7' }, ['x'], false], 1)
      const parsed = JSON.parse(JSON.stringify(members)) as Json[]
      const args: Record<string, unknown> = {}
      const slots = wsArrayFrameArgs(parsed, args)
      assert.deepEqual(args, Object.fromEntries(parsed.map((v, at) => [`$[${at}]`, v])))
      assert.deepEqual(
        slots.map(s => s.name),
        Object.keys(args),
      )
    }
  })

  test('GraphQL-over-WS replies read ok iff every opened id, and no other, is answered', () =>
    sweep(44, rng => {
      const ids = rng.subset(['1', '2', 'op'], 1)
      const answered = rng.subset(['1', '2', 'op', 'foreign'], 0)
      const open = ids.map(id =>
        JSON.stringify({ id, type: 'subscribe', payload: { query: '{ rec { id } }' } }),
      )
      const request = encodeWsFramesJson(open)
      const op = decodeGraphqlWsFrame(
        codecRequestView({ method: 'WS', pathTemplate: '/graphql', body: request }),
      )
      assert.deepEqual(op, { subprotocol: 'graphql-transport-ws', operationIds: ids })
      const next = answered.map(id =>
        JSON.stringify({ id, type: 'next', payload: { data: { rec: { id: '7' } } } }),
      )
      const garbled = rng.bool(0.2)
      const json = encodeWsFramesJson(garbled ? [...next, '{"id":'] : next)
      const { outcome } = decodeGraphqlWsResponse({ status: 101, headers: {}, json }, op!)
      const exact = !garbled && JSON.stringify(ids) === JSON.stringify(answered)
      assert.equal(outcome === 'ok', exact, JSON.stringify({ ids, answered, garbled, outcome }))
      return outcome === 'ok'
    }))
})

describe('codec differential fuzz: broker cookies', () => {
  const REQUEST = new URL('http://app.example.test/p/q')
  /** Set-Cookie lines as the fetch stack hands them over: `Headers` normalizes or refuses the raw value. */
  const setCookie = (line: string, url = REQUEST) =>
    parseSetCookieHeaderEntries(
      { 'set-cookie': new Headers([['set-cookie', line]]).getSetCookie() },
      url,
    )

  test('the default cookie path equals the URL directory of the request path', () => {
    const rng = createRng(51)
    for (let i = 0; i < RUNS; i++) {
      const url = new URL(REQUEST)
      url.pathname = `/${mutate(rng, 'a/b/c', ['/', '//', '..', '.', '%2F', 'a', ';'])}`
      const directory = new URL('.', url).pathname
      const want = directory.length > 1 ? directory.slice(0, -1) : directory
      assert.equal(normalizeCookiePath(undefined, url.pathname), want, url.pathname)
      assert.equal(
        normalizeCookiePath('relative', url.pathname),
        want,
        'a non-absolute Path attribute',
      )
    }
  })

  test('a Set-Cookie line lands only on a Domain the request host belongs to', () =>
    sweep(52, rng => {
      const labels = REQUEST.hostname.split('.')
      const own = [REQUEST.hostname, labels.slice(1).join('.')]
      const domain = rng.pick([
        null,
        ...own,
        `.${own[1]}`,
        own[1]!.toUpperCase(),
        'evil.test',
        `pp.${own[1]}`,
        'test',
      ])
      const value = rng.pick(['v1', 'a=b', '"q"', ''])
      const line = `sid=${value}${domain === null ? '' : `; Domain=${domain}`}`
      const host = domain === null ? null : new URL(`http://${domain.replace(/^\./, '')}`).hostname
      const entries = setCookie(line)
      assert.equal(entries.length, host === null || own.includes(host) ? 1 : 0, line)
      for (const { entry } of entries) {
        assert.equal(entry.cookie.value, value, line)
        assert.deepEqual(
          entry.cookie.scope,
          host === null
            ? { kind: 'host_only', host: REQUEST.hostname }
            : { kind: 'domain', domain: host },
          line,
        )
      }
      return entries.length === 1
    }))

  test('Expires equals Date.parse: a past instant deletes, a future one sets that instant', () =>
    sweep(53, rng => {
      const past = rng.bool()
      const at = Date.UTC(
        past ? rng.int(1995, 2020) : rng.int(2090, 2099),
        rng.int(0, 11),
        rng.int(1, 28),
        rng.int(0, 23),
      )
      const expires = new Date(at).toUTCString()
      const [got] = setCookie(`sid=v; Expires=${expires}`)
      assert.equal(got?.action, past ? 'delete' : 'set', expires)
      if (!past)
        assert.deepEqual(
          got?.entry.cookie.lifetime,
          { kind: 'until', at: Date.parse(expires) },
          expires,
        )
      return !past
    }))

  test('malformed values and unmet __Host- / __Secure- prefixes are dropped', () => {
    const https = new URL('https://app.example.test/p')
    for (const line of ['sid=x\0y', 'sid=x\ry']) {
      assert.throws(() => new Headers([['set-cookie', line]]), TypeError)
      assert.deepEqual(parseSetCookieHeaderEntries({ 'set-cookie': [line] }, REQUEST), [])
    }
    for (const line of ['__Host-s=v; Path=/', '__Host-s=v; Secure; Path=/p', '__Secure-s=v'])
      assert.deepEqual(setCookie(line, https), [], line)
    for (const line of ['__Host-s=v; Secure; Path=/', '__Secure-s=v; Secure'])
      assert.equal(setCookie(line, https).length, 1, line)
  })

  test('Cookie header pairs equal the first URLSearchParams reading of the same pairs', () => {
    const rng = createRng(54)
    for (let i = 0; i < RUNS; i++) {
      const pairs = Array.from(
        { length: rng.int(1, 4) },
        () => `${rng.pick(['a', 'b', 'sid'])}=${rng.canaryId('v')}`,
      )
      const params = new URLSearchParams(pairs.join('&'))
      const got = parseCookieHeaderPairs(pairs.join('; '))
      assert.deepEqual([...got.keys()].sort(), [...new Set(params.keys())].sort())
      for (const [name, value] of got) assert.equal(value, params.get(name), pairs.join('; '))
    }
  })
})
