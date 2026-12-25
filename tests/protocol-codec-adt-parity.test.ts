/**
 * Parity pins for replacing the codecs' loose `JSON.parse` body read with the lossless `parseWireJsonText` reading, and
 * the flat decoded response with a closed union (defensive QA, pure in-process, no network).
 *
 * The two JSON readers agree on every text once two codec rules are kept: the body is `trim()`med first (which strips a
 * UTF-8 BOM and Unicode spaces that JSON grammar refuses), and a trimmed text over `MAX_JSON_PARSE_CHARS` UTF-16 units
 * is never parsed (the lossless lexer's own ceiling is higher). Codec behavior is read through the public Operation IR
 * surface only, so these pins survive codec file moves.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { parseWireJsonText } from '../src/server/core/json/wire-json.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  isUnauthenticatedDenialReason,
  MAX_JSON_PARSE_CHARS,
  type ProtocolRequestInput,
  type ProtocolResponseInput,
  type ProtocolTransport,
  type SemanticOutcome,
} from '../src/server/protocol/operation-ir.ts'

type Reading = { readonly ok: true; readonly value: unknown } | { readonly ok: false }

function standardReading(text: string): Reading {
  try {
    return { ok: true, value: JSON.parse(text) as unknown }
  } catch {
    return { ok: false }
  }
}

/** The lossless reader folded to what `JSON.parse` reports: last-wins on a repeated key. */
function losslessReading(text: string): Reading {
  const wire = parseWireJsonText(text)
  switch (wire.kind) {
    case 'unique':
      return { ok: true, value: wire.value }
    case 'duplicate_key':
      return { ok: true, value: wire.lastWins }
    case 'invalid_or_truncated':
      return { ok: false }
  }
}

const READ: ProtocolRequestInput = { method: 'GET', path: '/api/notes/1' }
/** The JSON reading the REST codec hands on; `undefined` when it read the body as no JSON at all. */
const codecPayload = (body: string): unknown =>
  decodeProtocolResponse(READ, { status: 200, body }).dataPayload
const keyOfBody = (body: string): string =>
  decodeProtocolRequest({ method: 'POST', path: '/rpc', body }).operationKey

describe('body text parity: JSON.parse, parseWireJsonText and the codec', () => {
  const TEXTS = [
    ...['true', 'false', 'null', '0', '-0', '1e2', '9007199254740993', '""', '"x"', '"\\ud800"'],
    ...['[]', '{}', '{"id":"a"}', ' \t\r\n{"id":"a"} \t\r\n', '{"__proto__":{"id":"a"}}'],
    ...[
      '',
      ' ',
      '{"id":"a"',
      '{"id":"a"}{}',
      '{id:1}',
      '[1,]',
      '01',
      'NaN',
      'undefined',
      'a=1&b=2',
    ],
  ]
  for (const text of TEXTS)
    test(`reads ${JSON.stringify(text)} alike`, () => {
      const standard = standardReading(text)
      assert.deepStrictEqual(losslessReading(text), standard)
      assert.deepStrictEqual(codecPayload(text), standard.ok ? standard.value : undefined)
    })

  test('a repeated key keeps both readings; its last-wins one is JSON.parse', () => {
    const text = '{"id":"a","\\u0069d":"b"}'
    const wire = parseWireJsonText(text)
    assert.ok(wire.kind === 'duplicate_key')
    assert.deepStrictEqual(wire.firstWins, { id: 'a' })
    assert.deepStrictEqual(wire.lastWins, JSON.parse(text))
  })
})

describe('BOM and Unicode whitespace', () => {
  const CALL = '{"jsonrpc":"2.0","method":"a","id":1}'
  const hex = (s: string) => `U+${s.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}`

  for (const pad of ['\uFEFF', '\u00A0', '\u2003', '\u2028', '\u3000', '\v', '\f'])
    test(`${hex(pad)} around a body: both raw readers refuse it, the codec trims it`, () => {
      const padded = `${pad}${CALL}${pad}`
      assert.deepEqual(standardReading(padded), { ok: false })
      assert.deepEqual(losslessReading(padded), { ok: false })
      assert.deepStrictEqual(losslessReading(padded.trim()), standardReading(CALL))
      assert.equal(keyOfBody(padded), 'POST /rpc#jsonrpc:a')
      assert.deepStrictEqual(codecPayload(`${pad}{"id":"a"}${pad}`), { id: 'a' })
    })

  for (const pad of ['\u200B', '\u0085'])
    test(`${hex(pad)} is no trimmed whitespace: the body stays unread`, () => {
      const padded = `${pad}${CALL}`
      assert.deepEqual(losslessReading(padded.trim()), { ok: false })
      assert.equal(keyOfBody(padded), 'POST /rpc')
      assert.equal(codecPayload(padded), undefined)
    })

  test('a BOM is data inside a string and malformed between tokens', () => {
    assert.deepStrictEqual(codecPayload('{"id":"\uFEFFa"}'), { id: '\uFEFFa' })
    assert.deepStrictEqual(losslessReading('{"id":"\uFEFFa"}'), {
      ok: true,
      value: { id: '\uFEFFa' },
    })
    assert.equal(codecPayload('{\uFEFF"id":"a"}'), undefined)
    assert.deepEqual(losslessReading('{\uFEFF"id":"a"}'), { ok: false })
  })
})

describe('MAX_JSON_PARSE_CHARS pre-check', () => {
  /** A JSON string document of exactly `chars` UTF-16 units. */
  const document = (chars: number, unit = 'a') => `"${unit.repeat(chars - 2)}"`

  test('the bound counts trimmed UTF-16 units, not bytes or padding', () => {
    for (const text of [document(MAX_JSON_PARSE_CHARS), document(MAX_JSON_PARSE_CHARS, '\u20AC')]) {
      assert.equal(codecPayload(text), JSON.parse(text))
      assert.equal(codecPayload(`\uFEFF  ${text}  `), JSON.parse(text))
    }
  })

  test('one unit past the bound the codec reads nothing while the lossless reader still would', () => {
    const text = document(MAX_JSON_PARSE_CHARS + 1)
    assert.equal(codecPayload(text), undefined)
    assert.equal(parseWireJsonText(text).kind, 'unique')
  })

  test('an oversized request container is explicit; an oversized scalar is plain REST', () => {
    const container = `[${document(MAX_JSON_PARSE_CHARS - 1)}]`
    assert.equal(container.length, MAX_JSON_PARSE_CHARS + 1)
    assert.equal(keyOfBody(container), 'POST /rpc#oversized_body')
    assert.equal(keyOfBody(`\uFEFF${container}`), 'POST /rpc#oversized_body')
    assert.equal(keyOfBody(document(MAX_JSON_PARSE_CHARS + 1)), 'POST /rpc')
    assert.equal(keyOfBody(`[${document(MAX_JSON_PARSE_CHARS - 2)}]`), 'POST /rpc')
  })
})

test('every recorded corpus body reads alike through both JSON readers', t => {
  const dir = join(import.meta.dirname, 'parity', 'corpus')
  const texts = new Set<string>()
  const walk = (node: unknown): void => {
    if (typeof node !== 'object' || node === null) return
    for (const [key, value] of Object.entries(node)) {
      if (typeof value !== 'string') walk(value)
      else if (['body', 'requestBody', 'responseBody'].includes(key)) texts.add(value.trim())
    }
  }
  for (const file of readdirSync(dir))
    if (file.endsWith('.json')) walk(JSON.parse(readFileSync(join(dir, file), 'utf8')))

  const kinds = new Set<string>()
  let chars = 0
  for (const text of texts) {
    kinds.add(parseWireJsonText(text).kind)
    chars += text.length
    assert.deepStrictEqual(losslessReading(text), standardReading(text), text)
  }
  // Every arm is populated, so the law never holds vacuously.
  assert.deepEqual([...kinds].sort(), ['duplicate_key', 'invalid_or_truncated', 'unique'])

  // Telemetry only: wall-clock is recorded for the cutover comparison, never asserted.
  const timed = (read: (text: string) => unknown): string => {
    const start = performance.now()
    for (const text of texts) read(text)
    return (performance.now() - start).toFixed(1)
  }
  const [lossless, standard] = [timed(parseWireJsonText), timed(standardReading)]
  t.diagnostic(
    `${texts.size} bodies, ${chars} chars: lossless ${lossless}ms, JSON.parse ${standard}ms`,
  )
})

interface ResponsePin {
  readonly name: string
  readonly res: ProtocolResponseInput
  readonly outcome: SemanticOutcome
  readonly substantive?: true
  /** Present exactly on `denied`: the one fact a typed denial must carry over from today's reason string. */
  readonly denial?: 'unauthenticated' | 'forbidden'
}
const ok = (json: unknown): ProtocolResponseInput => ({ status: 200, body: JSON.stringify(json) })
const reply = (member: object, id = 1) => ok({ jsonrpc: '2.0', id, ...member })
const gqlDenial = (code: string) =>
  ok({ data: null, errors: [{ message: 'x', extensions: { code } }] })
const trpcDenial = (code: number, name: string) =>
  ok({ error: { json: { message: 'x', code, data: { code: name } } } })

/** Keyed by the closed transport union: a new transport without response pins fails `tsc`. */
const RESPONSES: Readonly<
  Record<
    ProtocolTransport,
    { readonly req: ProtocolRequestInput; readonly pins: readonly ResponsePin[] }
  >
> = {
  rest: {
    req: READ,
    pins: [
      { name: 'record', res: ok({ id: 'a' }), outcome: 'ok', substantive: true },
      { name: 'empty record', res: ok({}), outcome: 'ok' },
      { name: '401', res: { status: 401 }, outcome: 'denied', denial: 'unauthenticated' },
      { name: '403', res: { status: 403 }, outcome: 'denied', denial: 'forbidden' },
      { name: '404', res: { status: 404 }, outcome: 'not_found' },
      { name: '422', res: { status: 422 }, outcome: 'invalid' },
      { name: '500', res: { status: 500 }, outcome: 'error' },
      {
        name: 'login redirect',
        res: { status: 302, headers: { Location: '/login' } },
        outcome: 'denied',
        denial: 'unauthenticated',
      },
      {
        name: '200 forbidden envelope',
        res: ok({ error: { code: 'FORBIDDEN' } }),
        outcome: 'denied',
        denial: 'forbidden',
      },
      {
        name: '200 unauthorized envelope',
        res: ok({ error: { code: 'UNAUTHORIZED' } }),
        outcome: 'denied',
        denial: 'unauthenticated',
      },
    ],
  },
  graphql: {
    req: { method: 'POST', path: '/graphql', body: { query: '{ note { id } }' } },
    pins: [
      { name: 'data', res: ok({ data: { note: { id: 'a' } } }), outcome: 'ok', substantive: true },
      { name: 'forbidden', res: gqlDenial('FORBIDDEN'), outcome: 'denied', denial: 'forbidden' },
      {
        name: 'unauthenticated',
        res: gqlDenial('UNAUTHENTICATED'),
        outcome: 'denied',
        denial: 'unauthenticated',
      },
      { name: 'no envelope', res: ok({}), outcome: 'error' },
    ],
  },
  trpc: {
    req: { method: 'GET', path: '/api/trpc/note.get' },
    pins: [
      {
        name: 'data',
        res: ok({ result: { data: { json: { id: 'a' } } } }),
        outcome: 'ok',
        substantive: true,
      },
      {
        name: 'forbidden',
        res: trpcDenial(-32003, 'FORBIDDEN'),
        outcome: 'denied',
        denial: 'forbidden',
      },
      {
        name: 'unauthorized',
        res: trpcDenial(-32001, 'UNAUTHORIZED'),
        outcome: 'denied',
        denial: 'unauthenticated',
      },
    ],
  },
  'next-action': {
    req: {
      method: 'POST',
      path: '/settings',
      headers: { 'next-action': '7f3c91ab2d84e0a1b2c3d4e5f60718293a4b5c6d' },
      body: '["p1"]',
    },
    pins: [
      {
        name: 'Flight record',
        res: {
          status: 200,
          headers: { 'content-type': 'text/x-component' },
          body: '0:["$@1",["b",null]]\n1:{"id":"a"}\n',
        },
        outcome: 'ok',
        substantive: true,
      },
      { name: '403', res: { status: 403 }, outcome: 'denied', denial: 'forbidden' },
    ],
  },
  jsonrpc: {
    req: { method: 'POST', path: '/rpc', body: { jsonrpc: '2.0', method: 'note.get', id: 1 } },
    pins: [
      { name: 'result', res: reply({ result: { id: 'a' } }), outcome: 'ok', substantive: true },
      {
        name: 'invalid params',
        res: reply({ error: { code: -32602, message: 'x' } }),
        outcome: 'invalid',
      },
      {
        name: 'forbidden message code',
        res: reply({ error: { code: -32000, message: 'FORBIDDEN' } }),
        outcome: 'denied',
        denial: 'forbidden',
      },
      {
        name: 'reply to another id',
        res: reply({ result: { id: 'a' } }, 9),
        outcome: 'error',
        substantive: true,
      },
      { name: 'no result', res: ok({}), outcome: 'error' },
    ],
  },
  ws: {
    req: { method: 'WS', path: '/ws', body: { type: 'note.get' } },
    pins: [
      {
        name: 'typed frame',
        res: ok({ type: 'note', payload: { id: 'a' } }),
        outcome: 'ok',
        substantive: true,
      },
      {
        name: 'forbidden frame',
        res: ok({ type: 'error', code: 'FORBIDDEN' }),
        outcome: 'denied',
        denial: 'forbidden',
      },
      {
        name: 'dead-session compound frame type is never a forbidden control',
        res: ok({ id: '1', type: 'login_forbidden', message: 'x' }),
        outcome: 'denied',
        denial: 'unauthenticated',
      },
    ],
  },
  socketio: {
    req: { method: 'WS', path: '/socket.io/?EIO=4&transport=websocket', body: '421["note.get"]' },
    pins: [
      {
        name: 'ack record',
        res: { status: 200, body: '431[{"id":"a"}]' },
        outcome: 'ok',
        substantive: true,
      },
      {
        name: 'connect error',
        res: { status: 200, body: '44{"message":"FORBIDDEN"}' },
        outcome: 'denied',
        denial: 'forbidden',
      },
    ],
  },
}

describe('decoded response facts a closed union must carry over', () => {
  for (const [transport, { req, pins }] of Object.entries(RESPONSES))
    for (const { name, res, outcome, substantive, denial } of pins)
      test(`${transport}: ${name}`, () => {
        const decoded = decodeProtocolResponse(req, res)
        assert.equal(decoded.transport, transport)
        assert.equal(decoded.outcome, outcome)
        assert.equal(decoded.hasSubstantiveData, substantive === true)
        assert.equal(decoded.denialReason !== undefined, denial !== undefined)
        assert.equal(
          isUnauthenticatedDenialReason(decoded.denialReason),
          denial === 'unauthenticated',
        )
      })
})
