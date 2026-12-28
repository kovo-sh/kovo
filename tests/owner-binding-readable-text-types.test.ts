/**
 * What a complete exchange of someone else does to the values the victim wrote. One that holds none of them keeps them
 * (a real leak stays bound), whatever its declared type; one that holds them removes them. Pure owner-binding primitive.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  KERNEL_JSON_WALK_MAX_NODES,
} from '../src/server/kernel/support/bounded-json-walk.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { victimWrittenValues } from '../src/server/proof-kernel/owner-binding.ts'

const RECORD = { title: 'Zephyr rollout 7731', note: 'Kestrel budget 5512' }
const OTHER = { title: 'Other plan 9', note: 'Heron budget 1200' }
const HELD = `${RECORD.title}; ${RECORD.note}`
const JSON_TYPE = { 'content-type': 'application/json' }
const step = (id: string, handle: string, over: Partial<ImpactStep>): ImpactStep => ({
  id,
  arm: 'control',
  method: 'POST',
  route: '/api/notes',
  pathAndQuery: '/api/notes',
  status: 201,
  actor: { handle, role: 'member', tenant: handle, auth: 'bearer', sameSite: null },
  json: { ok: true },
  body: '{"ok":true}',
  requestHeaders: {},
  responseHeaders: JSON_TYPE,
  ...over,
})
const kept = (other: Partial<ImpactStep>, record: Record<string, string> = RECORD): number => {
  const probe = step('prb', 'reader', {
    arm: 'probe',
    method: 'GET',
    status: 200,
    route: '/api/dashboard',
    pathAndQuery: '/api/dashboard',
    json: record,
    body: JSON.stringify(record),
  })
  return victimWrittenValues({
    probe,
    steps: [
      step('w', 'victim', { requestBody: JSON.stringify(record), requestHeaders: JSON_TYPE }),
      step('o', 'reader', other),
      probe,
    ],
    isVictim: a => a.handle === 'victim',
    isWrite: s => s.method === 'POST',
    isUnread: () => false,
  }).size
}
const answer = (type: string, body: string, status = 200): Partial<ImpactStep> => ({
  method: 'GET',
  status,
  json: undefined,
  body,
  responseHeaders: { 'content-type': type },
})
const send = (type: string, body: string): Partial<ImpactStep> => ({
  requestBody: body,
  requestHeaders: { 'content-type': type },
})

const CLEAR: Record<string, Partial<ImpactStep>> = {
  'a 403 of bare text labelled JSON': answer('application/json', 'Forbidden', 403),
  'a script file': answer('application/javascript', 'export const a = 1', 200),
  'a style sheet': answer('text/css', 'a { color: red }', 200),
  'an event stream': answer('text/event-stream', 'data: {"n":1}\n\n'),
  'a GraphQL document sent raw': send('application/graphql', '{ me { id } }'),
  'NDJSON sent with its last newline': send('application/x-ndjson', '{"a":1}\n{"b":2}\n'),
  'a multipart form': send(
    'multipart/form-data; boundary=b1',
    '--b1\r\nContent-Disposition: form-data; name="a"\r\n\r\nx\r\n--b1--\r\n',
  ),
}
for (const [name, other] of Object.entries(CLEAR))
  test(`TP: ${name} without the values keeps both`, () => assert.equal(kept(other), 2))

const inner = JSON.stringify(RECORD)
const HOLDS: Record<string, Partial<ImpactStep>> = {
  'a 403 of bare text labelled JSON': answer('application/json', HELD, 403),
  'a script file': answer('application/javascript', `const a = ${inner}`),
  'prose in an event stream': answer(
    'text/event-stream',
    `data: You saved ${RECORD.title} and ${RECORD.note}\n\n`,
  ),
  'HTML in an event stream': answer(
    'text/event-stream',
    `data: <li>${RECORD.title}</li><li>${RECORD.note}</li>\n\n`,
  ),
  'a JSON document inside a JSON string': send(
    'application/json',
    JSON.stringify({ payload: inner }),
  ),
  'a URL with an unencoded slash': send(
    'application/json',
    JSON.stringify({
      link: `https://a.test/x?back=/home&title=${encodeURI(RECORD.title)}&note=${encodeURI(RECORD.note)}`,
    }),
  ),
}
for (const [name, other] of Object.entries(HOLDS))
  test(`clean twin: ${name} holding the values removes both`, () => assert.equal(kept(other), 0))

/** The record spelled with escapes: the text holds no value in the open, a reader of the source still gets both. */
const spelled = (space: string): string => inner.replaceAll(' ', space)
const JS = 'application/javascript'
const ESCAPED: Record<string, Partial<ImpactStep>> = {
  'a script, \\u0020': answer(JS, `const a = ${spelled('\\u0020')}`),
  'a script, \\x20': answer(JS, `const a = ${spelled('\\x20')}`),
  'a script, \\u{20}': answer(JS, `const a = ${spelled('\\u{20}')}`),
  'a script link, \\u003d and percent escapes': answer(
    JS,
    `go("\\/new?title\\u003d${encodeURIComponent(RECORD.title)}\\u0026note\\u003d${encodeURIComponent(RECORD.note)}")`,
  ),
  'a GraphQL document': send(
    'application/graphql',
    `mutation { add(title: "${RECORD.title}", note: "${RECORD.note}") { id } }`.replaceAll(
      /(?<=\w) (?=\w+ \d)|(?<=\w) (?=\d)/g,
      '\\u0020',
    ),
  ),
  'JSON with a trailing comma': answer('application/json', `${spelled('\\u0020').slice(0, -1)},}`),
  'untyped JSON with a trailing comma': {
    requestBody: `${spelled('\\u0020').slice(0, -1)},}`,
    requestHeaders: {},
  },
}
for (const [name, other] of Object.entries(ESCAPED))
  test(`clean twin: ${name} holding the escaped values removes both`, () =>
    assert.equal(kept(other), 0))

const MORE_CLEAR: Record<string, Partial<ImpactStep>> = {
  'JSON with a trailing comma': answer('application/json', '{"title":"Other\\u0020plan",}'),
  'untyped bracketed prose': { requestBody: '[draft] plan', requestHeaders: {} },
  'bracketed plain text': send('text/plain', '[INFO] started'),
  'a script with escapes that name no character': answer(JS, 'a = "\\u{110000} \\xZ1 \\u12 \\q \\'),
}
for (const [name, other] of Object.entries(MORE_CLEAR))
  test(`TP: ${name} without the values keeps both`, () => assert.equal(kept(other), 2))

const ENTITY = '<!DOCTYPE n [<!ENTITY t "Other">]><n>&t;</n>'
const UNREAD: Record<string, Partial<ImpactStep>> = {
  'a DTD entity in a script': answer(JS, ENTITY),
  'a DTD entity in plain text': answer('text/plain', ENTITY),
  'a DTD entity labelled JSON': answer('application/json', ENTITY),
  'a DTD entity in untyped bracketed text': {
    requestBody: `[draft] ${ENTITY}`,
    requestHeaders: {},
  },
  'JSON cut inside a string': answer('application/json', '{"title":"Oth'),
  'a protobuf body': answer('application/x-protobuf', 'abc'),
  'a response over the body ceiling beside a parsed record': {
    body: ' '.repeat(1_048_577),
    json: { ok: true },
  },
}
for (const [name, other] of Object.entries(UNREAD))
  test(`fail closed: ${name} removes both`, () => assert.equal(kept(other), 0))

/** The publicness veto skips an owner reference it has no JSON for, so such a broadcast must leave nothing to bind. */
const reference = (type: string, body: string): Partial<ImpactStep> => ({
  ...answer(type, body),
  route: '/api/dashboard',
  pathAndQuery: '/api/dashboard',
  actor: { handle: 'victim', role: 'member', tenant: 'victim', auth: 'bearer', sameSite: null },
})
for (const [name, type, body] of [
  ['JSON with a trailing comma', 'application/json', `${inner.slice(0, -1)},}`],
  ['a script', JS, `const a = ${inner}`],
  ['untyped JSON with a trailing comma', '', `${inner.slice(0, -1)},}`],
] as const)
  test(`fail closed: an owner reference served as ${name} removes both`, () =>
    assert.equal(kept(reference(type, body)), 0))
test('TP: an owner reference whose JSON text decodes whole keeps both', () =>
  assert.equal(kept(reference('application/json', inner)), 2))

/** A deep or wide JSON document inside another body is read whole, its escapes decoded. */
type Note = typeof RECORD
const nest = (note: Note, depth: number): string =>
  `${'{"child":['.repeat(depth)}${JSON.stringify(note)}${']}'.repeat(depth)}`
const DOCUMENTS: Record<string, (note: Note) => string> = {
  deep: note => nest(note, KERNEL_JSON_WALK_MAX_DEPTH),
  // Far past any native call stack, and under the body ceiling once percent-encoded.
  'very deep': note => nest(note, 20_000),
  wide: note =>
    JSON.stringify([...Array.from({ length: KERNEL_JSON_WALK_MAX_NODES + 1 }, (_, i) => i), note]),
}
const escaped = (text: string): string => text.replaceAll(' ', '\\u0020')
const CARRIERS: Record<string, (doc: string) => Partial<ImpactStep>> = {
  'a JSON field': doc => send('application/json', JSON.stringify({ state: doc })),
  'a JSON string in a JSON string': doc =>
    send('application/json', JSON.stringify({ state: JSON.stringify(doc) })),
  'a form field': doc =>
    send('application/x-www-form-urlencoded', new URLSearchParams({ state: doc }).toString()),
  'a served JSON field': doc => {
    const json = { state: doc }
    return { method: 'GET', status: 200, json, body: JSON.stringify(json) }
  },
  'the body itself': doc => send('application/json', doc),
}
for (const [shape, documentOf] of Object.entries(DOCUMENTS))
  for (const [place, carrier] of Object.entries(CARRIERS)) {
    test(`TP: a ${shape} document in ${place} without the values keeps both`, () =>
      assert.equal(kept(carrier(documentOf(OTHER))), 2))
    test(`clean twin: a ${shape} document in ${place} holding the values removes both`, () =>
      assert.equal(kept(carrier(documentOf(RECORD))), 0))
    test(`clean twin: a ${shape} document in ${place} holding the escaped values removes both`, () =>
      assert.equal(kept(carrier(escaped(documentOf(RECORD)))), 0))
  }

test('fail closed: a deep document that repeats a key removes both', () => {
  const deep = `${'['.repeat(40)}{"a":"x","a":"y"}${']'.repeat(40)}`
  assert.equal(kept(send('application/json', JSON.stringify({ state: deep }))), 0)
})

/** Numerals no double carries: the reader sent the victim's value as a number, which decodes to another one. */
const LONG = { account: '9007199254740993', ledger: '1000000000000000000000' }
const numerals = `{"a":${LONG.account},"b":${LONG.ledger}}`
const NUMERAL_CARRIERS: Record<string, Partial<ImpactStep>> = {
  'a JSON request': send('application/json', numerals),
  'a document in a string': send('application/json', JSON.stringify({ state: numerals })),
  'a JSON response': { json: JSON.parse(numerals), body: numerals },
}
for (const [place, other] of Object.entries(NUMERAL_CARRIERS))
  test(`clean twin: long numerals in ${place} remove the same values written as strings`, () =>
    assert.equal(kept(other, LONG), 0))
test('TP: other long numerals keep the values', () =>
  assert.equal(kept(send('application/json', '{"a":9007199254740995,"b":2e21}'), LONG), 2))

/** A document in a string literal is escaped once per literal around it; only the innermost level spells the values. */
const LITERAL = { title: 'Zéphyr rollout 7731', note: 'Path C:\\new "Kestrel"' }
const OTHER_LITERAL = { title: 'Autre idée 9', note: 'Path C:\\old "Heron"' }
const asciiJson = (value: unknown): string =>
  JSON.stringify(value).replaceAll(/[é]/g, () => '\\u00e9')
const literalAt = (note: unknown, levels: number): string =>
  Array.from({ length: levels }).reduce<string>(text => asciiJson(text), asciiJson(note))
const LITERAL_CARRIERS: Record<string, (text: string) => Partial<ImpactStep>> = {
  'a script': text => answer(JS, `const a = JSON.parse(${text})`),
  'malformed JSON': text => answer('application/json', `{"state":${text},}`),
  'a link in a script': text => answer(JS, `go("/new?state=${encodeURIComponent(text)}")`),
}
for (const [place, carrier] of Object.entries(LITERAL_CARRIERS))
  for (const levels of [1, 2, 4]) {
    test(`clean twin: a document ${levels} literals deep in ${place} removes both values`, () =>
      assert.equal(kept(carrier(literalAt(LITERAL, levels)), LITERAL), 0))
    test(`TP: another document ${levels} literals deep in ${place} keeps both`, () =>
      assert.equal(kept(carrier(literalAt(OTHER_LITERAL, levels)), LITERAL), 2))
  }
test('fail closed: a text with more escape levels than the budget reads removes both', () =>
  assert.equal(kept(answer(JS, `\\${'u005c'.repeat(200_000)}`)), 0))
test('TP: a large script with nested escapes stays within the budget', () =>
  assert.equal(kept(answer(JS, 'a("\\\\\\\\x \\\\n %20 /\\\\d+/" + b / 2);\n'.repeat(12_000))), 2))

/** ECMA-262 escapes JSON has no spelling for: each names a character of the value. */
const TICKED = { title: 'Zéphyr `rollout` 7731', note: 'Costs $5512 `net`' }
const JS_ESCAPES: Record<string, (text: string) => string> = {
  'identity escapes': text => text.replace(/[`$]/g, c => `\\${c}`),
  'line continuations': text => text.replaceAll(' ', ' \\\r\n').replaceAll('5', '\\\n5'),
  'octal escapes': text => text.replaceAll('é', '\\351').replaceAll('$', '\\44'),
}
for (const [name, escape] of Object.entries(JS_ESCAPES)) {
  const script = (note: Record<string, string>) =>
    answer(JS, `a = \`${escape(note.title!)}\`; b = \`${escape(note.note!)}\``)
  test(`clean twin: a script holding the values with ${name} removes both`, () =>
    assert.equal(kept(script(TICKED), TICKED), 0))
  test(`TP: a script holding other values with ${name} keeps both`, () =>
    assert.equal(kept(script({ title: 'Autre `idée` 9', note: 'Costs $12' }), TICKED), 2))
}

/** Spellings no ECMA-262 or `encodeURIComponent` reading gives back: a kept lone backslash, a raw delimiter, a stray `%`. */
const LONE = { title: 'Zéphyr C:\\qux 7731', note: 'Café 2024\\12 plan' }
const DELIMITED = { title: 'Zephyr Q3/Q4 7731', note: 'Kestrel a=b 5512' }
const escapedAscii = (v: string): string => v.replace(/é/g, '\\u00e9')
const MIXED: Record<string, [Record<string, string>, (v: string) => string]> = {
  'a lone backslash beside unicode escapes': [LONE, v => `x = "${escapedAscii(v)}"\n`],
  'encodeURI and a stray percent sign': [
    DELIMITED,
    v => `go("/new?q=${encodeURI(v)}", "50% off")\n`,
  ],
}
for (const [name, [record, spell]] of Object.entries(MIXED))
  for (const type of ['text/plain', JS]) {
    const page = (note: Record<string, string>) =>
      answer(type, Object.values(note).map(spell).join(''))
    test(`clean twin: ${type} holding the values with ${name} removes both`, () =>
      assert.equal(kept(page(record), record), 0))
    test(`TP: ${type} holding other values with ${name} keeps both`, () =>
      assert.equal(kept(page(OTHER_LITERAL), record), 2))
  }
