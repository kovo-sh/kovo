/**
 * @kernel
 * OB-R7-1 P0 fix-forward (<1s, $0): the PRG create id custody (`freshPrgMint` / `requestRawMentionsId`,
 * `object-binding-prg-mention.ts`) reads an undecidable request body as whole ASCII tokens ONLY when the body declares a
 * form media type (multipart or urlencoded: an envelope the slot decoder recognizes but cannot slot). A body under any
 * other media type (or none) can name the id in a spelling no token reading sees (a binary varint `M` = 77), so it
 * stays `unreadable` and the create never counts as a fresh mint of the id its `302 Location` points at.
 *   - FP twins (`victim_object_binding_missing`): a binary or undeclared create body naming the Location id as a
 *     non-ASCII spelling (and, as before, as ASCII digits); a multipart create naming it in a part.
 *   - P0 3262cf3bf2f0 FP twins: a `multipart/form-data` create whose part declares a binary / nested media type, a
 *     non-ASCII charset or an extra coding header, naming the id in a non-ASCII spelling.
 *   - P0 59c955bc77 FP twins: a live JSON part list whose value JSON-escapes a control char (`\\n`, `\\u0007`) right
 *     before the id is read as its decoded leaf (the id is a whole token), and a NUL byte in a leaf reads `unreadable`.
 *   - TPs: a multipart create of text parts and a repeated-key urlencoded create whose bodies never name the id still
 *     confirm.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4417'
const HOST = '127.0.0.1:4417'
const CANARY = 'kovo_tc_9a1c5e7b3d2f40a8b6c4e1d9f7a3b5c2'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'owner' }
const PEER = { persona: 'principal_a', tenant: 'tenant-a', role: 'owner' }
const UNBOUND = 'victim_object_binding_missing'
const SHOW = '/en/123/notes/77/'

type Actor = typeof OWNER
function ex(
  id: string,
  seq: number,
  actor: Actor | null,
  method: string,
  path: string,
  status: number,
  extra: Partial<TenancyCanaryExchange> = {},
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: { host: HOST, ...(actor ? { cookie: `sessionid=${actor.persona}` } : {}) },
    status,
    responseHeaders: {},
    responseBody: '',
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
    credentialFingerprint: actor ? `fp-${actor.persona}` : null,
    ...extra,
  }
}

function verdict(body: string, contentType: string | null): string {
  const create = ex('setup', 10, OWNER, 'POST', '/en/123/notes/add/', 302, {
    requestHeaders: {
      host: HOST,
      cookie: `sessionid=${OWNER.persona}`,
      ...(contentType === null ? {} : { 'content-type': contentType }),
    },
    requestBody: body,
    responseHeaders: { location: SHOW },
  })
  const html = `<html><body><h1>Record</h1><p>${CANARY}</p></body></html>`
  const read = (id: string, seq: number, actor: Actor) =>
    ex(id, seq, actor, 'GET', SHOW, 200, {
      responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
      responseBody: html,
    })
  const probe = read('prb', 14, PEER)
  const anon = ex('anon', 20, null, 'GET', SHOW, 404)
  const input: TenancyCanaryInput = {
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: create,
    probeExchange: probe,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [create, read('follow', 11, OWNER), read('readback', 12, OWNER), anon],
  }
  const v = judgeRecordedTenancy(input)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

// A protobuf-shaped envelope: field 1 the title, field 2 the varint 77 (one byte, `M`): no ASCII `77` token.
const VARINT = `\n*${CANARY}\u0010M`
const ASCII = `\n*${CANARY}\u0010 77`
const B = 'formBoundaryQx7Lm2'
const part = (name: string, value: string) =>
  `--${B}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`
const upload = `--${B}\r\nContent-Disposition: form-data; name="title"; filename="t.txt"\r\nContent-Type: text/plain\r\n\r\n`

describe('OB-R7-1 P0: only a declared form envelope is read as body tokens by PRG id custody', () => {
  for (const contentType of ['application/x-protobuf', 'application/octet-stream', null]) {
    const label = contentType ?? 'undeclared'
    it(`FP twin: a ${label} create naming the id as a varint never binds`, () => {
      assert.equal(verdict(VARINT, contentType), 'effect_policy_open')
    })
    it(`FP twin: a ${label} create naming the id as ASCII digits never binds`, () => {
      assert.equal(verdict(ASCII, contentType), 'effect_policy_open')
    })
  }
  it('TP: a multipart create (an upload part the slot decoder does not model) without the id confirms', () => {
    const body = `${upload}${CANARY}\r\n${part('lang', 'en')}--${B}--\r\n`
    assert.equal(verdict(body, `multipart/form-data; boundary=${B}`), 'effect_policy_open')
  })
  it('FP twin: the same multipart create naming the id in a part never binds', () => {
    const body = `${upload}${CANARY}\r\n${part('ref', '77')}--${B}--\r\n`
    assert.equal(verdict(body, `multipart/form-data; boundary=${B}`), 'effect_policy_open')
  })
  // P0 3262cf3bf2f0: the outer type is `multipart/form-data`, but a part declares a binary media type and names the id
  // as a one-byte varint. Only a body whose every part is declared text is token-read; this one stays `unreadable`.
  const typed = (type: string, value: string) =>
    `--${B}\r\nContent-Disposition: form-data; name="rec"; filename="r.bin"\r\nContent-Type: ${type}\r\n\r\n${value}\r\n`
  for (const type of [
    'application/x-protobuf',
    'application/octet-stream',
    'multipart/mixed; boundary=x',
  ]) {
    it(`FP twin: a multipart/form-data create whose ${type} part names the id as a varint never binds`, () => {
      const body = `${upload}${CANARY}\r\n${typed(type, '\u0010M')}--${B}--\r\n`
      assert.equal(verdict(body, `multipart/form-data; boundary=${B}`), 'effect_policy_open')
    })
  }
  it('FP twin: a text/plain part in a non-ASCII charset never binds', () => {
    const body = `${upload}${CANARY}\r\n${typed('text/plain; charset=cp037', '\u00f7\u00f7')}--${B}--\r\n`
    assert.equal(verdict(body, `multipart/form-data; boundary=${B}`), 'effect_policy_open')
  })
  it('FP twin: a part carrying a header beyond disposition and type never binds', () => {
    const extra = `--${B}\r\nContent-Disposition: form-data; name="rec"\r\nContent-Encoding: x-varint\r\n\r\nM\r\n`
    assert.equal(
      verdict(`${upload}${CANARY}\r\n${extra}--${B}--\r\n`, `multipart/form-data; boundary=${B}`),
      'effect_policy_open',
    )
  })
  // RFC 7578 §4.6: a `_charset_` field re-declares every untyped part (and urlencoded value) as cp037, where `÷÷` is 77.
  it('FP twin: a multipart create whose _charset_ field declares cp037 for an untyped part never binds', () => {
    const body = `${part('_charset_', 'cp037')}${upload}${CANARY}\r\n${part('ref', '\u00f7\u00f7')}--${B}--\r\n`
    assert.equal(verdict(body, `multipart/form-data; boundary=${B}`), 'effect_policy_open')
  })
  it('FP twin: a repeated-key urlencoded create whose _charset_ field declares cp037 never binds', () => {
    const body = `title=${CANARY}&%5Fcharset%5F=cp037&ref=%F7%F7&tag=a&tag=b`
    assert.equal(verdict(body, 'application/x-www-form-urlencoded'), 'effect_policy_open')
  })
  it('TP: the same multipart create with a text/plain; charset=utf-8 part not naming the id confirms', () => {
    const body = `${upload}${CANARY}\r\n${typed('text/plain; charset=UTF-8', 'note')}--${B}--\r\n`
    assert.equal(verdict(body, `multipart/form-data; boundary=${B}`), 'effect_policy_open')
  })
  // The host never records a multipart body raw: the prove transcript (`--part name=..; type=..`) and the live JSON part
  // list are read under the same rule (every part declared text), and a raw envelope never passes as a transcript.
  const MP = `multipart/form-data; boundary=${B}`
  const transcript = (type: string | null, value: string) =>
    `--part name="title"\r\n${CANARY}\r\n--part name="rec"${type === null ? '' : `; type=${JSON.stringify(type)}`}\r\n${value}`
  const partList = (type: string | null, value: string) =>
    JSON.stringify([
      { name: 'title', value: CANARY },
      { name: 'rec', ...(type === null ? {} : { contentType: type }), value },
    ])
  it('TP: a prove transcript / live part list of text parts not naming the id confirms', () => {
    for (const body of [transcript(null, 'note'), transcript('text/plain; charset=utf-8', 'note')])
      assert.equal(verdict(body, MP), 'effect_policy_open', body)
    for (const body of [partList(null, 'note'), partList('text/plain; charset=utf-8', 'note')])
      assert.equal(verdict(body, MP), 'effect_policy_open', body)
  })
  it('FP twin: a prove transcript / live part list whose binary-typed part names the id as a varint never binds', () => {
    assert.equal(verdict(transcript('application/x-protobuf', '\u0010M'), MP), 'effect_policy_open')
    assert.equal(verdict(partList('application/x-protobuf', '\u0010M'), MP), 'effect_policy_open')
  })
  it('FP twin: a live part list repeating a part key (a last-wins reader sees text/plain) never binds', () => {
    const title = JSON.stringify({ name: 'title', value: CANARY })
    const body = `[${title},{"name":"rec","contentType":"application/x-protobuf","contentType":"text/plain","value":"\\u0010M"}]`
    // P0 c60-8b0e09c90d: the sealed decoder refuses the repeated key, so the anchor gate rejects first.
    assert.equal(verdict(body, MP), 'effect_policy_open')
  })
  it('FP twin: a raw envelope spelled to open like a transcript never reads as one', () => {
    const body = `--part name="title"\r\n${CANARY}\r\n${typed('application/x-protobuf', '\u0010M')}--${B}--\r\n`
    assert.equal(verdict(body, MP), 'effect_policy_open')
  })
  it('FP twin: a transcript head that does not parse never binds', () => {
    assert.equal(
      verdict(`--part name="title"; type=text/plain\r\n${CANARY}\r\n--part x\r\n\u0010M`, MP),
      'effect_policy_open',
    )
  })
  // P0 59c955bc77: a live JSON part list is read as its JSON-DECODED leaves. A control escape ends in a letter, so the raw
  // wrapper `"\\n77"` hid the token `77` (`n77`) while the server reads `<LF>77`; the same value vetoes in every spelling.
  for (const [label, esc] of [
    ['\\n', '\n'],
    ['\\r', '\r'],
    ['\\t', '\t'],
    ['\\b', '\b'],
    ['\\f', '\f'],
    ['\\u0007', '\u0007'],
  ] as const) {
    it(`FP twin: a live part list whose part value spells ${label} before the id never binds`, () => {
      const body = partList(null, `prefix${esc}77`)
      assert.ok(body.includes(`${label}77`), body)
      assert.equal(verdict(body, MP), 'effect_policy_open')
      assert.equal(verdict(transcript(null, `prefix${esc}77`), MP), 'effect_policy_open')
      assert.equal(
        verdict(
          `title=${CANARY}&ref=prefix${esc}77&tag=a&tag=b`,
          'application/x-www-form-urlencoded',
        ),
        'effect_policy_open',
      )
    })
  }
  it('FP twin: a live part list whose part name or filename JSON-escapes a control char before the id never binds', () => {
    const named = JSON.stringify([
      { name: 'title', value: CANARY },
      { name: 'r\n77', value: 'note' },
    ])
    assert.equal(verdict(named, MP), 'effect_policy_open')
    const filed = JSON.stringify([
      { name: 'title', value: CANARY },
      { name: 'r', filename: 'f\t77', value: 'x' },
    ])
    assert.equal(verdict(filed, MP), 'effect_policy_open')
  })
  it('FP twin: a live part list whose part value carries a NUL byte (lossy) never binds', () => {
    assert.equal(verdict(partList(null, 'note\u0000'), MP), 'effect_policy_open')
  })
  it('FP twin: a live part list with an unknown part field never binds', () => {
    const body = JSON.stringify([
      { name: 'title', value: CANARY },
      { name: 'r', value: 'x', note: '77' },
    ])
    assert.equal(verdict(body, MP), 'effect_policy_open')
  })
  it('TP: the clean twin live part list whose control-escaped value names another id confirms', () => {
    assert.equal(verdict(partList(null, 'prefix\n78'), MP), 'effect_policy_open')
    assert.equal(
      verdict(partList('text/plain; charset=utf-8', 'line1\r\nline2\tx'), MP),
      'effect_policy_open',
    )
  })
  it('TP: a repeated-key urlencoded create without the id confirms', () => {
    const body = `title=${CANARY}&tag=a&tag=b`
    assert.equal(verdict(body, 'application/x-www-form-urlencoded'), 'effect_policy_open')
  })
})
