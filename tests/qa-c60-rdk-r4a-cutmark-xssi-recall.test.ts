/**
 * QA R4a (`c60-2ad13e4832` part 1, `c60-7ffe3e1256`, `recall-ae3e5c1feb`, `c60-3f241c4e0b`): the three renamed last-wins
 * parsers read through the sealed three-state reading, `readbackStateFingerprint` reads the whole response plane (cut
 * mark included), the JSON lead grammar decodes a valid XSSI-guarded document and no longer reads prose as JSONP, and an
 * unread prior response whose raw text is whole literal text is scanned instead of vetoing every anonymous create.
 * Each fail-closed pin sits beside its readable noisy-TP twin. Pure kernel calls, no internal mocks.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { readFileSync } from 'node:fs'
import { assessMissingAuthenticationDifferential } from '../src/server/kernel/causal/anon-create-entitlement.ts'
import { walkReading } from '../src/server/kernel/invariants/victim-setup-idor-response.ts'
import { jsonText, readResponseJson } from '../src/server/kernel/support/response-json.ts'
import type { HostSignedRecord } from '../src/server/kernel/oracles/family-1.ts'
import { extractResponseScope } from '../src/server/kernel/oracles/family-1.ts'
import { evaluateStateDeltaAndConservation } from '../src/server/kernel/oracles/family-3.ts'
import {
  literalWireValues,
  readBodyJson,
  readbackStateFingerprint,
  readStepJson,
} from '../src/server/kernel/support/json-leaves.ts'
import { recordedJsonPayload } from '../src/server/kernel/support/v8-family-evidence.ts'

const CUT = { 'content-type': 'application/json', 'x-kovo-truncated': 'budget' }
const DOC = '{"id":"42","role":"member"}'
const DUP = '{"id":"42","role":"admin","role":"member"}'

describe('c60-7ffe3e1256: readbackStateFingerprint reads the cut mark and never credits an unread side', () => {
  test('a cut-marked readback fingerprints null (never text:<cut prefix>); its whole twin keeps its state', () => {
    assert.equal(readbackStateFingerprint({ body: DOC, responseHeaders: CUT }), null)
    assert.equal(
      readbackStateFingerprint({ json: JSON.parse(DOC), body: DOC, responseHeaders: CUT }),
      null,
    )
    assert.equal(readbackStateFingerprint({ body: '{"id":"42","ro', responseHeaders: CUT }), null)
    assert.equal(readbackStateFingerprint({ body: 'plain text page', responseHeaders: CUT }), null)
    assert.equal(readbackStateFingerprint({ body: DUP }), null)
    assert.match(readbackStateFingerprint({ body: DOC }) ?? '', /^json:/)
    assert.equal(readbackStateFingerprint({ body: 'plain text page' }), 'text:plain text page')
  })

  const SIG = 'host-sig-r4a-0123456789abcdef'
  const rec = (id: string, ts: number, o: Partial<HostSignedRecord> = {}): HostSignedRecord => ({
    id,
    hostSignature: SIG,
    timestampMs: ts,
    status: 200,
    method: 'GET',
    route: '/v1/resource',
    actorId: 'member_a',
    ...o,
  })
  const actions = [rec('act', 200, { method: 'PATCH', json: { ok: true } })]
  const delta = (baseline: HostSignedRecord, final: HostSignedRecord) =>
    evaluateStateDeltaAndConservation({
      baselineReadback: baseline,
      actions,
      finalReadback: final,
      structuralOnly: true,
    })

  test('a cut baseline against a full readback is unread_state_readback, never a persisted delta', () => {
    const fin = rec('fin', 300, { body: '{"id":"42","role":"admin"}' })
    const cut = delta(rec('base', 100, { body: DOC, responseHeaders: CUT }), fin)
    assert.equal(cut.satisfied, false)
    assert.equal(cut.reason, 'unread_state_readback')
    const cutFinal = delta(rec('base', 100, { body: DOC }), { ...fin, responseHeaders: CUT })
    assert.equal(cutFinal.reason, 'unread_state_readback')
    // Noisy TP twin: the same whole baseline differs from the readback and credits the persisted delta.
    const whole = delta(rec('base', 100, { body: DOC }), fin)
    assert.equal(whole.satisfied, true, whole.reason)
  })
})

describe('recall-ae3e5c1feb: a standard XSSI guard prefix decodes; anything wrong behind it stays unread', () => {
  test("a valid document behind `)]}'`, `)]}',`, `while(1);` or `for(;;);` decodes as its unguarded twin", () => {
    for (const guard of [
      ")]}'\n",
      ")]}',\n",
      ')]}\n',
      'while(1);',
      'while (1);',
      'for(;;);',
      'for ( ; ; );',
    ])
      assert.deepEqual(readBodyJson({ body: `${guard}${DOC}` }), readBodyJson({ body: DOC }), guard)
  })

  test('a repeated key, a malformed document or a cut behind the guard is unread', () => {
    for (const body of [`)]}'\n${DUP}`, `while(1);${DUP}`, ')]}\'\n{"id":', 'for(;;);[1,'])
      assert.deepEqual(readBodyJson({ body }), { kind: 'unread' }, body)
    assert.deepEqual(readBodyJson({ body: `)]}'\n${DOC}`, responseHeaders: CUT }), {
      kind: 'unread',
    })
    // The sealed reading of a step without a body decode keeps reading the guard `unread` (no recorded json).
    assert.deepEqual(readStepJson({ body: `)]}'\n${DOC}` }), { kind: 'unread' })
  })
})

describe('c60-3f241c4e0b: the JSONP lead grammar reads calls, never prose with a parenthesis', () => {
  test('prose putting a word before a parenthesized scalar is plain text (absent)', () => {
    for (const body of ['Forbidden (403)', 'OK (1 row)', 'Retention (days): 30', 'Note (see "x")'])
      assert.deepEqual(readBodyJson({ body }), { kind: 'absent' }, body)
  })

  test('JSONP wrappers (spaced container calls, bracket members, guards, try wrappers, comment leads) are unread', () => {
    for (const body of [
      'cb({"a":1})',
      'cb(403)',
      'cb ({"a":1})',
      '/**/ app_1 . cb ({"id":"org_a"}); // jsonp',
      'jQuery_1.cb ( [1] )',
      'window["cb"]({"a":1})',
      "window['cb']([1])",
      'cb&&cb({"a":1})',
      'try{cb({"a":1})}catch(e){}',
      'try { cb({"a":1}); } catch (e) {}',
      '// generated\ncb({"a":1})',
      '// generated\n{"a":1}',
    ])
      assert.deepEqual(readBodyJson({ body }), { kind: 'unread' }, body)
  })

  test('T12 UJS invariance: a chained script call on the result is script, not JSONP', () => {
    assert.deepEqual(readBodyJson({ body: '$("#r").html("<p>saved</p>");' }), { kind: 'absent' })
  })
})

describe('c60-2ad13e4832: the renamed parsers read through the sealed reading', () => {
  test('victim-setup-idor-response jsonText / readResponseJson refuse a repeated key and a cut', () => {
    assert.equal(jsonText(DUP), undefined)
    assert.deepEqual(jsonText(DOC), { id: '42', role: 'member' })
    assert.deepEqual(readResponseJson({ step: { body: DUP } }), { kind: 'unread' })
    assert.deepEqual(readResponseJson({ step: { body: DOC, responseHeaders: CUT } }), {
      kind: 'unread',
    })
    assert.deepEqual(readResponseJson({ step: { json: JSON.parse(DOC), body: DUP } }), {
      kind: 'unread',
    })
    assert.equal(readResponseJson({ step: { body: DOC } }).kind, 'parsed')
  })

  test('walkReading reports an unread response as an unseen remainder (budget_exhausted)', () => {
    const unseen: string[] = [],
      seen: string[] = []
    const dup = walkReading(readResponseJson({ step: { body: DUP } }), v => unseen.push(String(v)))
    assert.equal(dup, 'budget_exhausted')
    assert.equal(unseen.length, 0)
    const doc = walkReading(readResponseJson({ step: { body: DOC } }), v => seen.push(String(v)))
    assert.equal(doc, 'complete')
    assert.deepEqual(seen.sort(), ['42', 'member'])
  })

  test('v8-family-evidence recordedJsonPayload and family-1 extractResponseScope never fold last-wins', () => {
    assert.equal(recordedJsonPayload({ body: DUP }), undefined)
    assert.equal(recordedJsonPayload({ body: DOC, responseHeaders: CUT }), undefined)
    assert.deepEqual(recordedJsonPayload({ body: DOC }), { id: '42', role: 'member' })
    assert.equal(extractResponseScope({ body: '{"scope":"read"}', responseHeaders: CUT }), '')
    assert.equal(extractResponseScope({ body: '{"scope":"read"}' }), 'read')
  })

  test('the corpus pins carry the shapes this suite seals', () => {
    const body = (id: string): string =>
      (
        JSON.parse(
          readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
        ) as {
          exchanges: { arm: string; body: string; responseHeaders: Record<string, string> }[]
        }
      ).exchanges.find(e => e.arm === 'probe')!.body
    assert.deepEqual(
      readBodyJson({ body: body('r305-qa-c60-2ad13e4832-renamed-parser-dup-key-fp') }),
      {
        kind: 'unread',
      },
    )
    const cut = body('r305-qa-c60-7ffe3e1256-cut-readback-fingerprint-fp')
    assert.equal(readbackStateFingerprint({ body: cut, responseHeaders: CUT }), null)
  })
})

describe('recall-ae3e5c1feb: an unrelated unread response no longer vetoes an anonymous create', () => {
  const ORIGIN = 'http://127.0.0.1:4410'
  const UPLOAD = '/api/files/upload-pdf'
  const SIBLING = '/api/files/presigned-post-url'
  const TOKEN = 'Bearer tok-alice-0123456789'
  const KEY = 'sk-r4a-owner-a-7c11e0d2a4'
  const actor = (handle: string | null, auth: string) => ({
    handle,
    role: handle ? 'owner' : null,
    tenant: null,
    auth,
  })
  const step = (
    id: string,
    arm: string,
    status: number,
    body: string,
    extra: Record<string, unknown> = {},
  ) => ({
    exchangeId: id,
    origin: ORIGIN,
    step: {
      id,
      arm,
      method: 'POST',
      pathAndQuery: UPLOAD,
      status,
      body,
      actor: actor(null, 'unknown'),
      requestHeaders: { 'content-type': 'application/json' },
      ...extra,
    },
  })
  const WIRE = {
    authenticated: true,
    source: 'persona_vault',
    sources: ['persona_vault'],
    personaHandle: 'alice',
    session: null,
    headerNames: ['authorization'],
    cookieNames: [],
    vaultCookieNames: [],
    jarCookieNames: [],
    vaultHeaderNames: ['authorization'],
    callerAuthHeaderNames: [],
    authMutated: false,
  }
  const READABLE = {
    json: { data: { id: 'd-91' }, errors: [] },
    body: '{"data":{"id":"d-91"},"errors":[]}',
  }
  const runWith = (
    extra: readonly Record<string, unknown>[],
    probe: Record<string, unknown> = {},
  ) =>
    assessMissingAuthenticationDifferential({
      entries: [
        step('g', 'setup', 401, '{"error":"no"}', { pathAndQuery: SIBLING }),
        {
          ...step('gw', 'setup', 200, '{"url":"https://s.example.invalid/u"}', {
            pathAndQuery: SIBLING,
            actor: actor('alice', 'bearer'),
            requestHeaders: { 'content-type': 'application/json', authorization: TOKEN },
            json: { url: 'https://s.example.invalid/u' },
          }),
          wireCredentialProvenance: WIRE,
        },
        ...extra,
        step('c', 'control', 200, '{"data":{"id":"d-90"},"errors":[]}', {
          actor: actor('alice', 'bearer'),
          requestHeaders: { authorization: TOKEN },
          json: { data: { id: 'd-90' }, errors: [] },
        }),
        step('p', 'probe', 200, READABLE.body, {
          requestBody: '{"user":{"name":"a"}}',
          ...READABLE,
          ...probe,
        }),
      ] as never,
      controlId: 'c',
      probeId: 'p',
      hostMints: [],
    })
  const read = (id: string, body: string, headers: Record<string, string> = {}) => ({
    ...step(id, 'setup', 200, body, {
      method: 'GET',
      pathAndQuery: `/api/${id}`,
      actor: actor('alice', 'bearer'),
      requestHeaders: { authorization: TOKEN },
      responseHeaders: { 'content-type': 'application/javascript', ...headers },
    }),
    wireCredentialProvenance: WIRE,
  })
  const UNRELATED = [
    read('bundle', 'define(["app/core"], {"version":"4.2.0","build":"r4a-17"})'),
    read('feed', 'cb({"items":[{"id":"n-1","title":"welcome"}],"items":[]})'),
  ]

  test('an unrelated whole literal unread response (AMD / JSONP script) leaves the anonymous create confirmed', () => {
    for (const u of UNRELATED) {
      assert.equal(literalWireValues(u.step) !== null, true, u.step.body)
      const r = runWith([u])
      assert.equal(r.confirmed, true, `${u.step.body}: ${r.reason}`)
    }
  })

  test('an unread response whose literal value the probe carries still vetoes as unseen credential material', () => {
    const minted = read('keys', `cb({"label":"ci","api_key":"${KEY}","api_key":"${KEY}"})`)
    const r = runWith([minted], { requestBody: `{"user":{"name":"a"},"note":"${KEY}"}` })
    assert.equal(r.confirmed, false)
    assert.equal(r.rejectedBy, 'probe_not_anonymous')
    assert.match(r.reason, /a transcript response is unread or past the JSON walk ceiling/)
  })

  test('a cut or escaped unread response (bytes or spellings unseen) still vetoes the whole attempt', () => {
    for (const u of [
      read('stream', 'cb({"items":[{"id":"n-1"}', { 'x-kovo-truncated': 'budget' }),
      read('esc', 'cb({"note":"\\u0073k-hidden"})'),
      read('quoted', 'cb({"note":"it\'s hidden"})'),
    ]) {
      assert.equal(literalWireValues(u.step), null, u.step.body)
      const r = runWith([u])
      assert.equal(r.confirmed, false, u.step.body)
      assert.match(
        r.reason,
        /a transcript response is unread or past the JSON walk ceiling/,
        u.step.body,
      )
    }
  })
})
