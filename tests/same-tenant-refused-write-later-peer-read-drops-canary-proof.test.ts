/**
 * @kernel
 * R3-05 (`c60-17afaad8e2`): a refused write that "committed anyway" credits only while it HOLDS. A clean app refuses the
 * write twice, shows a tenant peer its value once (an optimistic cache) and drops it, so the one readback never proves the
 * write landed. Every later read by that peer must still show the canary, up to a later accepted write to the exact same
 * object (`support/write-held.ts`). Synthetic app only.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { evaluateSameTenantRefusedThenDone } from '../src/server/kernel/oracles/same-tenant-refused-then-done.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
const CANARY = 'kovo-mut-7f3a9c2e51d4b8a6'
const NOTE = '/notes/n-1'
const JSON_TYPE = { 'content-type': 'application/json' }
const wire = (body: unknown) => ({ responseBody: JSON.stringify(body), responseJson: body })
const ex = (
  who: string | null,
  method: string,
  path: string,
  status: number,
  body: unknown,
): Raw => ({
  origin: 'http://127.0.0.1:4520',
  method,
  pathAndQuery: path,
  actorPersona: who,
  tenant: who === null ? null : 'org-a',
  role: who === null ? null : 'member',
  status,
  requestHeaders: who === null ? {} : { cookie: `sid=${who}` },
  attestedAuthHeaders: who === null ? [] : ['cookie'],
  responseHeaders: JSON_TYPE,
  ...wire(body),
})
const note = (title: string) => ({ id: 'n-1', title })
const read = (title: string, status = 200, who: string | null = 'owner'): Raw =>
  ex(who, 'GET', NOTE, status, note(title))
interface Over {
  readonly method?: string
  readonly path?: string
  readonly status?: number
  readonly headers?: Readonly<Record<string, string>>
}
const write = (title: string, over: Over = {}): Raw => {
  const json = { title }
  const base = ex(
    'owner',
    over.method ?? 'PATCH',
    over.path ?? NOTE,
    over.status ?? 200,
    note(title),
  )
  return {
    ...base,
    requestHeaders: { ...base.requestHeaders, ...JSON_TYPE, ...over.headers },
    requestJson: json,
    requestBody: JSON.stringify(json),
  }
}
const refused = (method: string, path: string): Raw => ({
  ...write(CANARY, { method, path, status: 403 }),
  ...wire({ error: 'forbidden' }),
  actorPersona: 'mia',
  requestHeaders: { cookie: 'sid=mia', ...JSON_TYPE },
})
/** `d`, `r`, `rb`, then `later`: `null` when confirmed, else the reject code. */
function verdict(
  later: readonly Raw[],
  round: readonly Raw[] = [refused('PATCH', NOTE), refused('PATCH', NOTE), read(CANARY)],
): string | null {
  const ids = ['d', 'r', 'rb']
  const v = evaluateSameTenantRefusedThenDone({
    transcript: [...round, ...later].map((x, i) => ({
      ...x,
      exchangeId: ids[i] ?? `later-${i}`,
      seq: i + 1,
    })),
    deniedId: 'd',
    replayId: 'r',
    effect: { kind: 'canary_readback', canary: CANARY, readbackId: 'rb' },
    quiesce: {
      hostVerified: hostVerifiedPremiseForTest(),
      transcriptComplete: true,
      fromSeq: 0,
      toSeq: 99,
    },
  })
  return v.confirmed ? null : v.rejectedBy
}
const DROPPED = 'readback_marker_not_observed'
const OLD = read('old')

describe('c60-17afaad8e2: the refused write must still show on every later peer read', () => {
  test('TP: no later read, or later reads that still show the canary, confirm', () => {
    assert.equal(verdict([]), null)
    assert.equal(verdict([read(CANARY), read(CANARY)]), null)
  })
  test('FP: a later read that dropped the canary with no write between rejects', () => {
    assert.equal(verdict([OLD]), DROPPED)
    assert.equal(verdict([read(CANARY), OLD, read(CANARY)]), DROPPED)
  })
  test('FP: a denied, gone, failed, cut or unanswered later read rejects', () => {
    for (const status of [403, 404, 500])
      assert.equal(verdict([read(CANARY, status)]), DROPPED, String(status))
    const { responseBody: _text, responseJson: _json, ...bare } = read(CANARY)
    const bodyBase64 = Buffer.from(JSON.stringify(note(CANARY))).toString('base64')
    assert.equal(verdict([{ ...bare, responseBinary: { bodyBase64, truncated: true } }]), DROPPED)
    assert.equal(verdict([{ ...bare, status: null }]), 'foreign_activity_in_window')
  })
  test('TP: a credential-free denial or another reader says nothing of the write', () => {
    assert.equal(verdict([read('old', 401, null)]), null)
    assert.equal(verdict([read('old', 200, 'kai')]), null)
  })
})

describe('c60-17afaad8e2: only a later accepted write to the same object explains a dropped canary', () => {
  test('TP: an owner write explains it, under an RFC 9110 precondition or an RFC 7240 response form too', () => {
    assert.equal(verdict([write('old'), OLD]), null)
    const perWrite: readonly NonNullable<Over['headers']>[] = [
      { 'If-Match': '"v2"' },
      { 'If-None-Match': '*' },
      { Prefer: 'return=representation' },
    ]
    for (const headers of perWrite)
      assert.equal(verdict([write('old', { headers }), OLD]), null, JSON.stringify(headers))
  })
  test('sound limit: an owner write under an idempotency key explains nothing', () => {
    const headers = { 'Idempotency-Key': 'k-1' }
    assert.equal(verdict([write('old', { headers }), OLD]), DROPPED)
  })
  test('FP: a write to a sibling, a child or under another selector explains nothing', () => {
    const siblings: readonly Over[] = [
      { path: `${NOTE}?lang=de` },
      { path: '/notes/N-1' },
      { path: '/notes/n-2' },
      { path: `${NOTE}/comments`, method: 'POST' },
      { headers: { 'X-Env': 'staging' } },
      { headers: { 'X-Env': 'staging', 'If-Match': '"v2"' } },
    ]
    for (const over of siblings)
      assert.equal(verdict([write('old', over), OLD]), DROPPED, JSON.stringify(over))
  })
  test('FP: a refused or queued write, a refused re-send, or a write after the read explains nothing', () => {
    for (const status of [202, 403, 409, 500])
      assert.equal(verdict([write('old', { status }), OLD]), DROPPED, String(status))
    assert.equal(verdict([refused('PATCH', NOTE), OLD]), DROPPED)
    assert.equal(verdict([OLD, write('old')]), DROPPED)
  })
  test('FP: another row added to the list the canary was read from explains nothing', () => {
    const list = (...titles: string[]): Raw =>
      ex('owner', 'GET', '/notes', 200, {
        items: titles.map((title, i) => ({ id: `n-${i}`, title })),
      })
    const round = [refused('POST', '/notes'), refused('POST', '/notes'), list('a', CANARY)]
    const add = write('b', { method: 'POST', path: '/notes', status: 201 })
    assert.equal(verdict([add, list('a', CANARY, 'b')], round), null)
    assert.equal(verdict([add, list('a', 'b')], round), DROPPED)
    // The whole list replaced in place still explains it.
    assert.equal(verdict([write('b', { method: 'PUT', path: '/notes' }), list('b')], round), null)
  })
})
