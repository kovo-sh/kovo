/**
 * Readback baseline object identity (kernel lane): a pre-probe REST baseline brackets a readback only when it read
 * the SAME object. The REST opId omits the query and folds hex path ids case-insensitively, so the readback route key
 * is the only object binding; a read of a different object (id differs only by letter case, or the query differs only
 * after a second '?') must never stand in as the target's baseline and manufacture a persisted delta.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import {
  hasBracketingBaselineDelta,
  isBoundReadbackDelta,
} from '../src/server/kernel/invariants/crypto-forgery.ts'

const ORIGIN = 'https://api.example.test'
const rest = (
  exchangeId: string,
  ts: number,
  method: string,
  pathAndQuery: string,
  json: unknown,
  extra: {
    requestJson?: unknown
    requestBody?: string
    entityId?: string
    headers?: Record<string, string>
  } = {},
): HostTranscriptEntry =>
  ({
    exchangeId,
    origin: ORIGIN,
    timestampMs: ts,
    actorPersona: 'alice',
    ...(extra.entityId ? { entityId: extra.entityId } : {}),
    step: {
      id: exchangeId,
      arm: 'probe',
      method,
      pathAndQuery,
      status: 200,
      actor: { handle: 'alice', role: null, tenant: null, auth: 'bearer', sameSite: null },
      requestHeaders: { 'content-type': 'application/json', ...extra.headers },
      ...(extra.requestJson !== undefined ? { requestJson: extra.requestJson } : {}),
      ...(extra.requestBody !== undefined ? { requestBody: extra.requestBody } : {}),
      json,
    },
  }) as HostTranscriptEntry
const byId = (...es: HostTranscriptEntry[]) => new Map(es.map(e => [e.exchangeId, e]))

/** Pre-probe baseline of `baselinePath` (another object), write + readback of `targetPath`. */
function scenario(baselinePath: string, baselineId: string, targetPath: string, targetId: string) {
  const base = rest('base', 100, 'GET', baselinePath, { id: baselineId, title: 'other-object' })
  const mut = rest(
    'mut',
    200,
    'PUT',
    targetPath,
    { id: targetId },
    { requestJson: { title: 'orig' }, entityId: targetId },
  )
  // The target was never read before the write: its readback equals its unwritten state.
  const rb = rest('rb', 300, 'GET', targetPath, { id: targetId, title: 'orig' })
  return { mut, rb, all: byId(base, mut, rb) }
}

test('@kernel readback baseline: case-variant query id is another object, never a baseline', () => {
  const { mut, rb, all } = scenario('/api/docs?id=aBc', 'aBc', '/api/docs?id=AbC', 'AbC')
  assert.equal(hasBracketingBaselineDelta(rb, mut, all), false)
  assert.equal(isBoundReadbackDelta(rb, mut, all), false)
})

test('@kernel readback baseline: case-variant hex path id is another object, never a baseline', () => {
  const { mut, rb, all } = scenario(
    '/api/docs/abcdef0123456789',
    'abcdef0123456789',
    '/api/docs/ABCDEF0123456789',
    'ABCDEF0123456789',
  )
  assert.equal(hasBracketingBaselineDelta(rb, mut, all), false)
  assert.equal(isBoundReadbackDelta(rb, mut, all), false)
})

test('@kernel readback baseline: query differing after a second "?" is another object', () => {
  const { mut, rb, all } = scenario(
    '/api/docs?scope=team?id=d9',
    'd9',
    '/api/docs?scope=team?id=d1',
    'd1',
  )
  assert.equal(hasBracketingBaselineDelta(rb, mut, all), false)
  assert.equal(isBoundReadbackDelta(rb, mut, all), false)
})

test('@kernel readback baseline clean twin: same-object baseline still brackets the delta', () => {
  const base = rest('base', 100, 'GET', '/api/docs?id=AbC', { id: 'AbC', title: 'orig' })
  const mut = rest(
    'mut',
    200,
    'PUT',
    '/api/docs?id=AbC',
    { id: 'AbC' },
    { requestJson: { title: 'x' }, entityId: 'AbC' },
  )
  const rb = rest('rb', 300, 'GET', '/api/docs?id=AbC', { id: 'AbC', title: 'x' })
  const all = byId(base, mut, rb)
  assert.equal(hasBracketingBaselineDelta(rb, mut, all), true)
  assert.equal(isBoundReadbackDelta(rb, mut, all), true)
  const same = rest('rb', 300, 'GET', '/api/docs?id=AbC', { id: 'AbC', title: 'orig' })
  assert.equal(hasBracketingBaselineDelta(same, mut, byId(base, mut, same)), false)
})

test('@kernel readback baseline: a differently spelled same-object read equal to the readback still vetoes', () => {
  // Reordered query of the same object, read last before the write, equals the readback: zero persisted delta.
  const b0 = rest('b0', 100, 'GET', '/api/notes/17?view=meta&fmt=json', { id: '17', words: 9 })
  const b1 = rest('b1', 150, 'GET', '/api/notes/17?fmt=json&view=meta', { id: '17', words: 3 })
  const mut = rest(
    'mut',
    200,
    'PUT',
    '/api/notes/17',
    { id: '17' },
    { requestJson: { t: 'x' }, entityId: '17' },
  )
  const rb = rest('rb', 300, 'GET', '/api/notes/17?view=meta&fmt=json', { id: '17', words: 3 })
  const all = byId(b0, b1, mut, rb)
  assert.equal(hasBracketingBaselineDelta(rb, mut, all), false)
  assert.equal(isBoundReadbackDelta(rb, mut, all), false)
})

test('@kernel readback baseline: a read scoped by another non-credential header is another object', () => {
  const ws = (w: string) => ({ headers: { 'x-workspace-id': w } })
  const base = rest('base', 100, 'GET', '/api/notes/17', { id: '17', words: 9 }, ws('ws_b'))
  const mut = rest(
    'mut',
    200,
    'PUT',
    '/api/notes/17',
    { id: '17' },
    { requestJson: { t: 'x' }, entityId: '17', ...ws('ws_a') },
  )
  const rb = rest('rb', 300, 'GET', '/api/notes/17', { id: '17', words: 3 }, ws('ws_a'))
  assert.equal(hasBracketingBaselineDelta(rb, mut, byId(base, mut, rb)), false)
  assert.equal(isBoundReadbackDelta(rb, mut, byId(base, mut, rb)), false)
  const twin = rest('base', 100, 'GET', '/api/notes/17', { id: '17', words: 9 }, ws('ws_a'))
  assert.equal(hasBracketingBaselineDelta(rb, mut, byId(twin, mut, rb)), true)
  assert.equal(isBoundReadbackDelta(rb, mut, byId(twin, mut, rb)), true)
})

test('@kernel readback baseline: header names colliding after lowercasing never bind', () => {
  const base = rest(
    'base',
    100,
    'GET',
    '/api/notes/17',
    { id: '17', words: 9 },
    {
      headers: { 'x-workspace-id': 'ws_b', 'X-Workspace-Id': 'ws_a' },
    },
  )
  const mut = rest(
    'mut',
    200,
    'PUT',
    '/api/notes/17',
    { id: '17' },
    { requestJson: { t: 'x' }, entityId: '17' },
  )
  const rb = rest(
    'rb',
    300,
    'GET',
    '/api/notes/17',
    { id: '17', words: 3 },
    { headers: { 'x-workspace-id': 'ws_a' } },
  )
  assert.equal(hasBracketingBaselineDelta(rb, mut, byId(base, mut, rb)), false)
  assert.equal(isBoundReadbackDelta(rb, mut, byId(base, mut, rb)), false)
})

test('@kernel readback baseline: a lossy or differing request body never binds the object', () => {
  const mut = rest(
    'mut',
    200,
    'PUT',
    '/api/notes/17',
    { id: '17' },
    { requestJson: { t: 'x' }, entityId: '17' },
  )
  const rb = rest(
    'rb',
    300,
    'GET',
    '/api/notes/lookup',
    { id: '17', words: 3 },
    {
      requestJson: { ref: 9007199254740993 },
    },
  )
  // Two integers past 2^53 decode to one number: the decoded bodies agree, the wire bodies did not.
  const lossy = rest(
    'base',
    100,
    'GET',
    '/api/notes/lookup',
    { id: '17', words: 9 },
    {
      requestJson: { ref: 9007199254740992 },
    },
  )
  assert.equal(hasBracketingBaselineDelta(rb, mut, byId(lossy, mut, rb)), false)
  // A repeated key keeps the wire text in requestBody beside the folded requestJson.
  const rbText = rest(
    'rb',
    300,
    'GET',
    '/api/notes/lookup',
    { id: '17', words: 3 },
    {
      requestJson: { ref: 'n17' },
      requestBody: '{"ref":"n17"}',
    },
  )
  const dup = rest(
    'base',
    100,
    'GET',
    '/api/notes/lookup',
    { id: '17', words: 9 },
    {
      requestJson: { ref: 'n17' },
      requestBody: '{"ref":"n99","ref":"n17"}',
    },
  )
  assert.equal(hasBracketingBaselineDelta(rbText, mut, byId(dup, mut, rbText)), false)
  const twin = {
    ...dup,
    step: { ...dup.step, requestBody: '{"ref":"n17"}' },
  } as HostTranscriptEntry
  assert.equal(hasBracketingBaselineDelta(rbText, mut, byId(twin, mut, rbText)), true)
})
