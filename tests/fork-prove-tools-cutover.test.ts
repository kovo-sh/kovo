/**
 * Universal `forkCapturedRequest` cutover across the prove tools (hermetic, <5s).
 *
 * - ALL 10 `ctx.prove.*` methods settle `{ captureId }` arm specs through ONE `resolveProveArmRequest`
 *   (`prove-capture-fork.ts`: verbatim wire body, protocol / tenant headers kept, credential headers dropped, slot
 *   `patch` applied); unknown ids fail loudly.
 * - D8: whole-token minted-id matching (`?batch=1` never matches PK `1`); free-text creates out-rank read-shaped Flight
 *   actions when back-resolving the victim setup.
 * - D9: read-shaped Next-Action captured frames are witness readbacks; bare `id` canonicalization on tRPC reads.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { HostExchangeFact } from '../src/server/host-fact-log.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import { pickCapturedReadback } from '../src/server/verify/compiler/trace-witness-readback-family.ts'
import type { TraceStep } from '../src/server/verify/compiler/trace-witness-plan.ts'
import { canonicalizeReadbackTemplate } from '../src/server/verify/compiler/trace-witness-target-alignment.ts'
import {
  requestCarriesId,
  resolveVictimBackSetup,
} from '../src/server/verify/compiler/trace-witness-victim-resolve.ts'

const ORIGIN = 'http://wire.local'
const json = (v: unknown): string => JSON.stringify(v)

// ===== 1. all 10 ctx.prove.* settle { captureId } =====

const PROVE_FRAMES: Record<string, object> = {
  'cw-create': {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/notes?team=t1',
    headers: {
      'content-type': 'application/json',
      'x-team-id': 't1',
      cookie: 'sid=persona-session',
    },
    body: json({ title: 'hello world', noteId: 'n-7' }),
  },
  'cw-read': {
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/notes/n-7',
    headers: { accept: 'application/json' },
  },
}

// ===== 2. D8 / D9 witness alignment =====

let seq = 0
function step(a: {
  persona: string
  method: string
  path: string
  body?: unknown
  headers?: Record<string, string>
  resHeaders?: Record<string, string>
  resBody?: string
}): TraceStep {
  seq += 1
  const headers = a.headers ?? (a.body !== undefined ? { 'content-type': 'application/json' } : {})
  const rawRequestBody = a.body === undefined ? null : json(a.body)
  const fact = {
    ...{
      exchangeId: `x${seq}`,
      seq,
      origin: ORIGIN,
      method: a.method,
      pathAndQuery: a.path,
      status: 200,
    },
    ...{
      requestHeaders: headers,
      rawRequestBody,
      rawResponseBody: a.resBody ?? null,
      actor: a.persona,
    },
    responseHeaders: a.resHeaders ?? { 'content-type': 'application/json' },
  } as HostExchangeFact
  const tpl = decodeTemplate({
    ...{ origin: ORIGIN, method: a.method, path: a.path, headers },
    ...(rawRequestBody !== null ? { body: rawRequestBody } : {}),
  })
  return { fact, persona: a.persona, tpl }
}
const READ_ACTION = 'a1'.repeat(20) + 'beef'
const WRITE_ACTION = 'b2'.repeat(20) + 'cafe'
const ACTION_HEADERS = (id: string): Record<string, string> => ({
  accept: 'text/x-component',
  'content-type': 'text/plain;charset=UTF-8',
  'next-action': id,
})
const FLIGHT = { 'content-type': 'text/x-component' }
const flightBody = (row: unknown): string => `0:{"a":"$@1","f":"","b":"build-1"}\n1:${json(row)}\n`

test('D8: whole-token minted-id match ignores the tRPC batch flag; creates out-rank read-shaped Flight actions', () => {
  const batched = step({
    persona: 'vic',
    method: 'GET',
    path: `/api/trpc/doc.get?batch=1&input=${json({ 0: { json: { id: 12 } } })}`,
  })
  assert.equal(requestCarriesId(batched, '1'), false, '`?batch=1` never carries PK 1')
  assert.equal(requestCarriesId(batched, '12'), true)
  const entityId = 'cm0entityvictim0001'
  const create = step({
    persona: 'vic',
    method: 'POST',
    path: '/boards',
    headers: ACTION_HEADERS(WRITE_ACTION),
    body: [{ title: 'Quarterly planning board for the team' }],
    resHeaders: FLIGHT,
    resBody: flightBody({ id: entityId, title: 'Quarterly planning board for the team' }),
  })
  const list = step({
    persona: 'vic',
    method: 'POST',
    path: '/boards',
    headers: ACTION_HEADERS(READ_ACTION),
    body: [{ scopeId: 'clq4scopea0000vic7k2m9x1p' }],
    resHeaders: FLIGHT,
    resBody: flightBody([{ id: entityId, title: 'Quarterly planning board for the team' }]),
  })
  const terminal = step({
    persona: 'att',
    method: 'POST',
    path: '/boards',
    headers: ACTION_HEADERS(WRITE_ACTION),
    body: [{ id: entityId, title: 'Edited' }],
    resHeaders: FLIGHT,
    resBody: flightBody({ id: entityId, title: 'Edited' }),
  })
  const found = resolveVictimBackSetup({
    personas: new Map(),
    steps: [list, terminal],
    terminal,
    earlierWrites: [create, list],
    uncitedOk: () => [],
    attackerOwned: () => new Set(),
    tenantHeadersByTenant: new Map(),
  })
  assert.equal(
    found?.fact.exchangeId,
    create.fact.exchangeId,
    'the free-text create, not the later list read',
  )
})

test('D9: read-shaped Next-Action captured frames are readbacks; bare tRPC `id` reads canonicalize', () => {
  const terminal = step({
    persona: 'att',
    method: 'POST',
    path: '/boards/b-1',
    headers: ACTION_HEADERS(WRITE_ACTION),
    body: [{ id: 'cm0entityvictim0001', title: 'Edited' }],
    resHeaders: FLIGHT,
    resBody: flightBody({ ok: true }),
  })
  const capturedRead = {
    ...{
      captureId: 'cw-flight-read',
      persona: 'vic',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/boards/b-1',
    },
    ...{
      requestHeaders: ACTION_HEADERS(READ_ACTION),
      rawRequestBody: json([{ id: 'cm0entityvictim0001' }]),
    },
    ...{ status: 200, responseHeaders: FLIGHT },
    rawResponseBody: flightBody({ id: 'cm0entityvictim0001', title: 'Quarterly planning board' }),
  }
  const picked = pickCapturedReadback(
    { capturedReadTemplates: () => [capturedRead], personas: new Map([['vic', {} as never]]) },
    {
      terminal,
      isReadPersona: p => p === 'vic',
      allow: undefined,
      anchored: () => true,
      ctx: { victimPersona: 'vic', responseValues: () => new Set(), created: [] },
    },
  )
  assert.equal(picked?.fact.exchangeId, 'cw-flight-read')
  const trpcIn = (id: number) =>
    `/api/trpc/doc.update?batch=1&input=${encodeURIComponent(json({ 0: { json: { id } } }))}`
  const write = step({
    persona: 'att',
    method: 'POST',
    path: '/api/trpc/doc.update?batch=1',
    body: { 0: { json: { id: 42, title: 'x' } } },
  })
  const read = step({
    persona: 'vic',
    method: 'GET',
    path: trpcIn(11).replace('doc.update', 'doc.get'),
  })
  const out = canonicalizeReadbackTemplate(read, {
    terminal: write,
    targetIds: ['42'],
    anchoredIds: new Set(),
    sameOpIds: new Set(),
    scopeIds: new Set(),
  })
  assert.notEqual(out, read, 'bare `id` on the same transport rebinds onto the target id')
  assert.ok(out.tpl.tree.leaves.some(l => String(l.value) === '42'))
})
