/**
 * @kernel
 * A cleanup `DELETE` ends the write-held window only when its JSON answer holds no zero, `false` or empty list anywhere:
 * the host reads no envelope vocabulary, so a success envelope that carries one (`{"code":0,"ok":true}`, `recall-ffb5ea0728`)
 * fails closed (an accepted sound limit; P0 `f160557317`: some apps answer `code: 0` for a failure).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { transcriptWriteHeld } from '../src/server/kernel/support/write-held.ts'

const ROW = { id: 'n-2', title: 'kovo-mut-7f3a9c2e51d4b8a6' }

/** Whether the created row's readback still holds once its `DELETE` answered `answer` and the list lost the row. */
function heldAfter(answer: unknown, headers: Readonly<Record<string, string>> = {}): boolean {
  const ex = (method: string, path: string, body: unknown, extra = {}) => ({
    origin: 'http://127.0.0.1:4520',
    method,
    pathAndQuery: path,
    actorPersona: 'owner',
    status: 200,
    requestHeaders: { cookie: 'sid=owner' },
    attestedAuthHeaders: ['cookie'],
    responseHeaders: { 'content-type': 'application/json', ...extra },
    responseBody: JSON.stringify(body),
    responseJson: body,
  })
  const { exchanges } = buildEvidenceFactGraph({
    exchanges: [
      ex('GET', '/notes', [{ id: 'n-1' }]),
      ex('POST', '/notes', ROW),
      ex('GET', '/notes', [{ id: 'n-1' }, ROW]),
      ex('DELETE', '/notes/n-2', answer, headers),
      ex('GET', '/notes', [{ id: 'n-1' }]),
    ].map((x, i) => ({ ...x, exchangeId: `x${i}`, seq: i + 1 })),
  })
  const [before, probe, readback] = exchanges
  return transcriptWriteHeld({
    exchanges,
    probe: probe!,
    before: before!,
    readback: readback!,
    targetId: null,
    controls: [],
    stillShown: later => JSON.stringify(later.responseJson).includes(ROW.title),
  })
}

test('@kernel TP: a cleanup whose answer holds no zero, false or empty list ends the window', () => {
  for (const body of [
    {},
    { success: true },
    { code: 200, message: 'deleted', error: null },
    { ok: true, deleted: 1 },
  ])
    assert.equal(heldAfter(body), true, JSON.stringify(body))
})

test('@kernel sound limit: a success envelope that holds a zero, false or empty list ends no window', () => {
  for (const body of [
    { success: true, error: false },
    { success: true, errors: [] },
    { code: 0, message: 'deleted', success: true },
    { code: 0, ok: true },
    { code: '0', error: 0 },
    { code: 0, error: false },
    { ok: true, error: '0' },
    { Success: true, Error: false, Errors: [], Code: 0 },
    { code: 0, ok: true, deleted: 1 },
  ])
    assert.equal(heldAfter(body), false, JSON.stringify(body))
})

test('@kernel clean twin: a zero-row or failed delete ends no window, whatever envelope wraps it', () => {
  for (const body of [
    { deleted: 0 },
    // A zero code is the success value of one convention and the failure value of another.
    { code: 0 },
    { Code: '0' },
    { code: 0, message: 'deleted' },
    { code: 0, deleted: 1 },
    { code: 0, errors: [] },
    { code: 0, data: { success: true } },
    { code: 0, success: 'true' },
    { code: 0, success: false },
    { ok: true, deleted: [] },
    { success: false, error: false },
    { ok: false, code: 0 },
    { code: 0, deleted: 0 },
    { error: false, errors: [], data: [] },
    { data: { code: 0 } },
    { data: { error: false } },
    { data: { errors: [] } },
    [{ code: 0 }],
    { id: 'n-2', deleted: false },
    // Only the exact no-error value of each member is one.
    { code: false },
    { code: [] },
    { error: [] },
    { errors: 0 },
    { errors: [0] },
    { status: 0 },
    { data: 0 },
  ])
    assert.equal(heldAfter(body), false, JSON.stringify(body))
  assert.equal(heldAfter({ code: 0 }, { 'content-range': '*/0' }), false)
})
