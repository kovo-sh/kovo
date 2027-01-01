/**
 * What the server hears when a request to the lab copy gate has no answer, each by its own name. What a run makes of it:
 * `installed-lab-copies.test.ts`.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { err, ok } from '../src/server/core/fx/result.ts'
import { askLabCopyGate } from '../src/server/runtime/lab/lab-copy-gate-client.ts'
import type { AnswerLines } from '../src/server/runtime/lab/lab-copy-gate-client.ts'
import { LabCopySpool } from '../src/server/runtime/lab/lab-copy-spool.ts'
import { listenDisposable } from './helpers/disposable.ts'

const never = new AbortController().signal
const ROWS = '{"kind":"rows","everyDatabase":true}'
const DATABASE = JSON.stringify({
  ...{ kind: 'database', engine: 'sqlite', name: '/a.db', unreadable: [] },
  catalog: { columns: [], primaryKeys: [], foreignKeys: [], uniqueKeys: [] },
})
const TABLE = '{"kind":"rows_of","tables":[{"name":"a","columns":["id"]}],"cells":1}'

/** Reads a copy at a gate that does `act`. */
async function read(
  t: TestContext,
  act: (res: ServerResponse, req: IncomingMessage) => void,
  lines?: AnswerLines,
  signal = never,
) {
  const gate = await listenDisposable(t, (req, res) => act(res, req))
  const asked = { kind: 'read', copy: 'ab'.repeat(16) } as never
  return askLabCopyGate<'read'>(gate.origin, asked, signal, () => {}, lines)
}
async function spool(t: TestContext): Promise<LabCopySpool> {
  const dir = mkdtempSync(join(tmpdir(), 'gate-client-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const rows = await LabCopySpool.in(dir)
  t.after(() => rows.close())
  return rows
}
const faultOf = (asked: Awaited<ReturnType<typeof read>>) =>
  asked.ok ? assert.fail(JSON.stringify(asked.value)) : asked.error

test('a gate nobody reaches took no request, and one that hangs up may have done it', async t => {
  const gone = await listenDisposable(t, () => {})
  await gone.close()
  for (const at of [gone.origin, 'no address']) {
    const asked = await askLabCopyGate(at, { kind: 'lost', lab: 'a' } as never, never, () => {})
    assert.ok(!asked.ok)
    assert.equal(asked.error.kind, 'unreachable')
  }
  const cuts: ((res: ServerResponse) => void)[] = [
    res => res.destroy(),
    // An interim answer, a part of the rows, and then no more.
    res => {
      res.writeProcessing()
      res.write(`${DATABASE}\n`, () => res.destroy())
    },
  ]
  for (const cut of cuts) {
    const fault = faultOf(await read(t, cut))
    assert.equal(fault.kind, 'no_answer')
    assert.match(fault.reason, /does not answer/)
  }
})

test('an answer that is none is unreadable, whatever is wrong with it, and is never quoted', async t => {
  for (const [text, cause] of [
    ['ann@example.com', /it is not JSON/],
    ['{"kind":"gone"}', /not in the form of an answer/],
    ['{"kind":"removed"}', /no answer to read/],
    [`["0","1"]\n${ROWS}`, /a row of no table/],
    [`ann@example.com\n${ROWS}`, /a line that is not JSON/],
    [`{"kind":"gone"}\n${ROWS}`, /says nothing of rows/],
    [`${TABLE}\n${ROWS}`, /rows of no database/],
  ] as const) {
    const fault = faultOf(await read(t, res => res.end(text), await spool(t)))
    assert.equal(fault.kind, 'unreadable', text)
    assert.match(String(fault.cause), cause)
    assert.doesNotMatch(`${fault.reason} ${String(fault.cause)}`, /ann@/)
  }
})

test('rows this server cannot keep are no fault of the gate', async t => {
  const rows = await spool(t)
  await rows.close()
  const text = `${DATABASE}\n${TABLE}\n["0","1"]\n${ROWS}`
  assert.equal(faultOf(await read(t, res => res.end(text), rows)).kind, 'not_kept')
})

test('a no of the gate is an answer', async t => {
  const no = { kind: 'unknown_copy', reason: 'The gate runs no copy under this id.' }
  assert.deepEqual(await read(t, res => res.end(JSON.stringify(no))), ok(no))
})

test('a caller that stops, and a bug of ours, are thrown', async t => {
  const stop = new AbortController()
  const reason = new Error('the run is over')
  const stopped = read(t, () => stop.abort(reason), undefined, stop.signal)
  await assert.rejects(stopped, reason)

  const bug = new TypeError('a bug')
  const lines: AnswerLines = { take: () => Promise.reject(bug), end: () => '' }
  await assert.rejects(
    read(t, res => res.end(ROWS), lines),
    bug,
  )
  const late = new AbortController()
  const cut: AnswerLines = {
    take: async () => {
      late.abort(reason)
      return err({ kind: 'not_kept', reason: 'no room', cause: null })
    },
    end: () => '',
  }
  await assert.rejects(
    read(t, res => res.end(ROWS), cut, late.signal),
    reason,
  )
})
