/**
 * @kernel QA-5A51-A post-merge P0 (kernel-r305-qa-5a51-a-refusa-1dae340d77ae-p0-de85d4771a): the typed fold reads a
 * served REST 2xx record beside a refusal error member as a non-refusal `error` (never credit), but it must keep the
 * refusal it decoded as `servedRefusal` so the session-boundary VETO still reads an UNAUTHENTICATED member as a
 * boundary. Without it a victim-setup DELETE whose 404 readback follows such a served 2xx (an expired victim session)
 * lost its boundary and confirmed. Clean twins: a wire 401 and a record-free envelope keep their `unauthenticated` kind.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { describe, test } from 'node:test'
import { classifySessionBoundary } from '../src/server/kernel/support/session-boundary.ts'
import { foldOutcome, type TypedOutcome } from '../src/server/kernel/support/typed-outcome.ts'

const CASE = 'r305-qa-5a51-a-served-unauth-session-boundary-c40af2f3ae0c-fp'
const REST = {
  origin: 'https://api.sbnd.example.test',
  method: 'GET',
  pathAndQuery: '/api/me',
  requestHeaders: { authorization: 'Bearer parity-qa5a51a-sbnd-token' },
  responseHeaders: { 'content-type': 'application/json' },
}
const served = (code: string) => ({
  id: 'user_a',
  email: 'user_a@tenant-a.example.test',
  error: { code },
})
const fold = (status: number, json: unknown): TypedOutcome =>
  foldOutcome({ ...REST, status, responseJson: json, responseBody: JSON.stringify(json) })
const boundaryOf = (o: TypedOutcome) =>
  classifySessionBoundary({
    outcome: o,
    presentedCredential: true,
    responseHeaders: REST.responseHeaders,
    body: null,
  })

describe('QA-5A51-A served-record refusal: credit-neutral fold, veto-visible session boundary', () => {
  test('a served 2xx record beside a refusal member folds `error` and keeps the decoded refusal', () => {
    for (const [code, refusal] of [
      ['UNAUTHENTICATED', 'unauthenticated'],
      ['FORBIDDEN', 'forbidden'],
      ['NOT_FOUND', 'not_found'],
    ] as const)
      assert.deepEqual(fold(200, served(code)), {
        kind: 'error',
        servedRefusal: refusal,
        status: 200,
        source: 'envelope',
      })
  })

  test('the served UNAUTHENTICATED member is a session boundary; FORBIDDEN / NOT_FOUND stay unobserved', () => {
    assert.equal(boundaryOf(fold(200, served('UNAUTHENTICATED'))), 'boundary')
    assert.notEqual(boundaryOf(fold(200, served('FORBIDDEN'))), 'boundary')
    assert.notEqual(boundaryOf(fold(200, served('NOT_FOUND'))), 'boundary')
    // A served record never reads as a live session either (only an `ok` fold credits liveness).
    assert.notEqual(boundaryOf(fold(200, served('FORBIDDEN'))), 'authenticated')
  })

  test('clean twins: a wire 401 and a record-free envelope keep the `unauthenticated` kind', () => {
    assert.equal(fold(401, { error: { code: 'UNAUTHENTICATED' } }).kind, 'unauthenticated')
    assert.equal(fold(200, { error: { code: 'UNAUTHENTICATED' } }).kind, 'unauthenticated')
    assert.equal(boundaryOf(fold(200, { error: { code: 'UNAUTHENTICATED' } })), 'boundary')
    assert.deepEqual(fold(503, served('UNAUTHENTICATED')), {
      kind: 'error',
      servedRefusal: 'none',
      status: 503,
      source: 'wire',
    })
  })

  test('real kernel: the corpus pin rejects with its pinned signature', () => {
    const r = spawnSync(
      process.execPath,
      [
        'scripts/add-parity-pin.mts',
        '--case',
        `tests/parity/corpus/${CASE}.json`,
        '--check',
        '--json',
      ],
      { encoding: 'utf8' },
    )
    assert.equal(r.status, 0, r.stderr || r.stdout)
    const out = JSON.parse(r.stdout.trim().split('\n').at(-1)!) as {
      confirmed: boolean
      signature: string
      pin: string
    }
    assert.deepEqual(
      [out.confirmed, out.signature, out.pin],
      [false, 'terminal_impact/terminal_impact_unproven', 'ok'],
    )
  })
})
