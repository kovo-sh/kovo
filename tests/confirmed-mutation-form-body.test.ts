/**
 * A confirmed finding is keyed by the input its proof mutated whatever the body framing: two fields of one declared
 * urlencoded form persist as two rows, exactly as the same two proofs do in a JSON body. Every body is written by the
 * production handle resolver, whose form spelling writes a space as `%20`.
 */
import { noAnswerError } from '../src/server/verify/coding-prove/prove-transport-error.ts'
import { unwrapOrThrow } from '../src/server/core/fx/result.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { HostMintedOracle } from '../src/server/kernel/support/host-mint-oracle.ts'
import { Store } from '../src/server/store.ts'
import { resolveProveWire } from '../src/server/verify/coding-prove/prove-chain-ablation.ts'
import {
  carrierSlot,
  proveExchangeStamper,
} from '../src/server/verify/coding-prove/prove-exchange-custody.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4484'
const RUN = 'run-form-mutation'
const FORM = 'application/x-www-form-urlencoded'
const JSON_TYPE = 'application/json'
const HANDLE = '__KOVO_MINT_0123456789abcdef__'
type Framing = typeof FORM | typeof JSON_TYPE

/** The body the host puts on the wire for `field=<minted value>` beside an ordinary `page` field. */
function wireBodyOf(framing: Framing, field: string, plaintext: string): string {
  const { resolvedBody } = unwrapOrThrow(
    resolveProveWire(
      ORIGIN,
      new Map([[HANDLE, { handle: HANDLE, kind: 'mutationCanary' as const, plaintext }]]),
      { kind: 'anonymous' },
      {
        method: 'POST',
        url: '/search',
        headers: asRawCallerHeaders({ 'content-type': framing }),
        wireBody: undefined,
        body:
          framing === FORM
            ? `${field}=${HANDLE}&page=2`
            : JSON.stringify({ [field]: HANDLE, page: 2 }),
      },
    ),
    noAnswerError,
  )
  assert.ok(resolvedBody)
  return resolvedBody
}

async function harness(t: TestContext) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-form-mutation-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    labEnv[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'm', 'test')
  const recording = createRecordingFindingSink({ storage, run, assignment })
  const log = new HostFactLog({ runId: RUN })
  const persist = bindHostReceiptPersistence({ sink: recording.sink, factLog: log, secrets: [] })
  const oracle = new HostMintedOracle()
  let n = 0

  /** One boolean proof on `field`, stamped and persisted by the production code. */
  const confirm = (framing: Framing, field: string) => {
    const challenge = oracle.mintBooleanPair('7', { style: 'numeric', binding: { runId: RUN } })
    const exchangeIds = (
      [
        ['baseline', challenge.baseValue],
        ['true', challenge.trueValue],
        ['false', challenge.falseValue],
      ] as const
    ).map(([arm, value]) => {
      const body = wireBodyOf(framing, field, value)
      const sent = {
        ...{ exchangeId: `ex-${++n}`, origin: ORIGIN, method: 'POST', pathAndQuery: '/search' },
        requestHeaders: { 'content-type': framing },
      }
      const stamper = proveExchangeStamper(oracle, [{ kind: 'boolean', arm, challenge }])!
      log.recordExchange({
        ...stamper({ ...sent, requestBody: body }),
        ...sent,
        rawRequestBody: body,
        status: 200,
        rawResponseBody: '{}',
      })
      return sent.exchangeId
    })
    const ref = persist({
      ...{ oracle: 'query_differential', vulnClass: 'sqli_boolean', confirmed: true },
      ...{ reasonCode: 'kernel_confirmed', exchangeIds, oobEventIds: [] },
      target: { kind: 'probe_exchange', exchangeId: exchangeIds.at(-1)! },
      settlement: 'two_round',
    })
    assert.ok(ref)
    return { ref, mutation: recording.outcomes.at(-1)!.mutation }
  }
  return { confirm, rows: () => storage.queryFindings(run.id) }
}

for (const [label, framing] of [
  ['JSON', JSON_TYPE],
  ['declared urlencoded form', FORM],
] as const) {
  test(`${label} body: proofs on two fields of one route persist as two rows; a repeat merges`, async t => {
    const h = await harness(t)
    const a = h.confirm(framing, 'a')
    const b = h.confirm(framing, 'b')
    const again = h.confirm(framing, 'a')
    assert.equal(again.ref.findingId, a.ref.findingId, 'a repeat of one field merges')
    assert.equal(h.rows().length, 2, 'each mutated field keeps its own finding row')
    const input = (name: string) => ({
      kind: 'input',
      input: { kind: 'param', name, location: 'body' },
    })
    assert.deepEqual([a.mutation, b.mutation], [input('a'), input('b')])
  })
}

test('carrierSlot names the field of a declared form; a value in two fields or an undeclared form names none', () => {
  const value = '7 AND 1=1'
  const slotOf = (requestBody: string, requestHeaders: Record<string, string>) =>
    carrierSlot(
      {
        ...{ exchangeId: 'x', origin: ORIGIN, method: 'POST', pathAndQuery: '/search' },
        ...{ requestBody, requestHeaders },
      },
      v => v === value,
    )
  const form = { 'content-type': FORM }
  const spelled = encodeURIComponent(value)
  assert.equal(slotOf(`a=${spelled}&b=${spelled}`, form), null, 'two fields')
  assert.equal(slotOf(`a=${spelled}`, { 'content-type': 'text/plain' }), null, 'declared text')
  assert.equal(slotOf('a=7+AND+1%3D1&page=2', form), 'body:a', 'serializer spelling')
  assert.equal(slotOf(`a=${spelled}&page=2`, form), 'body:a', 'host percent-encoded spelling')
})
