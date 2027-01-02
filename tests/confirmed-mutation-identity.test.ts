/**
 * A confirmed finding is keyed by the input its proof mutated, read off the recorded wire: two injectable parameters of
 * one route persist as two rows, a repeat of one parameter merges, and a proof whose input the host cannot attest (or
 * whose claim is the whole operation) keeps the operation-wide fingerprint byte for byte.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import {
  bindHostReceiptPersistence,
  hostReceiptMutationOf,
  hostReceiptTargetOf,
} from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { HostMintedOracle } from '../src/server/kernel/support/host-mint-oracle.ts'
import { Store } from '../src/server/store.ts'
import { proveExchangeStamper } from '../src/server/verify/coding-prove/prove-exchange-custody.ts'
import { confirmedFindingFingerprint } from '../src/server/verify/confirmed-finding-identity.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4483'
const RUN = 'run-mutation'

interface Hop {
  readonly method?: string
  readonly path: (value: string) => string
  readonly body?: (value: string) => string
}
const query = (name: string): Hop => ({
  path: v => `/search?${name}=${encodeURIComponent(v)}&page=2`,
})
const json = (name: string): Hop => ({
  method: 'POST',
  path: () => '/search',
  body: v => JSON.stringify({ [name]: v, page: 2 }),
})

async function harness(t: TestContext) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mutation-identity-'))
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

  /** Records a baseline / true / false triple per hop, stamped by the production stamper, and persists the proof. */
  const confirm = (
    hops: readonly Hop[],
    opts: { declaredParam?: string; oracle?: string; vulnClass?: string } = {},
  ) => {
    const ids: string[] = []
    for (const hop of hops) {
      const challenge = oracle.mintBooleanPair('7', {
        style: 'numeric',
        binding: { runId: RUN },
        param: opts.declaredParam ?? null,
      })
      for (const [arm, value] of [
        ['baseline', challenge.baseValue],
        ['true', challenge.trueValue],
        ['false', challenge.falseValue],
      ] as const) {
        const exchangeId = `ex-${++n}`
        const body = hop.body?.(value) ?? null
        const method = hop.method ?? 'GET'
        const requestHeaders: Record<string, string> =
          body === null ? {} : { 'content-type': 'application/json' }
        const sent = {
          ...{ exchangeId, origin: ORIGIN, method, pathAndQuery: hop.path(value) },
          requestHeaders,
        }
        const stamper = proveExchangeStamper(oracle, [{ kind: 'boolean', arm, challenge }])!
        log.recordExchange({
          ...stamper({ ...sent, requestBody: body }),
          ...sent,
          rawRequestBody: body,
          status: 200,
          rawResponseBody: '{}',
        })
        ids.push(exchangeId)
      }
    }
    const ref = persist({
      oracle: opts.oracle ?? 'query_differential',
      vulnClass: opts.vulnClass ?? 'sqli_boolean',
      confirmed: true,
      reasonCode: 'kernel_confirmed',
      exchangeIds: ids,
      oobEventIds: [],
      target: { kind: 'probe_exchange', exchangeId: ids.at(-1)! },
      settlement: 'two_round',
    })
    assert.ok(ref)
    return { ref, mutation: recording.outcomes.at(-1)!.mutation }
  }
  return { confirm, rows: () => storage.queryFindings(run.id) }
}

const input = (name: string, location: string) => ({
  kind: 'input',
  input: { kind: 'param', name, location },
})

test('two mutated parameters of one route persist as two rows; a repeat of one merges', async t => {
  const h = await harness(t)
  const q = h.confirm([query('q'), query('q')])
  const sort = h.confirm([query('sort'), query('sort')])
  assert.deepEqual(q.mutation, input('q', 'query'))
  assert.deepEqual(sort.mutation, input('sort', 'query'))
  assert.equal(sort.ref.created, true)
  const again = h.confirm([query('q')])
  assert.deepEqual([again.ref.findingId, again.ref.created], [q.ref.findingId, false])
  assert.equal(h.rows().length, 2)
  assert.equal(new Set(h.rows().map(f => f.fingerprintHash)).size, 2)
})

test('a JSON body leaf is read off the recorded body', async t => {
  const h = await harness(t)
  assert.deepEqual(h.confirm([json('filter')]).mutation, input('filter', 'body'))
})

test('the wire names the input: a parameter the script declared at mint time never splits a finding', async t => {
  const h = await harness(t)
  const plain = h.confirm([query('q')])
  const mislabelled = h.confirm([query('q')], { declaredParam: 'other' })
  assert.deepEqual(mislabelled.mutation, input('q', 'query'))
  assert.equal(mislabelled.ref.findingId, plain.ref.findingId)
  assert.equal(h.rows().length, 1)
})

test('an input the host cannot single out is unrecorded; an authorization claim is the whole operation', async t => {
  const h = await harness(t)
  const both: Hop = { path: v => `/search?a=${encodeURIComponent(v)}&b=${encodeURIComponent(v)}` }
  const unrecorded = { kind: 'unrecorded' }
  assert.deepEqual(h.confirm([both]).mutation, unrecorded, 'one value in two slots')
  assert.deepEqual(h.confirm([query('q'), query('sort')]).mutation, unrecorded, 'rounds disagree')
  const plantedElsewhere: Hop = { path: v => `/plant?q=${encodeURIComponent(v)}` }
  const pathOnly: Hop = { path: v => `/search/${encodeURIComponent(v)}` }
  assert.deepEqual(h.confirm([plantedElsewhere, pathOnly]).mutation, unrecorded, 'another route')
  const read = h.confirm([query('id')], { oracle: 'cross_tenant_read', vulnClass: 'bola' })
  assert.deepEqual(read.mutation, { kind: 'whole_operation' })
})

test('a planted path names the one input that carried it; a second copy or an unread plane names none', () => {
  const sentinelPath = '/tmp/kovo-fs-Ab12Cd/secret-0123456789ab'
  const escape = encodeURIComponent(`../../..${sentinelPath}`)
  const mutationOf = (probe: {
    readonly path: string
    readonly headers?: Record<string, string> | null
    readonly body?: string
  }) => {
    const log = new HostFactLog({ runId: RUN })
    const arm = { origin: ORIGIN, method: probe.body === undefined ? 'GET' : 'POST', status: 200 }
    log.recordExchange({
      ...{ ...arm, exchangeId: 'control', pathAndQuery: '/files?name=notes.txt&theme=light' },
      requestHeaders: {},
    })
    log.recordExchange({
      ...{ ...arm, exchangeId: 'variant', pathAndQuery: probe.path },
      requestHeaders: probe.headers === undefined ? {} : probe.headers,
      rawRequestBody: probe.body ?? null,
    })
    const exchangeIds = ['control', 'variant']
    return hostReceiptMutationOf(
      {
        ...{ oracle: 'file_boundary', vulnClass: 'path_traversal', confirmed: true },
        ...{ reasonCode: 'confirmed', exchangeIds, oobEventIds: [], settlement: 'two_round' },
        target: hostReceiptTargetOf({ exchangeIds, sentinelPath }, 'variant'),
      },
      log,
    )
  }
  const unrecorded = { kind: 'unrecorded' }
  const single = `/files?name=${escape}&theme=light`
  assert.deepEqual(mutationOf({ path: single }), input('name', 'query'))
  const json = { 'content-type': 'application/json' }
  const body = JSON.stringify({ file: sentinelPath, theme: 'light' })
  assert.deepEqual(mutationOf({ path: '/files', headers: json, body }), input('file', 'body'))
  const both = `/files?name=${escape}&theme=${escape}`
  assert.deepEqual(mutationOf({ path: both }), unrecorded, 'two query slots')
  const header = { 'x-file': sentinelPath }
  assert.deepEqual(mutationOf({ path: single, headers: header }), unrecorded, 'a header beside it')
  assert.deepEqual(mutationOf({ path: single, headers: null }), unrecorded, 'headers unrecorded')
  assert.deepEqual(mutationOf({ path: `/files/${escape}` }), unrecorded, 'a path segment')
  assert.deepEqual(mutationOf({ path: '/files?id=7' }), unrecorded, 'sent by an earlier request')
})

test('whole_operation and unrecorded keep the operation-wide fingerprint; an input extends it', () => {
  const at = { origin: ORIGIN, endpoint: '/search', method: 'GET', opId: '', dispatch: '' }
  const base = { ...at, cwe: 'CWE-89' }
  const legacy = createHash('sha256').update(`${ORIGIN}|/search|GET||CWE-89`).digest('hex')
  for (const kind of ['whole_operation', 'unrecorded'] as const)
    assert.equal(confirmedFindingFingerprint({ ...base, mutation: { kind } }), legacy, kind)
  const keyed = (name: string) =>
    confirmedFindingFingerprint({
      ...base,
      mutation: { kind: 'input', input: { kind: 'param', name } },
    })
  assert.notEqual(keyed('q'), legacy)
  assert.notEqual(keyed('q'), keyed('sort'))
})
