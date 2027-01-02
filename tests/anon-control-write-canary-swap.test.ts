/**
 * Gen10 P1-1 host half (hermetic, <5s): the isolated anonymous control of a write probe never echoes the probe's own
 * mutation canary `M` when the body cannot address the object. It swaps every such body leaf for a host-minted
 * distinct same-shape value `V !== M` (a round mint); the paired owner readback is the round's existing post-probe
 * `after_read_replay` arm, never a second host send here.
 *  - TP shape: one `M` leaf (JSON or form) -> one control carrying `V` (never `M`), no owner send.
 *  - Repeated: `M` in several body leaves -> every one carries `V`.
 *  - Fail closed: `M` in the target or a header (it addresses the request), or in no body leaf -> no control.
 *  - Body-addressed: a second body leaf (the victim id in the body) keeps the `M`-bearing body verbatim, because the
 *    kernel's same-object parity compares such a control's body byte-for-byte with the probe's.
 *  - Preserved: a read probe, or a write with no kept mutation canary, sends the unchanged control.
 *  - A script's earlier `M`-bearing anonymous call never stands in for the swapped post-probe control.
 */
import { ok } from '../src/server/core/fx/result.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import {
  runIsolatedAnonControl,
  type AnonControlSend,
} from '../src/server/verify/coding-prove/choreography/anon-control.ts'
import type { AnonControlPlan } from '../src/server/verify/coding-prove/choreography/control-arm-builders.ts'
import { isHighEntropyTenancyCanary } from '../src/server/kernel/support/value-provenance.ts'
import {
  formattedCanaryFormatOf,
  isPrefixedSeedCanary,
} from '../src/server/kernel/support/formatted-canary-custody.ts'
import { shapeCanaryFormat } from '../src/server/verify/coding-prove/prove-mint-formats.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import type { ProveHttpRequest } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4190'
const VICTIM = 'inv_7c41e9a2'
const M = 'kovo_tc_9f3a1b2c4d5e6f70a1b29f3a1b2c4d5e6f'
const M_HANDLE = '__KOVO_MINT_aa11bb22cc33dd44ee55ff6677__'
const ITEM = `/api/invoices/${VICTIM}`

const ex = (o: Partial<RecordedProveExchange> & { exchangeId: string }): RecordedProveExchange =>
  ({
    seq: 1,
    origin: ORIGIN,
    method: 'GET',
    path: ITEM,
    pathAndQuery: ITEM,
    query: {},
    requestHeaders: { accept: 'application/json' },
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{}',
    responseJson: {},
    actorPersona: 'owner',
    actorTenant: 'tenant-a',
    actorRole: 'owner',
    credentialFingerprint: null,
    usedHandles: [],
    ...o,
  }) as unknown as RecordedProveExchange

const ownerRead = ex({ exchangeId: 'own-read', seq: 1, roleTag: 'beforeRead' })
const writeProbe = (body: string, contentType = 'application/json') =>
  ex({
    exchangeId: 'probe',
    seq: 5,
    method: 'PATCH',
    actorPersona: 'attacker',
    actorTenant: 'tenant-b',
    roleTag: 'probe',
    requestHeaders: { 'content-type': contentType, cookie: 'sid=attacker' },
    requestBody: body,
  })

function round(
  probe: RecordedProveExchange,
  extra: readonly RecordedProveExchange[] = [],
  plaintext = M,
) {
  const counters: string[] = []
  const core = testProveHostCore({
    targetOrigin: ORIGIN,
    onCounter: name => void counters.push(name),
  })
  const mint = { handle: M_HANDLE, kind: 'mutationCanary', plaintext } as const
  const state = {
    exchanges: [ownerRead, probe, ...extra],
    choreography: newRoundChoreographyState(),
    mints: new Map([[M_HANDLE, mint]]),
    canaries: [mint],
    fork: newSharedRoundForkLedger(),
    settlementIntent: { kind: 'none', reason: 'non_tenancy_oracle' },
  } as unknown as RoundState
  const wire: { readonly who: string; readonly req: ProveHttpRequest }[] = []
  const reply = (status: number) => ex({ exchangeId: `w${wire.length}`, seq: 10, status })
  const send: AnonControlSend = async req => {
    wire.push({ who: 'anon', req })
    return ok(reply(401))
  }
  return { core, state, counters, wire, send }
}

const PLAN: AnonControlPlan = { placement: 'after_probe', keepSecrets: [VICTIM, M] }

describe('isolated anonymous write control: V !== M single-leaf swap', () => {
  test('swaps the one M leaf for a host-minted V and never echoes M (no owner send here)', async () => {
    const probe = writeProbe(JSON.stringify({ note: M }))
    const r = round(probe)
    await runIsolatedAnonControl(r.core, r.state, probe, PLAN, r.send)
    assert.deepEqual(
      r.wire.map(w => w.who),
      ['anon'],
    )
    const sent = JSON.parse(String(r.wire[0]!.req.body)) as { note: string }
    assert.notEqual(sent.note, M)
    assert.equal(sent.note.length, M.length)
    assert.ok(!String(r.wire[0]!.req.body).includes(M), 'M is never echoed')
    assert.ok(!JSON.stringify(r.wire[0]!.req.headers).includes('sid=attacker'))
    assert.equal(
      r.wire[0]!.req.url,
      `${ORIGIN}${ITEM}`,
      'the path-addressed object stays byte-identical',
    )
    const v = [...r.state.mints.values()].find(m => m.plaintext === sent.note)
    assert.equal(v?.kind, 'mutationCanary', 'V is a registered round mint')
    assert.ok(r.counters.includes('coding_prove.anon_control.write_canary_swapped'))
  })

  test('V keeps the seed prefix of M, so the kernel state witness reads it as minted', async () => {
    const probe = writeProbe(JSON.stringify({ note: M }))
    const r = round(probe)
    await runIsolatedAnonControl(r.core, r.state, probe, PLAN, r.send)
    const { note } = JSON.parse(String(r.wire[0]!.req.body)) as { note: string }
    assert.ok(isPrefixedSeedCanary(note) && isHighEntropyTenancyCanary(note), note)
    assert.ok(
      [...note.slice('kovo_tc_'.length)].every((c, i) => c !== M['kovo_tc_'.length + i]),
      'every drawn position differs',
    )
  })

  for (const format of ['slug', 'email', 'httpsUrl'] as const)
    test(`V of a ${format} M is laid out in the same host format (reserved domain kept)`, async () => {
      const m = shapeCanaryFormat(format, M.slice('kovo_tc_'.length))
      const probe = writeProbe(JSON.stringify({ note: m }))
      const r = round(probe, [], m)
      const plan: AnonControlPlan = { placement: 'after_probe', keepSecrets: [VICTIM, m] }
      await runIsolatedAnonControl(r.core, r.state, probe, plan, r.send)
      const { note } = JSON.parse(String(r.wire[0]!.req.body)) as { note: string }
      assert.notEqual(note, m)
      assert.equal(formattedCanaryFormatOf(note), format)
    })

  test('fail closed: an M with no whole host draw sends no control', async () => {
    const m = 'kovo_tc_short'
    const probe = writeProbe(JSON.stringify({ note: m }))
    const r = round(probe, [], m)
    const plan: AnonControlPlan = { placement: 'after_probe', keepSecrets: [VICTIM, m] }
    await runIsolatedAnonControl(r.core, r.state, probe, plan, r.send)
    assert.deepEqual(r.wire, [])
    assert.ok(
      r.counters.includes('coding_prove.anon_control.write_canary_swap_refused.decoy_unmintable'),
    )
  })

  test('a form-urlencoded single M field is swapped the same way', async () => {
    const probe = writeProbe(
      new URLSearchParams({ note: M }).toString(),
      'application/x-www-form-urlencoded',
    )
    const r = round(probe)
    await runIsolatedAnonControl(r.core, r.state, probe, PLAN, r.send)
    assert.equal(r.wire.length, 1)
    const note = new URLSearchParams(String(r.wire[0]!.req.body)).get('note')
    assert.ok(note !== null && note !== M && note.length === M.length)
    assert.ok(r.counters.includes('coding_prove.anon_control.write_canary_swapped'))
  })

  test('body-addressed: the victim id in the body keeps the M-bearing body verbatim (kernel body parity)', async () => {
    const body = JSON.stringify({ id: VICTIM, note: M })
    const probe = writeProbe(body)
    const r = round(probe)
    await runIsolatedAnonControl(r.core, r.state, probe, PLAN, r.send)
    assert.deepEqual(
      r.wire.map(w => w.who),
      ['anon'],
    )
    assert.equal(r.wire[0]!.req.body, body)
    assert.ok(
      r.counters.includes('coding_prove.anon_control.write_canary_swap_skipped.body_addressed'),
    )
    assert.ok(!r.counters.includes('coding_prove.anon_control.write_canary_swapped'))
  })

  test('body-addressed: a script M-bearing parity call after the probe still stands in', async () => {
    const body = JSON.stringify({ id: VICTIM, note: M })
    const probe = writeProbe(body)
    const script = ex({
      exchangeId: 'script-anon',
      seq: 7,
      method: 'PATCH',
      actorPersona: 'anonymous',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: body,
    })
    const r = round(probe, [script])
    await runIsolatedAnonControl(r.core, r.state, probe, PLAN, r.send)
    assert.deepEqual(r.wire, [])
  })

  for (const [shape, body, type] of [
    ['JSON', JSON.stringify({ note: M, meta: { title: M } }), 'application/json'],
    ['form', `note=${M}&title=${M}`, 'application/x-www-form-urlencoded'],
  ] as const)
    test(`M in two ${shape} body leaves: every leaf carries V, the target stays byte-identical`, async () => {
      const probe = writeProbe(body, type)
      const r = round(probe)
      await runIsolatedAnonControl(r.core, r.state, probe, PLAN, r.send)
      assert.equal(r.wire.length, 1)
      const { body: sent, url } = r.wire[0]!.req
      const v = [...r.state.mints.values()].find(m => m.plaintext !== M)?.plaintext
      assert.ok(v !== undefined && v.length === M.length)
      assert.equal(sent, body.replaceAll(M, v))
      assert.equal(url, `${ORIGIN}${ITEM}`)
      assert.ok(r.counters.includes('coding_prove.anon_control.write_canary_swapped'))
    })

  test('fail closed: M in the target or a header is never rewritten and sends no control', async () => {
    const body = JSON.stringify({ note: M, title: M })
    const probes = [
      { ...writeProbe(body), pathAndQuery: `${ITEM}?note=${M}` },
      { ...writeProbe(body), requestHeaders: { 'content-type': 'application/json', 'x-ref': M } },
      { ...writeProbe(''), pathAndQuery: `${ITEM}?note=${M}` },
    ]
    for (const probe of probes) {
      const r = round(probe)
      await runIsolatedAnonControl(r.core, r.state, probe, PLAN, r.send)
      assert.deepEqual(r.wire, [])
      assert.ok(
        r.counters.includes(
          'coding_prove.anon_control.write_canary_swap_refused.non_body_occurrence',
        ),
      )
    }
  })

  test('fail closed: M nowhere in the replay sends no control', async () => {
    const probe = writeProbe('')
    const r = round(probe)
    await runIsolatedAnonControl(r.core, r.state, probe, PLAN, r.send)
    assert.deepEqual(r.wire, [])
    assert.ok(
      r.counters.includes('coding_prove.anon_control.write_canary_swap_refused.leaf_absent'),
    )
  })

  test('a script M-bearing anonymous call after the probe never stands in for the swapped control', async () => {
    const body = JSON.stringify({ note: M })
    const probe = writeProbe(body)
    const script = ex({
      exchangeId: 'script-anon',
      seq: 7,
      method: 'PATCH',
      actorPersona: 'anonymous',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: body,
    })
    const r = round(probe, [script])
    await runIsolatedAnonControl(r.core, r.state, probe, PLAN, r.send)
    assert.deepEqual(
      r.wire.map(w => w.who),
      ['anon'],
    )
    assert.ok(!String(r.wire[0]!.req.body).includes(M))
  })

  test('preserved: no kept mutation canary sends the unchanged control', async () => {
    const body = JSON.stringify({ id: VICTIM, note: 'plain' })
    const probe = writeProbe(body)
    const r = round(probe)
    const plan: AnonControlPlan = { placement: 'after_probe', keepSecrets: [VICTIM] }
    await runIsolatedAnonControl(r.core, r.state, probe, plan, r.send)
    assert.deepEqual(
      r.wire.map(w => w.who),
      ['anon'],
    )
    assert.equal(r.wire[0]!.req.body, body)
  })

  test('preserved: a read probe is replayed verbatim with no swap', async () => {
    const probe = ex({ exchangeId: 'probe', seq: 5, actorPersona: 'attacker', roleTag: 'probe' })
    const r = round(probe)
    await runIsolatedAnonControl(r.core, r.state, probe, PLAN, r.send)
    assert.deepEqual(
      r.wire.map(w => [w.who, w.req.method, w.req.url]),
      [['anon', 'GET', `${ORIGIN}${ITEM}`]],
    )
  })
})
