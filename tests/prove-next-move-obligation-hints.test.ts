/**
 * C78-W1C host wiring of the kernel's typed `KernelCitations`: a failing proof-obligation leaf (`obligation_arm`)
 * cites the exact arms by fact key (resolved to exchange ids by `citedIdsOf`), and the citation survives offline
 * counterfactual-diff replay (`evaluateSnapshot`) unchanged. Verdicts are never altered.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { SealInput } from '../src/server/kernel/evidence-view/types.ts'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac, withWireRoleOrder } from './helpers/rbac-wire-role-order.ts'
import { all, evaluateObligationTree, need } from '../src/server/kernel/primitives/index.ts'
import {
  citedIdsOf,
  exchangeIdOfFactKey,
} from '../src/server/verify/coding-prove/prove-rejection-facts.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  captureIntraTenantRbacSnapshot,
  KIS_RECORD_CODEC,
  recordKernelCall,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { relabelRotatedKeyInPlace } from './helpers/rbac-in-place-rotation.ts'

const ORIGIN = 'https://app.example.test'

describe('obligation_arm citations: the failing IR leaf names its arms', () => {
  // `after` is sent (35) before the probe's response lands (40): sealed host order says `concurrent`, not `before`.
  const sealed = (id: string, seq: number, sent: number, done: number): SealInput => ({
    exchangeId: id,
    epoch: { id: 'c78-w1c' },
    seq,
    sent,
    done,
    target: '/api/items/7',
    status: 200,
    responseBody: {
      kind: 'raw_wire',
      text: '{}',
      wireBytes: 2,
      declaredBytes: null,
      captureTruncated: false,
    },
    request: { origin: ORIGIN, method: 'GET', headers: {}, attestedAuthHeaders: [], body: null },
  })
  const view = sealLiveEvidenceView([
    sealed('rb-before#2', 2, 10, 20),
    sealed('rb-probe#3', 3, 30, 40),
    sealed('rb-after#4', 4, 35, 50),
  ])
  const spec = all(
    need({ kind: 'before', a: 'before', b: 'probe' }, 'readback_sequence_invalid'),
    need({ kind: 'before', a: 'probe', b: 'after' }, 'readback_sequence_invalid'),
  )
  const arms = { before: 'rb-before#2', probe: 'rb-probe#3', after: 'rb-after#4' }
  const unsat = evaluateObligationTree(spec, view, { arms, groups: {} })

  it('the kernel UNSAT cites the unmet leaf arms by fact key (role obligation_arm)', () => {
    assert.equal(unsat.ok, false)
    if (unsat.ok) return
    assert.equal(unsat.code, 'readback_sequence_invalid')
    assert.deepEqual(unsat.citations, {
      exchangeIds: ['rb-probe#3', 'rb-after#4'],
      scope: 'in_window',
      role: 'obligation_arm',
    })
    assert.deepEqual(citedIdsOf(unsat.citations, 'obligation_arm'), ['rb-probe', 'rb-after'])
    assert.equal(exchangeIdOfFactKey('rb-after#4'), 'rb-after')
  })
})

describe('counterfactual-diff replay preserves the kernel citation', () => {
  interface PilotPin {
    readonly side: 'fp' | 'tp'
    readonly input: IntraTenantRbacInput
  }
  const corpus = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/r305-c78-w1b-rbac-reader-bound-fp.json', import.meta.url),
      'utf8',
    ),
  ) as { readonly c78w1bPins: readonly PilotPin[] }
  // R3-05 731dba77eccc: the recorded twin REPLACES key_1 (fails closed); relabeled in place it stays the clean twin.
  const twin = relabelRotatedKeyInPlace(corpus.c78w1bPins.find(p => p.side === 'tp')!.input)
  const write: IntraTenantRbacExchange = {
    ...twin.privilegedControlExchange!,
    exchangeId: 'owner_write',
    seq: 6,
  }
  // A write between the readbacks (before 3 < probe 4 < write 6 < after 7) leaves the `Quiet` window unquiet.
  const input: IntraTenantRbacInput = {
    ...twin,
    privilegedControlExchange: { ...twin.privilegedControlExchange!, seq: 2 },
    beforeReadExchange: { ...twin.beforeReadExchange!, seq: 3 },
    probeExchange: { ...twin.probeExchange, seq: 4 },
    anonExchanges: twin.anonExchanges!.map(a => ({ ...a, seq: 5 })),
    afterReadExchange: { ...twin.afterReadExchange!, seq: 7 },
    transcript: [write],
  }

  it('the replayed reject keeps its code and intervening citation', () => {
    const live = evaluateIntraTenantRbac(input)
    assert.equal(live.confirmed, false)
    assert.equal(live.rejectedBy, 'intervening_role_mutation')
    assert.equal(live.citations?.role, 'intervening')

    // WRU-K4c: the capsule records the wire-ordered input the kernel judged (its role-order witness arms included).
    const captured = captureIntraTenantRbacSnapshot(withWireRoleOrder(input), live, {
      opId: 'POST /rotate',
    })
    const json = JSON.stringify(
      recordKernelCall({ ...sanitizeKernelInputSnapshot(captured), codec: KIS_RECORD_CODEC }),
    )
    const snapshot = parseKernelInputSnapshot(json)
    assert.ok(snapshot, 'persisted capsule parses')
    const replayed = evaluateSnapshot(snapshot)
    assert.equal(replayed?.confirmed, false, 'replay never flips the verdict')
    assert.equal(replayed?.rejectedBy, live.rejectedBy)
    assert.deepEqual(replayed?.citations, live.citations)
  })

  it('a citation-free replay result carries no citations field (browser / header families unchanged)', () => {
    const clean = { ...input, transcript: [] }
    const captured = captureIntraTenantRbacSnapshot(
      withWireRoleOrder(clean),
      evaluateIntraTenantRbac(clean),
      {
        opId: 'POST /rotate',
      },
    )
    const replayed = evaluateSnapshot(sanitizeKernelInputSnapshot(captured))
    assert.equal(replayed?.confirmed, true)
    assert.equal(Object.hasOwn(replayed ?? {}, 'citations'), false)
  })
})
