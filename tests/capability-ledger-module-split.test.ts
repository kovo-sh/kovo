/**
 * CapabilityLedger module split: `src/server/capability-ledger.ts` is a facade over
 * `storage/capability-ledger-{types,brief,rows,read-layer}.ts`. These checks pin that every moved
 * export is re-exported by identity, that `CapabilityLedger` keeps one definition per method across
 * its two-class chain, and that an in-memory ledger dispatches through both layers end to end.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import * as facade from '../src/server/capability-ledger.ts'
import * as brief from '../src/server/storage/capability-ledger-brief.ts'
import { CapabilityLedgerReadLayer } from '../src/server/storage/capability-ledger-read-layer.ts'
import * as types from '../src/server/storage/capability-ledger-types.ts'

const TYPES_REEXPORTS = [
  'CapabilityLedgerError',
  'NEGATIVE_EDGE_REASONS',
  'canonicalPreconditionKey',
] as const
const BRIEF_REEXPORTS = [
  'sanitizeCheckpointHandleRef',
  'sanitizeCheckpointText',
  'sanitizeWorkflowNotebook',
  'truncateBriefText',
] as const
const FACADE_OWNED = [
  'CapabilityLedger',
  'DEFAULT_CHECKPOINT_BRIEF_MAX_BYTES',
  'DEFAULT_PRUNE_STRIKE_THRESHOLD',
  'finalizeHopCheckpointBrief',
  'initCapabilityLedgerSchema',
  'sanitizeProofDraft',
] as const

test('facade runtime export surface is exactly the moved re-exports plus facade-owned symbols', () => {
  const expected = [...TYPES_REEXPORTS, ...BRIEF_REEXPORTS, ...FACADE_OWNED].sort()
  assert.deepEqual(Object.keys(facade).sort(), expected)
  const f = facade as Record<string, unknown>
  for (const name of TYPES_REEXPORTS)
    assert.equal(f[name], (types as Record<string, unknown>)[name], name)
  for (const name of BRIEF_REEXPORTS)
    assert.equal(f[name], (brief as Record<string, unknown>)[name], name)
})

test('CapabilityLedger chain: read layer base, one definition per method', () => {
  const { CapabilityLedger } = facade
  assert.equal(Object.getPrototypeOf(CapabilityLedger), CapabilityLedgerReadLayer)
  const own = (c: { prototype: object }) =>
    Object.getOwnPropertyNames(c.prototype).filter(n => n !== 'constructor')
  const facadeMethods = own(CapabilityLedger)
  const readMethods = own(CapabilityLedgerReadLayer)
  assert.deepEqual(
    facadeMethods.filter(m => readMethods.includes(m)),
    [],
  )
  assert.ok(facadeMethods.includes('recordNegativeEdge'))
  for (const m of ['getNegativeEdge', 'listNegativeEdges']) assert.ok(readMethods.includes(m), m)
  // Zero-production-caller read/provenance/brief surface stays deleted (BL-Final-C W1).
  for (const m of [
    'listCapabilities',
    'assertPromotable',
    'getIncomingEdges',
    'getOutgoingEdges',
    'traceProvenanceToAttacker',
    'isBranchPruned',
    'getStats',
    'buildHopCheckpointBrief',
    // Zero-writer node / causal-edge API (BL-Final-C W2): no production caller ever wrote either table.
    'addCapability',
    'updateTemporalState',
    'markTerminalEligible',
    'addCausalEdge',
    'getCapability',
    'getCausalEdge',
    'listCausalEdges',
  ])
    assert.ok(!facadeMethods.includes(m) && !readMethods.includes(m), m)
})

test('in-memory ledger dispatches through facade writes and read-layer queries', () => {
  const ledger = new facade.CapabilityLedger(':memory:', { runId: 'split-run' })
  try {
    assert.ok(ledger instanceof CapabilityLedgerReadLayer)
    const child = 'cap:hop_h1:token'
    ledger.recordNegativeEdge({
      preconditionCapIds: [child],
      targetSurfaceKey: 'api|http|/x',
      hypothesisClass: 'bola',
      falsifiedByExchangeIds: ['ex-1'],
      reason: 'control_blocked_cleanly',
      forcePrune: true,
    })
    assert.equal(ledger.getNegativeEdge([child], 'api|http|/x', 'bola')?.pruned, true)
    assert.equal(ledger.listNegativeEdges({ prunedOnly: true }).length, 1)
  } finally {
    ledger.close()
  }
})
