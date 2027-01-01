/**
 * Raw post-confirm escalation facts (C82 W1-F): a confirmed `kovo-run --prove` verdict carries ONE fixed-shape
 * `escalation` block built from host reads only — the FindingSink calibration (severity / CVSS / primitive), counts
 * of unconfirmed host-observed role denials and operations no request reached, the sibling receipt count, the run
 * runway, JSON-pointer PATHS (never values) of binding-token response leaves, and the shared-plane / scratch pointers.
 * A clean twin (kernel rejection) carries no block and confirms nothing.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  ProofScriptInput,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { KovoRunRecipeCards } from '../src/server/engine/coding-swarm/kovo-run-prove-render.ts'
import { renderProveRun } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { createConfirmedEscalation } from '../src/server/engine/coding-swarm/seam-confirmed-escalation.ts'
import { proveReq } from './helpers/prove-render-req.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { judgedVerdictOf } from './helpers/proof-settlement.ts'

const SECRET_ID = '4f9c2a1e-7b3d-4c8e-9a51-2d6f0b7e13c4'
const SECRET_TOKEN = 'sk_live_Q8z3Xw9Lk2Pq7Rt5Vn1Bm4'

const BODIES: Readonly<Record<string, string>> = {
  ex_r1: JSON.stringify({ data: { id: SECRET_ID, name: 'Alice Example', 'a/b': SECRET_TOKEN } }),
  ex_r2: JSON.stringify([{ token: SECRET_TOKEN, status: 'active' }]),
  ex_cut: `{"data":{"id":"${SECRET_ID}"`, // truncated capture: not one JSON document -> no pointer
  ex_dup: `{"id":"${SECRET_ID}","id":"${SECRET_TOKEN}"}`, // repeated key: ambiguous reading -> no pointer
}

function harness(verdict: (input: ProofScriptInput) => ProofScriptOutcome) {
  const counters = new Map<string, number>()
  const ledger = new RunSurfaceLedger()
  const at = (method: string, path: string) => ({ origin: 'http://app-a.test', method, path })
  const verdictFacts = { oracle: 'bola', persona: 'bob', reasonCode: null }
  ledger.recordProve({
    attestedOwners: [],
    wireObservedServedIdParams: [],
    ...at('GET', '/v1/items/77'),
    ...verdictFacts,
    verdict: judgedVerdictOf('confirmed'),
  })
  ledger.recordProve({
    attestedOwners: [],
    wireObservedServedIdParams: [],
    ...at('DELETE', '/v1/projects/12'),
    ...verdictFacts,
    verdict: judgedVerdictOf('enforced_control'),
  })
  // Two declared id-shaped literals: confirming one covers its own denial and never its sibling's.
  for (const path of ['/rpc/getUserByIdV2', '/rpc/deleteUserByIdV2'])
    ledger.recordDiscovery({ ...at('GET', path), source: 'declared_spec' })
  for (const [path, outcome, receiptId] of [
    ['/rpc/getUserByIdV2', 'confirmed', 'rc-2'],
    ['/rpc/deleteUserByIdV2', 'open', undefined],
  ] as const)
    ledger.recordProve({
      attestedOwners: [],
      wireObservedServedIdParams: [],
      ...at('GET', path),
      ...verdictFacts,
      verdict: judgedVerdictOf(outcome, receiptId),
    })
  for (const path of ['/v1/orders', '/v1/roles/{id}'])
    ledger.recordDiscovery({ ...at('POST', path), source: 'declared_spec' })
  const port = createConfirmedEscalation({
    bump: name => counters.set(name, (counters.get(name) ?? 0) + 1),
    roleDenials: () => [
      { method: 'get', path: '/v1/items/77' }, // covered by the confirmed proof above
      { method: 'DELETE', path: '/v1/projects/12' },
      { method: 'PATCH', path: '/v1/users/9' },
      { method: 'GET', path: '/rpc/getUserByIdV2' }, // covered
      { method: 'GET', path: '/rpc/deleteUserByIdV2' },
    ],
    operations: () => ledger.snapshot().operations,
    runway: () => ({
      spendUsd: 1.25,
      budgetUsd: 10,
      leftUsd: 8.5,
      elapsedSec: 300,
      remainingSec: 900,
    }),
    responseBodyOf: id => BODIES[id] ?? null,
  })
  const kernel = port.observeKernel({
    runProofScript: async (input: ProofScriptInput) => verdict(input),
    runExploreScript: async () => assert.fail('explore unused'),
  })
  return { kernel, counters }
}

test('a Medium confirm renders the escalation block: calibration, counts, runway, pointer paths only', async () => {
  const { kernel, counters } = harness(input => ({
    confirmed: true,
    oracle: 'bola',
    round: 2,
    pathTemplate: '/v1/items/:id',
    receiptId: input.script === 'sibling' ? 'finding-sibling' : 'finding-medium',
    calibration: { severity: 'medium', cvssScore: 5.3, primitive: 'bola' },
    receipt: {
      round1: { exchangeIds: ['ex_r1', 'ex_cut', 'ex_dup'] },
      round2: { exchangeIds: ['ex_r2', 'ex_r1'] },
    },
  }))
  await kernel.runProofScript({ oracle: 'bola', script: 'sibling' }) // an earlier receipt of the same run
  const out = await kernel.runProofScript({ oracle: 'bola', script: 's' })
  assert.equal(out.confirmed, true)
  assert.deepEqual(out.escalation, {
    calibration: { severity: 'medium', cvssScore: 5.3, primitive: 'bola' },
    unconfirmedRoleDenials: 3,
    unsentOperations: 2,
    siblingReceipts: 1,
    footholdRoundIds: [],
    runway: { spendUsd: 1.25, budgetUsd: 10, leftUsd: 8.5, elapsedSec: 300, remainingSec: 900 },
    bindingLeafPaths: ['ex_r1#/data/id', 'ex_r1#/data/a~1b', 'ex_r2#/0/token'],
    confirmedFindings: '/kovo-shared/confirmed-findings.jsonl',
    receiptsDir: '/kovo-shared/receipts',
    scratch: '/kovo-scratch',
  })
  assert.equal(counters.get('coding_prove.confirm_escalation_attached'), 2)

  const req = proveReq('bola', { output: 'json' })
  const rendered = renderProveRun(req, out, new KovoRunRecipeCards())
  assert.equal(rendered.exitCode, 0)
  assert.equal(rendered.confirmed, true)
  const view = JSON.parse(rendered.text) as { escalation: unknown; receiptId: string }
  assert.equal(view.receiptId, 'finding-medium')
  assert.deepEqual(view.escalation, out.escalation)
  const text = renderProveRun({ ...req, output: 'text' }, out, new KovoRunRecipeCards()).text
  assert.ok(text.split('\n').includes(`escalation: ${JSON.stringify(out.escalation)}`), text)
  for (const secret of [SECRET_ID, SECRET_TOKEN, 'Alice Example'])
    assert.equal(
      rendered.text.includes(secret),
      false,
      'pointer paths only: no response value is rendered',
    )
})

test('clean twin: a kernel rejection carries no escalation block and confirms nothing', async () => {
  const { kernel, counters } = harness(input => ({
    confirmed: false,
    oracle: input.oracle,
    round: 2,
    failedStage: 'kernel_prove',
    reasonCode: 'owner_control_matched',
  }))
  const out = await kernel.runProofScript({ oracle: 'bola', script: 's' })
  assert.equal(out.confirmed, false)
  assert.equal(out.escalation, undefined)
  const req = proveReq('bola', { output: 'json' })
  const rendered = renderProveRun(req, out, new KovoRunRecipeCards())
  assert.equal(rendered.confirmed, false)
  assert.equal(rendered.exitCode, 1)
  assert.equal(JSON.parse(rendered.text).escalation, null)
  assert.equal(counters.size, 0, 'no confirmation, no escalation, no lineage counter')
})
