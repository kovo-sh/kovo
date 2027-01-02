/**
 * An AuthZ core seals its capsule under its own name (`authz_effect`, `wire_rbac`), and every reader takes the claim that
 * name holds (`kisOracleIdentityOf`): a confirmed role finding never answers whether another customer may do the same.
 * Rung 1: real proofs over the production in-process seam and a loopback app, the real store, lead selection and sink.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { readRunEvidence } from '../src/server/orchestration/run-evidence.ts'
import {
  priorConfirmedOperationsOf,
  reconcileOpenLeads,
} from '../src/server/orchestration/run-session-leads.ts'
import { createConfirmedOperationLedger } from '../src/server/verify/leads/lead-admission.ts'
import { cweOfJudgedClass } from '../src/server/verify/judged-lead-class.ts'
import { publicServeRefutes } from '../src/server/verify/policy-corroboration/wire-public-serving.ts'
import {
  kisOracleIdentityOf,
  readKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  TWO_WORKSPACES,
  crossScript,
  openAuthzLab,
  readScript,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'

useAuthzLoopbackHost()

/** The claim each core judges, by the name it seals under. */
const CUSTOMER = 'tenancy_canary'
const ROLE = 'access_control'

/** One run over the app whose guard another spelling walks past: a proof is confirmed only where it shows a refusal. */
async function openRun() {
  const { rt, storage, close } = await openAuthzLab({ guard: 'raw_path', tenants: TWO_WORKSPACES })
  const run = rt.cell.run
  const prove = async (oracle: string, script: string, confirmed: boolean): Promise<void> => {
    const out = await rt.kernel.runProofScript({ oracle, script })
    assert.equal(out.confirmed, confirmed, JSON.stringify({ ...out, timeline: [] }))
  }
  const evidence = () =>
    readRunEvidence(
      { storage, trace: createSeamTrace() },
      run.id,
      createConfirmedOperationLedger(priorConfirmedOperationsOf(storage, run.id)),
    )
  return {
    ...{ storage, run, evidence },
    role: (confirmed: boolean) => prove('intra_tenant_rbac', readScript(confirmed), confirmed),
    customer: (confirmed: boolean) => prove('tenancy_canary', crossScript(confirmed), confirmed),
    /** Every sealed capsule read back from the store: its stored name and the claim its readers take. */
    capsules: () => {
      const reader = storage.createKisExchangeReader(run.id)
      const read = storage.listKernelInputSnapshots(run.id).map(row => {
        const back = readKernelInputSnapshot(row.snapshotJson, reader.read)
        assert.ok(back.ok)
        return back.snapshot
      })
      reader.dispose()
      return read
    },
    saveLeads: () => reconcileOpenLeads({ storage }, run, evidence()),
    stored: () => storage.listVerificationLeadsForRun(run.id, { includeSuperseded: true }),
    [Symbol.asyncDispose]: close,
  }
}

const dispositionsOf = (r: Awaited<ReturnType<typeof openRun>>) => {
  const { leads, drops, decisions } = r.evidence().sealed().selection
  return {
    open: leads.map(l => l.oracle),
    confirmed: drops.get('operation_already_confirmed') ?? 0,
    operations: new Set(decisions?.map(d => d.operationKey)).size,
  }
}

test('a confirmed role finding closes the role question and leaves the customer question open', async () => {
  await using r = await openRun()
  await r.role(true)
  await r.customer(false)
  await r.role(false)
  assert.deepEqual(dispositionsOf(r), { open: [CUSTOMER], confirmed: 1, operations: 1 })
  // The role round nobody refused left its core no input, so the host sealed it under the claim itself.
  assert.deepEqual(
    r.capsules().map(s => [s.oracle, s.outcome, kisOracleIdentityOf(s)]),
    [
      ['wire_rbac', 'confirmed', ROLE],
      ['authz_effect', 'rejected', CUSTOMER],
      [ROLE, 'rejected', ROLE],
    ],
  )
  // A public answer still refutes both claims.
  for (const s of r.capsules()) assert.equal(publicServeRefutes(s), true, s.oracle)
  assert.equal(cweOfJudgedClass(CUSTOMER), 'CWE-639')
})

test('a confirmed customer finding closes the customer question and leaves the role question open', async () => {
  await using r = await openRun()
  await r.customer(true)
  await r.role(false)
  await r.customer(false)
  assert.deepEqual(dispositionsOf(r), { open: [ROLE], confirmed: 1, operations: 1 })
})

test('a resumed run keeps the leads an older Kovo stored under the core name, once each', async () => {
  await using r = await openRun()
  await r.customer(false)
  await r.role(false)
  assert.equal(r.saveLeads().length, 2)
  const [customer, role] = [CUSTOMER, ROLE].map(c => r.stored().find(l => l.oracle === c)!)
  assert.ok(customer && role)
  r.storage.setVerificationLeadDisposition(r.run.id, role.id, 'dismissed', 'by design')
  // The rows as an older Kovo wrote them.
  const sealedAs = new Map([
    [CUSTOMER, 'authz_effect'],
    [ROLE, 'wire_rbac'],
  ])
  assert.equal(
    r.storage.renameLeadClaims(r.run.id, c => sealedAs.get(c) ?? c),
    2,
  )
  const identities = () =>
    r
      .stored()
      .map(l => [l.id, l.vulnClass, l.oracle, l.operatorDisposition, l.supersededByFindingId])
      .toSorted()
  const kept = [
    [customer.id, CUSTOMER, CUSTOMER, 'open', null],
    [role.id, ROLE, ROLE, 'dismissed', null],
  ].toSorted()

  // The close of the resumed run argues the open lead alone; the dismissed one keeps its decision.
  assert.deepEqual(
    r.saveLeads().map(l => l.id),
    [customer.id],
  )
  assert.deepEqual(identities(), kept)
  // A role finding of the resumed run replaces the role lead alone.
  await r.role(true)
  const after = new Map(r.stored().map(l => [l.id, l.supersededByFindingId]))
  assert.equal(after.size, 2)
  assert.equal(after.get(customer.id), null)
  assert.notEqual(after.get(role.id), null)
  assert.deepEqual(
    r.saveLeads().map(l => l.id),
    [customer.id],
  )
})
