/**
 * AKS W1d (H1): a role check that only the source states is Tier 2's to judge. Tier 1 confirms the role claims the wire
 * itself proves (a recorded `403` on the operation, a role-defining write); a read no member was ever refused stays an
 * open lead with its witnesses, whatever the source says about the route.
 *
 * The first half proves live rounds over the production seam and reads back the capsules they sealed. The second half
 * replays the recorded rounds of the corpus whose only premise is a source guard (`whitebox_guard`): sealed as the live
 * host seals them, without that premise, each one reaches the Tier 2 intake, and its public twin does not.
 */
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  createConfirmedOperationLedger,
  selectWireLeads,
  type SealedKisRow,
} from '../src/server/verify/leads/lead-admission.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  ONE_WORKSPACE,
  proveOnForks,
  readScript,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'

useAuthzLoopbackHost()

const leadsOf = (rows: readonly SealedKisRow[]) => selectWireLeads({ rows, confirmed: [] }).leads

describe('a live member read of an owner report', () => {
  const round = { oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE }

  test('clean twin: reports every member may read are not confirmed, and Tier 2 gets the open lead', async () => {
    const r = await proveOnForks({ ...round, script: readScript(false), guard: 'none' })
    assert.equal(r.out.confirmed, false, r.why)
    assert.equal(r.out.reasonCode, 'effect_policy_open', r.why)
    const leads = leadsOf(r.rows)
    assert.equal(leads.length, 1, r.why)
    assert.equal(leads[0]!.admitClass, 'premise_gap')
    assert.equal(leads[0]!.disposition, 'open')
    assert.ok(leads[0]!.witnesses.length > 0)
  })

  test('clean twin: a guarded report confirms nothing and leaves no lead', async () => {
    const r = await proveOnForks({ ...round, script: readScript(true), guard: 'decoded_path' })
    assert.equal(r.out.confirmed, false, r.why)
    assert.deepEqual(leadsOf(r.rows), [])
  })

  test('TP twin: a recorded 403 on the operation confirms in Tier 1, with no source premise', async () => {
    const r = await proveOnForks({ ...round, script: readScript(true), guard: 'raw_path' })
    assert.equal(r.out.confirmed, true, r.why)
    assert.ok(
      r.rows.every(x => x.snapshot.policyPremise === null),
      'no source guard was minted as a premise',
    )
    // The committed finding answers the question, so nothing is left for Tier 2.
    const { facts, claims } = r.rows[0]!.snapshot
    const probe = facts.find(f => f.exchangeId === claims.probe)!
    const found = createConfirmedOperationLedger()
    found.observe(probe.origin, probe.method, probe.path, undefined, 'bfla')
    assert.deepEqual(selectWireLeads({ rows: r.rows, confirmed: found.operations() }).leads, [])
  })
})

interface CorpusCase {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly personas: readonly { handle: string; tenant: string; role: string }[]
  readonly exchanges: readonly {
    readonly id: string
    readonly arm: string
    readonly method: string
    readonly pathAndQuery: string
    readonly persona: string | null
    readonly status: number
    readonly responseHeaders?: Readonly<Record<string, string>>
    readonly body: string
  }[]
  readonly intraRbacPin?: { readonly anon?: readonly string[]; readonly premise?: { kind: string } }
}
const CORPUS = new URL('./parity/corpus/', import.meta.url)
const sourceGuarded: readonly CorpusCase[] = readdirSync(CORPUS)
  .filter(f => f.endsWith('-tp.json'))
  .map(f => readFileSync(new URL(f, CORPUS), 'utf8'))
  .filter(text => text.includes('"whitebox_guard"'))
  .map(text => JSON.parse(text) as CorpusCase)
  .filter(c => c.intraRbacPin?.premise?.kind === 'whitebox_guard')

/** The recorded round as the live host seals it. `publicRead`: an anonymous caller gets what the member got. */
function sealedWithoutPremise(c: CorpusCase, publicRead: boolean): SealedKisRow {
  const role = new Map(c.personas.map(p => [p.handle, p]))
  const probe = c.exchanges.find(x => x.arm === 'probe')!
  const anon = c.intraRbacPin?.anon ?? []
  const facts = c.exchanges.map((x, i): KisFact => {
    const wire = publicRead && anon.includes(x.id) ? probe : x
    const who = x.persona === null ? undefined : role.get(x.persona)
    return {
      exchangeId: x.id,
      seq: i + 1,
      sentOrder: 10 * i + 1,
      doneOrder: 10 * i + 5,
      origin: 'http://127.0.0.1:4410',
      method: x.method,
      path: x.pathAndQuery,
      status: wire.status,
      responseBody: wire.body,
      responseHeaders: { ...wire.responseHeaders },
      actorPersona: x.persona,
      actorTenant: who?.tenant ?? null,
      actorRole: who?.role ?? null,
      isAnonymous: x.persona === null,
    } as KisFact
  })
  const code = 'missing_role_restriction_premise'
  const verdict = { confirmed: false, reasonCode: code, rejectedBy: code, reason: code }
  const snapshot = {
    ...{ schemaVersion: 1, oracle: 'intra_tenant_rbac', opId: null, outcome: 'rejected' },
    ...{ reasonCode: code, failedStage: null, facts, personas: [], canaries: [] },
    claims: { probe: probe.id, anonControls: [...anon], controls: [], transcript: null },
    policyPremise: null,
    verdict: { ...verdict, missingFact: null },
  } as unknown as KernelInputSnapshotV1
  return { id: `kis-${c.id}`, snapshot }
}

describe('recorded rounds whose only premise is a source guard', () => {
  test('the corpus still holds them', () => assert.ok(sourceGuarded.length >= 8))

  for (const c of sourceGuarded) {
    test(`TP twin: ${c.id} reaches Tier 2 as an open lead`, () => {
      const leads = leadsOf([sealedWithoutPremise(c, false)])
      assert.equal(leads.length, 1)
      assert.equal(leads[0]!.admitClass, 'premise_gap')
      assert.equal(leads[0]!.disposition, 'open')
    })
    test(`clean twin: ${c.id} served to anyone is no lead`, () => {
      assert.deepEqual(leadsOf([sealedWithoutPremise(c, true)]), [])
    })
  }
})
