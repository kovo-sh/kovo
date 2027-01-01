/**
 * A sealed effect nobody was refused says that no Tier 1 authorization claim accepts its shape (Rung 1, `<5s`, `$0`; real
 * app, broker, `CodingProveHost` and kernel, no internal mocks). The fact names the one missing premise (the refusal) and
 * the Tier 2 handoff. A round that holds a refusal, or misses something else, never carries it, and it blocks nothing: the
 * same proof runs again, and a later round that records the refusal still confirms.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  buildProveJsonV2,
  renderProveRunPlainText,
} from '../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import {
  proveDispositionOf,
  settlesOperation,
} from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import type { ProveRejectionFacts } from '../src/server/verify/coding-prove/prove-rejection-facts.ts'
import {
  crossScript,
  ONE_WORKSPACE,
  openAuthzLab,
  proveOnForks,
  readScript,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
useAuthzLoopbackHost()

const reachOf = (operation: 'read' | 'write') => ({
  kind: 'unreachable_unrefused_2xx',
  missingPremise: 'policy_refusal',
  operation,
  closedClaims: ['wire_rbac', 'scope'],
  handoff: 'queued_for_tier2_policy_review',
})
const NAMED = 'coding_prove.host_gap.tier1_unreachable_named'
const UNREACHABLE = /No Tier-1 wire-RBAC or scope claim accepts an unrefused 2xx/g

const factOf = (out: ProofScriptOutcome) => {
  const witness = (out.rejectionFacts as ProveRejectionFacts | undefined)?.witness
  return witness?.kind === 'typed_fact' ? witness.fact : null
}
/** The verdict as the prover reads it, in both output forms. */
const shownOf = (oracle: string, outcome: ProofScriptOutcome) => {
  const disposition = proveDispositionOf({ oracle }, outcome)
  const view = {
    ...{ disposition, outcome, mode: null, script: '', exchanges: [], savedSeq: 1 },
    ...{ recipe: null, example: null, repeatCount: null },
  }
  return { disposition, json: buildProveJsonV2(view), text: renderProveRunPlainText(view) }
}

function assertUnreachable(
  oracle: string,
  out: ProofScriptOutcome,
  operation: 'read' | 'write',
  why: string,
): void {
  assert.deepEqual([out.confirmed, out.reasonCode], [false, 'effect_policy_open'], why)
  const fact = factOf(out)
  assert.ok(fact !== null && 'tier1Reach' in fact, why)
  assert.deepEqual(fact.tier1Reach, reachOf(operation), why)
  const { disposition, json, text } = shownOf(oracle, out)
  assert.equal(disposition.kind, 'policy_sealed')
  assert.equal(settlesOperation(disposition), false, 'the operation stays owed and provable')
  assert.deepEqual(disposition.tier1Reach, reachOf(operation))
  assert.deepEqual(json.tier1Reach, reachOf(operation))
  assert.equal(text.match(UNREACHABLE)?.length, 1, 'said once')
  assert.match(text, /missing premise: policy_refusal/)
  assert.ok(text.includes(`unrefused 2xx ${operation}`), text)
  assert.match(text, /already sealed for Tier-2 policy review/)
}

/** The effect is sealed all the same, but nothing says that Tier 1 is out of reach. */
function assertNotRuledOut(
  oracle: string,
  out: ProofScriptOutcome,
  kind: string,
  why: string,
): void {
  assert.deepEqual([out.confirmed, out.reasonCode], [false, 'effect_policy_open'], why)
  assert.equal(factOf(out)?.kind, kind, why)
  const { disposition, json, text } = shownOf(oracle, out)
  assert.equal(disposition.kind, 'policy_sealed', why)
  assert.equal(disposition.tier1Reach, null)
  assert.equal(json.tier1Reach, null)
  assert.doesNotMatch(text, UNREACHABLE)
  assert.doesNotMatch(text, /unreachable_unrefused_2xx/)
}

/** The owner reads the report twice before the member edits it, and once after. `first`: what the member sends before. */
const writeScript = (first: string): string => `
const { id } = await (await kovo.user('olga').fetch('/api/reports', { method: 'POST', json: { note: 'plan' } })).json()
const read = () => kovo.user('olga').fetch('/api/reports/' + id)
${first}
await read()
await read()
await kovo.probe(() => kovo.user('mia').fetch('/api/reports/' + id, { method: 'PATCH', json: { note: 'edited by mia' } }))
await read()
`
const REFUSED_ELSEWHERE = "await kovo.user('mia').fetch('/api/settings')"
const rbac = { oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, guard: 'none' } as const
const tenancy = { oracle: 'cross_tenant_read', tenants: TWO_WORKSPACES, guard: 'none' } as const

describe('an unrefused 2xx names its Tier 1 claims unreachable', () => {
  it('a lower-role read', async () => {
    const { out, counters, why } = await proveOnForks({ ...rbac, script: readScript(false) })
    assertUnreachable(rbac.oracle, out, 'read', why)
    assert.ok((counters[NAMED] ?? 0) > 0, why)
  })

  it('a lower-role write', async () => {
    const { out, counters, why } = await proveOnForks({ ...rbac, script: writeScript('') })
    assertUnreachable(rbac.oracle, out, 'write', why)
    assert.ok((counters[NAMED] ?? 0) > 0, why)
  })

  it('a cross-tenant read', async () => {
    const { out, why } = await proveOnForks({ ...tenancy, script: crossScript(false) })
    assert.equal(factOf(out)?.kind, 'policy_effect_sealed', why)
    assertUnreachable(tenancy.oracle, out, 'read', why)
  })
})

describe('a sealed round that holds a refusal, or misses another premise, rules nothing out', () => {
  it('the prober was refused in the round', async () => {
    const { out, counters, why } = await proveOnForks({
      ...rbac,
      script: writeScript(REFUSED_ELSEWHERE),
    })
    assertNotRuledOut(rbac.oracle, out, 'role_premise_gap', why)
    assert.equal(counters[NAMED] ?? 0, 0, why)
  })

  it('another request of the round may explain the access', async () => {
    const { out, why } = await proveOnForks({ ...tenancy, script: crossScript(true) })
    assertNotRuledOut(tenancy.oracle, out, 'unlisted_hop_reject', why)
  })

  it('a write with no witnessed effect is not sealed and carries no reach', async () => {
    const { out, why } = await proveOnForks({
      ...rbac,
      script: writeScript('').replaceAll('await read()', ''),
    })
    assert.equal(out.reasonCode, 'effect_policy_open', why)
    const { disposition, text } = shownOf(rbac.oracle, out)
    assert.equal(disposition.kind, 'kernel_open')
    assert.equal(disposition.tier1Reach, null)
    assert.doesNotMatch(text, UNREACHABLE)
  })
})

describe('the fact blocks nothing', () => {
  it('the same proof runs again, and a round that records the refusal confirms', async () => {
    const lab = await openAuthzLab({ tenants: ONE_WORKSPACE, guard: 'raw_path' })
    try {
      const prove = (script: string) =>
        lab.rt.kernel.runProofScript({ oracle: rbac.oracle, script })
      for (const n of [1, 2, 3]) {
        const out = await prove(readScript(false))
        assertUnreachable(rbac.oracle, out, 'read', `run ${n}`)
        assert.ok((out.timeline ?? []).length > 0, `run ${n} sent its requests`)
      }
      const out = await prove(readScript(true))
      assert.equal(out.confirmed, true, JSON.stringify(out.reasonCode))
      assert.equal(shownOf(rbac.oracle, out).disposition.tier1Reach, null)
    } finally {
      await lab.close()
    }
  })
})
