/**
 * A sealed open policy is a finished handoff to the Tier 2 review, and its verdict says so (Rung 1, `<5s`, `$0`: real app on
 * 127.0.0.1, broker, `CodingProveHost`, kernel and run store; no internal mocks). One `kovo-run --prove` without an oracle
 * keeps one capsule of the claim its modes share, a wire refusal still confirms at Tier 1, and a rejection that says
 * something against the claim (another actor's grant, a tainted value) is never read as sealed.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  parseProveHeader,
  renderProveRunPlainText,
} from '../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { settleUniversalSet } from '../src/server/verify/coding-prove/choreography/universal-set.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import type { SealedRoundFacts } from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import {
  crossScript,
  ONE_WORKSPACE,
  proveOnForks,
  readScript,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
  type AuthzLoopbackRound,
} from './helpers/authz-core-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
useAuthzLoopbackHost()

const DEDUPED = 'coding_prove.universal.authz_kis_deduped'
const CANDIDATES = /universal candidates rejected/

/** One `kovo-run --prove` with no oracle: its verdict as the prover reads it, and the capsules the run stored. */
async function prove(round: Omit<AuthzLoopbackRound, 'oracle'>) {
  const proof = await proveOnForks({ oracle: UNIVERSAL_PROVE_ORACLE, ...round })
  const { out, rows, counters } = proof
  const disposition = proveDispositionOf({ oracle: UNIVERSAL_PROVE_ORACLE }, out)
  const text = renderProveRunPlainText({
    ...{ disposition, outcome: out, mode: null, script: '', exchanges: [], savedSeq: 1 },
    ...{ recipe: null, example: null, repeatCount: null },
  })
  return {
    ...{ out, text, why: `${text}\n${proof.why}` },
    header: text.split('\n', 1)[0]!,
    deduped: counters[DEDUPED] ?? 0,
    capsules: rows.map(({ snapshot: s }) => [s.oracle, s.opId, s.reasonCode]),
  }
}

/** Mia edits Olga's report, and the round also names the edited field as a foreign key it never set up. */
const fkWriteScript = `
const { id } = await (await kovo.user('olga').fetch('/api/reports', { method: 'POST', json: { note: 'plan' } })).json()
const read = () => kovo.user('olga').fetch('/api/reports/' + id)
await read()
await read()
const note = String(kovo.mint('mutationCanary'))
await kovo.probe(
  () => kovo.user('mia').fetch('/api/%72eports/' + id, { method: 'PATCH', json: { note } }),
  { observe: read, witness: 'secondary_fk' },
)`

describe('a sealed round reads as a handoff, never as a failed prove', () => {
  it('a foreign read nobody was refused', async () => {
    const r = await prove({ tenants: TWO_WORKSPACES, guard: 'none', script: readScript(false) })
    assert.equal(r.out.confirmed, false, r.why)
    assert.equal(r.header, 'SEALED [policy_sealed] effect_policy_open cross_tenant_read r1', r.why)
    assert.equal(parseProveHeader(r.header)?.kind, 'policy_sealed')
    assert.doesNotMatch(r.text, /REJECTED/)
    assert.doesNotMatch(r.text, CANDIDATES)
    assert.match(
      r.text,
      /^candidate: intra_tenant_rbac reason=effect_policy_open /m,
      'kept as a fact',
    )
  })

  it('the header parses under its own verdict word alone', () => {
    for (const bad of [
      'REJECTED [policy_sealed] effect_policy_open idor r1',
      'SEALED [kernel_open] effect_policy_open idor r1',
      'SEALED [confirmed] effect_policy_open idor r1',
      'SEALED effect_policy_open idor r1',
      'SEALED idor r1',
    ])
      assert.equal(parseProveHeader(bad), null, bad)
  })
})

describe('the modes of one claim on one operation leave one capsule', () => {
  it('TP twin: a write one mode sealed and its foreign-key mode failed to set up', async () => {
    const r = await prove({ tenants: TWO_WORKSPACES, guard: 'none', script: fkWriteScript })
    assert.equal(r.header, 'SEALED [policy_sealed] effect_policy_open cross_tenant_write r1', r.why)
    assert.deepEqual(
      r.capsules,
      [['tenancy_canary', 'PATCH /api/%72eports/:id', 'effect_policy_open']],
      r.why,
    )
    assert.equal(r.deduped, 1, r.why)
    assert.match(r.text, /^candidate: cross_tenant_write reason=missing_fk_leaf_path /m, r.why)
  })

  it('clean twin: a refused write seals nothing', async () => {
    const r = await prove({ tenants: TWO_WORKSPACES, guard: 'decoded_path', script: fkWriteScript })
    assert.equal(r.out.confirmed, false, r.why)
    assert.equal(r.out.reasonCode, 'missing_fk_leaf_path', r.why)
    assert.match(r.header, /^REJECTED \[kernel_open\] missing_fk_leaf_path cross_tenant_write r1$/)
    assert.match(r.text, CANDIDATES)
    assert.equal(r.deduped, 0, r.why)
  })

  it('a capsule of another oracle on the same operation is kept with its own reason', async () => {
    const r = await prove({ tenants: TWO_WORKSPACES, guard: 'none', script: crossScript(true) })
    assert.match(r.header, /^SEALED \[policy_sealed\] /, r.why)
    const operation = 'GET /api/%72eports/:id'
    assert.deepEqual(
      r.capsules,
      [
        ['authz_effect', operation, 'in_fork_intervening_mutation'],
        ['tenancy_canary', operation, 'effect_policy_open'],
      ],
      r.why,
    )
    assert.match(r.text, /^why: fact unlisted_hop_reject hops=/m, 'the hop that may explain it')
  })
})

describe('Tier 1 is untouched', () => {
  const round = { tenants: ONE_WORKSPACE, script: readScript(true) }

  it('TP twin: a refusal on the wire still confirms', async () => {
    const r = await prove({ ...round, guard: 'raw_path' })
    assert.equal(r.out.confirmed, true, r.why)
    assert.equal(r.header, 'CONFIRMED intra_tenant_rbac r1', r.why)
    assert.deepEqual(r.capsules, [['wire_rbac', 'GET /api/%72eports/:id', null]], r.why)
  })

  it('clean twin: the same round on the fixed app is rejected', async () => {
    const r = await prove({ ...round, guard: 'decoded_path' })
    assert.equal(r.out.confirmed, false, r.why)
    assert.equal(r.out.reasonCode, 'rbac_probe_not_served', r.why)
    assert.match(r.header, /^REJECTED \[kernel_open\] rbac_probe_not_served /, r.why)
  })
})

describe('what speaks against a claim is never read as sealed', () => {
  it('an earlier grant that may explain the access', async () => {
    const r = await prove({
      ...{ tenants: TWO_WORKSPACES, guard: 'none', universe: 'live' },
      earlier: `
await kovo.user('olga').fetch('/api/members/usr_mia_41c7/role', {
  method: 'PUT',
  json: { role: 'admin', user_id: 'mia' },
})
await kovo.probe(() => kovo.user('mia').fetch('/api/settings'))`,
      script: crossScript(false),
    })
    assert.match(r.header, /^REJECTED \[kernel_open\] effect_policy_open /, r.why)
    assert.match(
      r.text,
      /NOT sealed for Tier 2 policy review \(intervening_state_pollution\)/,
      r.why,
    )
    assert.match(r.text, /PUT \/api\/members\//, 'the polluting write is named')
    assert.match(r.text, CANDIDATES)
  })

  const rejected = (reasonCode: string): RoundExecutionResult => ({
    ...{ confirmed: false, failedStage: reasonCode, reasonCode },
    hint: reasonCode,
  })
  const headlineBeside = async (reasonCode: string): Promise<string | undefined> => {
    const facts = { proveCalls: 1, arms: { kind: 'none' }, exclusiveNonAuthzMint: false }
    const out = await settleUniversalSet(
      facts as unknown as SealedRoundFacts,
      ['effect_policy_open', reasonCode].map((code, i) => ({
        oracle: 'cross_tenant_write',
        mode: i === 0 ? null : 'secondary_fk_write',
        settle: async () => rejected(code),
      })),
      () => {},
    )
    return out.reasonCode
  }

  it('a mode that refutes or taints the claim keeps the verdict; one that only fell short does not', async () => {
    for (const code of ['attacker_already_entitled', 'canary_provenance_tainted', 'no_such_code'])
      assert.equal(await headlineBeside(code), code)
    assert.equal(await headlineBeside('missing_fk_leaf_path'), 'effect_policy_open')
  })
})
