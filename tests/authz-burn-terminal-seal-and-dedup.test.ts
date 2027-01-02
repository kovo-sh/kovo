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
import { mintEvaluationId } from '../src/server/verify/coding-prove/prove-evaluation-identity.ts'
import { rejectionCustodyOf } from '../src/server/verify/coding-prove/prove-rejection-fold.ts'
import { liveIntakeOf } from '../src/server/verify/coding-prove/projector/authz-core-lane.ts'
import { capsuleCustodyOf } from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import { seamKernelSnapshotPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { selectWireLeads, type SealedKisRow } from '../src/server/verify/leads/lead-admission.ts'
import type { RejectedRoundGap } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import {
  claimViewOf,
  decodeKisSealedClaims,
} from '../src/server/verify/replay/kis-sealed-claims-codec.ts'
import {
  type KernelInputSnapshotV1,
  readKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { settleUniversalSet } from '../src/server/verify/coding-prove/choreography/universal-set.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import type { SealedRoundFacts } from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import { grantReadingOf, shownEventsOf } from './helpers/earlier-grants.ts'
import {
  crossScript,
  ONE_WORKSPACE,
  openAuthzLab,
  proveOnForks,
  readScript,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
  type AuthzLoopbackRound,
} from './helpers/authz-core-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
useAuthzLoopbackHost()

const DEDUPED = 'coding_prove.universal.authz_kis_deduped'
const CROSS_ORACLE = 'coding_prove.universal.authz_kis_cross_oracle_deduped'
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
    crossOracle: counters[CROSS_ORACLE] ?? 0,
    rows,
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

describe('what may speak against a claim', () => {
  it('an earlier grant that may explain the access is shown to the reviewer, and confirms nothing at Tier 1', async () => {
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
    assert.equal(r.out.confirmed, false, r.why)
    assert.match(r.header, /^SEALED \[policy_sealed\] effect_policy_open /, r.why)
    const shown = r.rows.flatMap(({ snapshot }) =>
      shownEventsOf(snapshot, grantReadingOf(snapshot).shown),
    )
    assert.ok(shown.includes('PUT /api/members/usr_mia_41c7/role -> 200'), JSON.stringify(shown))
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

/** Mia edits Olga's report, and the operator named no tenant for either: the cross-tenant claim cannot be set up. */
const NO_TENANTS = { olga: '', mia: '' }
const writeScript = `
const { id } = await (await kovo.user('olga').fetch('/api/reports', { method: 'POST', json: { note: 'plan' } })).json()
const read = () => kovo.user('olga').fetch('/api/reports/' + id)
await read()
const note = String(kovo.mint('mutationCanary'))
await kovo.probe(
  () => kovo.user('mia').fetch('/api/reports/' + id, { method: 'PATCH', json: { note } }),
  { observe: read },
)`
const leadsOf = (rows: readonly SealedKisRow[]) =>
  selectWireLeads({ rows, confirmed: [] })
    .leads.map(l => [l.oracle, l.probeExchangeId])
    .toSorted()
const intakeOf = (s: KernelInputSnapshotV1) =>
  liveIntakeOf(() => s, 'run', { kind: 'deliveries', deliveriesOf: () => [] })

describe('the AuthZ claims of one probe leave one capsule', () => {
  it('TP twin: a sibling attempt that fell short folds into the claim the review admits', async () => {
    const r = await prove({ tenants: NO_TENANTS, guard: 'none', script: writeScript })
    assert.equal(r.out.reasonCode, 'missing_host_victim_canary', r.why)
    assert.deepEqual(
      r.capsules,
      [['access_control', 'PATCH /api/reports/:id', 'effect_policy_open']],
      r.why,
    )
    assert.equal(r.crossOracle, 1, r.why)
    const { snapshot } = r.rows[0]!
    assert.equal(intakeOf(snapshot).kind, 'live_effect', r.why)
    assert.deepEqual(leadsOf(r.rows), [['access_control', snapshot.claims.probe]])
  })

  it('clean twin: a refused write folds nothing and opens nothing', async () => {
    const r = await prove({ tenants: NO_TENANTS, guard: 'decoded_path', script: writeScript })
    assert.equal(r.out.confirmed, false, r.why)
    assert.equal(r.crossOracle, 0, r.why)
    assert.ok(!r.capsules.some(([, , code]) => code === 'effect_policy_open'), r.why)
  })

  it('a rejection a kernel judged keeps its replayable capsule beside the open claim', async () => {
    const tenants = { olga: 'org-a', mia: '' }
    const r = await prove({ tenants, guard: 'none', script: readScript(false) })
    assert.deepEqual(
      r.rows.map(({ snapshot: s }) => [s.oracle, s.custody, s.reasonCode]),
      [
        ['tenancy_canary', undefined, 'unauth_probe_not_credential_free'],
        ['access_control', 'host_gap', 'effect_policy_open'],
      ],
      r.why,
    )
    assert.equal(r.crossOracle, 0, r.why)
  })
})

describe('the run port stores every open AuthZ claim of a round once', () => {
  /** What the run keeps of a real recorded write, closed by the host as `over` says; `judged`: a kernel judged its probe. */
  async function seal(
    over: Pick<RejectedRoundGap, 'oracle' | 'reasonCode' | 'openClaims' | 'rejection'>,
    judged = false,
  ) {
    const lab = { tenants: ONE_WORKSPACE, guard: 'none' } as const
    const proof = await proveOnForks({ oracle: 'intra_tenant_rbac', script: writeScript, ...lab })
    const { facts, claims, canaries, verdict } = proof.rows[0]!.snapshot
    const { rt, storage, close } = await openAuthzLab(lab)
    try {
      const counts = new Map<string, number>()
      const bump = (name: string) => void counts.set(name, (counts.get(name) ?? 0) + 1)
      const runId = rt.cell.run.id
      const kis = seamKernelSnapshotPort(rt.cell.seam, runId, bump, 1 << 26)
      assert.ok(kis.port.kind === 'bound')
      if (judged) kis.port.onDirectKernelEvaluated([claims.probe], mintEvaluationId())
      await kis.captureHostGap({
        ...{ facts, claims, canaries, reason: verdict.reason, missingFact: null },
        ...{ scopedVetoes: [], deliveries: [] },
        custody: capsuleCustodyOf(undefined, '', undefined),
        ...over,
      })
      const reader = storage.createKisExchangeReader(runId)
      const rows = storage.listKernelInputSnapshots(runId).map(row => {
        const read = readKernelInputSnapshot(row.snapshotJson, reader.read)
        assert.ok(read.ok, 'every sealed capsule reads back')
        return { id: row.id, snapshot: read.snapshot }
      })
      reader.dispose()
      const linked = kis.linkage.linkOf(claims.probe, false, [])
      await kis.close()
      return { rows, linked, probe: claims.probe, folded: counts.get(CROSS_ORACLE) ?? 0 }
    } finally {
      await close()
    }
  }
  const named = ({ rows }: Awaited<ReturnType<typeof seal>>) =>
    rows.map(({ snapshot: s }) => [s.oracle, s.custody, s.reasonCode, s.sealedClaims])
  const OPEN = 'effect_policy_open'
  const BOTH = ['access_control', 'tenancy_canary']
  const defect = {
    ...{ oracle: 'field_scope_rls', reasonCode: 'missing_witness_role' },
    rejection: 'folds_into_open_claim',
  } as const

  it('TP twin: two open claims beside an attempt defect are one capsule, and each is still a lead', async () => {
    const r = await seal({ ...defect, openClaims: ['tenancy_canary', 'access_control'] })
    assert.deepEqual(named(r), [['tenancy_canary', 'host_gap', OPEN, BOTH]])
    assert.equal(r.folded, 2)
    assert.deepEqual(r.linked, { kind: 'linked', kisId: r.rows[0]!.id })
    assert.deepEqual(
      leadsOf(r.rows),
      BOTH.map(claim => [claim, r.probe]),
    )
    // Each claim is reviewed exactly as the capsule it would have had of its own.
    for (const claim of BOTH) {
      const view = claimViewOf(r.rows[0]!.snapshot, claim)
      assert.equal(view.oracle, claim)
      assert.equal(view.sealedClaims, undefined)
      const alone = { ...r.rows[0]!.snapshot, oracle: claim }
      delete (alone as { sealedClaims?: unknown }).sealedClaims
      assert.deepEqual(view, alone)
      assert.equal(intakeOf(view).kind, 'live_effect', claim)
    }
  })

  it('a claim the round refutes keeps its capsule and its verdict link', async () => {
    const r = await seal({
      ...{ oracle: 'tenancy_canary', reasonCode: 'attacker_already_entitled' },
      ...{ openClaims: ['access_control'], rejection: 'own_capsule' },
    })
    assert.deepEqual(named(r), [
      ['tenancy_canary', 'host_gap', 'attacker_already_entitled', undefined],
      ['access_control', 'host_gap', OPEN, undefined],
    ])
    assert.equal(r.folded, 0)
    assert.deepEqual(r.linked, { kind: 'linked', kisId: r.rows[0]!.id })
  })

  it('a round some kernel judged is never folded into an open claim', async () => {
    const r = await seal({ ...defect, openClaims: ['access_control'] }, true)
    assert.deepEqual(named(r), [
      ['field_scope_rls', 'kernel_direct', 'missing_witness_role', undefined],
      ['access_control', 'host_gap', OPEN, undefined],
    ])
    assert.equal(r.folded, 0)
  })

  it('the verdict of a judged round links to the open capsule of its own claim', async () => {
    const own = { oracle: 'access_control', reasonCode: 'missing_privileged_control' }
    const r = await seal({ ...own, openClaims: ['access_control'], rejection: 'own_capsule' }, true)
    assert.deepEqual(named(r), [
      ['access_control', 'kernel_direct', 'missing_privileged_control', undefined],
      ['access_control', 'host_gap', OPEN, undefined],
    ])
    assert.deepEqual(r.linked, { kind: 'linked', kisId: r.rows[1]!.id })
  })

  it('a claim of another family keeps a capsule of its own', async () => {
    const r = await seal({
      ...{ oracle: 'query_differential', reasonCode: 'missing_mutation_canary' },
      ...{ openClaims: ['access_control', 'compute_expr'], rejection: 'own_capsule' },
    })
    assert.deepEqual(named(r), [
      ['query_differential', 'host_gap', 'missing_mutation_canary', undefined],
      ['access_control', 'host_gap', OPEN, undefined],
      ['compute_expr', 'host_gap', OPEN, undefined],
    ])
    assert.equal(r.folded, 0)
  })
})

describe('only a mere attempt defect of an AuthZ claim folds', () => {
  const admitted = [{ oracle: 'access_control', intake: { kind: 'live_effect' } }] as const
  const custodyOf = (
    oracle: string,
    reasonCode: string,
    open: Parameters<typeof rejectionCustodyOf>[1],
  ) => rejectionCustodyOf({ oracle, reasonCode }, open)

  it('folds beside a claim the review admits, and only then', () => {
    const code = 'victim_owner_not_tenant_attributed'
    assert.equal(custodyOf('tenancy_canary', code, admitted), 'folds_into_open_claim')
    assert.equal(custodyOf('tenancy_canary', code, []), 'own_capsule')
    const unread = [{ oracle: 'access_control', intake: { kind: 'refused' } }] as const
    assert.equal(custodyOf('tenancy_canary', code, unread), 'own_capsule')
    const otherFamily = [{ oracle: 'compute_expr', intake: { kind: 'live_effect' } }] as const
    assert.equal(custodyOf('tenancy_canary', code, otherFamily), 'own_capsule')
  })

  it('a code that refutes, taints or is unknown, and any other family, keeps its own', () => {
    for (const code of [
      'attacker_already_entitled',
      'canary_provenance_tainted',
      'public_route_or_anon_canary_leak',
      'delete_probe_zero_affected',
      'no_such_code',
    ])
      assert.equal(custodyOf('tenancy_canary', code, admitted), 'own_capsule', code)
    for (const oracle of ['query_differential', 'compute_expr', 'no_such_oracle'])
      assert.equal(custodyOf(oracle, 'missing_mutation_canary', admitted), 'own_capsule', oracle)
  })

  it('a stored list the writer could not have written is refused', () => {
    const read = (sealedClaims: unknown, reasonCode = 'effect_policy_open') =>
      decodeKisSealedClaims({ oracle: 'access_control', reasonCode, sealedClaims }).kind
    assert.equal(read(undefined), 'absent')
    assert.equal(read(['access_control', 'tenancy_canary']), 'recorded')
    for (const bad of [
      ...[[], ['access_control'], ['tenancy_canary', 'access_control']],
      ...[['access_control', 'access_control'], ['a', 'b'], ['access_control', 7], 'x'],
    ])
      assert.equal(read(bad), 'malformed', JSON.stringify(bad))
    assert.equal(read(['access_control', 'tenancy_canary'], 'wire_denied'), 'malformed')
  })
})
