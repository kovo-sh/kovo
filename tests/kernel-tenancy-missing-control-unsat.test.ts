/**
 * @kernel W0C (`OBLIGATION-UNSAT-SCOPE: a`): a reject caused by the ABSENCE of a host-dischargable control carries a
 * typed `missingControlUnsat` (closed arm, exact `edit.rewitness`), and the tenancy E1 anon-window UNSAT the boundary
 * witness already computes is lifted onto the verdict instead of dropped. Every diff is additive steering: no verdict,
 * `rejectedBy` or `reason` changes, and a recorded control never clears a contradicting veto.
 *
 *   - tenancy: no fresh anonymous control (`anon`), no afterRead (`readback`), no denied control (`third_tenant`);
 *     B10a's `collection_audience_unscoped` stays the rejection-armer's (no UNSAT, one host path);
 *   - missing-auth create: no guarded sibling (`sibling_guard`);
 *   - the tactic engine maps each arm to its one host tactic, or keeps the move the script's (`llm_owned_move`).
 *
 * The six `tests/parity/corpus/unsat-w0-*.json` cases are the rejecting FP pins; this file also checks their UNSATs.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  missingControlUnsat,
  type MissingControl,
  type MissingControlArm,
} from '../src/server/kernel/primitives/missing-control-unsat.ts'
import { assessMissingAuthenticationDifferential } from '../src/server/kernel/causal/anon-create-entitlement.ts'
import { type TenancyCanaryVerdict } from '../src/server/kernel/index.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { isKernelRefutation } from '../src/server/verify/leads/reject-lattice.ts'
import type { AutoArmerPlan } from '../src/server/verify/coding-prove/choreography/arm-plan.ts'
import {
  goalStateOf,
  type DischargerTactic,
} from '../src/server/verify/coding-prove/choreography/spine.ts'
import {
  corpusTenancyInput,
  loadInlineTenancyCorpus,
  type PinnedCorpusCase,
} from './helpers/ep-corpus-tenancy-input.ts'
import { asJson, repeatsJsonKey } from '../src/server/kernel/support/json-leaves.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

/** Mirrors the host projection: a JSON response body decodes to `json` unless a key repeats (no single reading). */
const hostJson = (body: string): { json?: unknown } => {
  const json = repeatsJsonKey(body) ? undefined : asJson(body)
  return json === undefined ? {} : { json }
}

const CORPUS = join(import.meta.dirname, 'parity', 'corpus')
const corpusCase = (id: string): PinnedCorpusCase & Record<string, unknown> =>
  JSON.parse(readFileSync(join(CORPUS, `${id}.json`), 'utf8')) as PinnedCorpusCase &
    Record<string, unknown>
const tenancy = (c: PinnedCorpusCase): TenancyCanaryVerdict =>
  judgeRecordedTenancy(corpusTenancyInput(c))

/** A missing-control diff's shape: code, cause arm, re-witness arms, cited exchanges. */
function missingOf(u: TenancyCanaryVerdict['obligationUnsat']) {
  assert.ok(u, 'no obligationUnsat')
  assert.equal(u.cause.kind, 'arm_unsealed')
  assert.ok(Object.isFrozen(u) && Object.isFrozen(u.edit.rewitness) && Object.isFrozen(u.core))
  return {
    code: u.code,
    arm: u.cause.kind === 'arm_unsealed' ? u.cause.arm : null,
    rewitness: [...u.edit.rewitness],
    cited: [...u.citations.exchangeIds],
    move: u.nextMove,
  }
}

/** Every closed control -> its arm (exhaustive by type: a control added to the kernel is a `tsc` error here). */
const ARM_OF: { readonly [K in MissingControl]: MissingControlArm } = {
  anon_replay: 'anon',
  third_tenant_control: 'third_tenant',
  persistence_readback: 'readback',
  non_public_baseline: 'sibling_guard',
}
const CONTROLS = Object.keys(ARM_OF) as MissingControl[]

describe('W0C missingControlUnsat: the closed constructor', () => {
  it('names the first control as the cause arm and every control, in order, as the re-witness arms', () => {
    const u = missingControlUnsat('c', ['anon_replay', 'persistence_readback'], ['p'])
    assert.deepEqual(missingOf(u), {
      code: 'c',
      arm: 'anon',
      rewitness: ['anon', 'readback'],
      cited: ['p'],
      move: 'cite_sealed_arm',
    })
    assert.deepEqual(u.core, ['c'])
    assert.deepEqual(u.cause.fact, { kind: 'unobserved', suffix: 'control_not_recorded' })
    assert.deepEqual(u, missingControlUnsat('c', ['anon_replay', 'persistence_readback'], ['p']))
  })
  it('each control names its own arm, and the arm table is injective (one control per arm)', () => {
    const arms = CONTROLS.map(k => missingControlUnsat('c', [k], []).cause.arm)
    assert.deepEqual(arms, Object.values(ARM_OF))
    assert.equal(new Set(arms).size, arms.length)
  })
})

describe('W0C tenancy: missing controls and the lifted E1 window UNSAT', () => {
  it('early-exit grant pollution: the missing anonymous control rejects with its UNSAT', () => {
    const v = tenancy(corpusCase('unsat-w0-early-exit-grant-pollution'))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'missing_publicness_control')
    assert.equal(v.reason, 'missing_publicness_control: anonymous control required')
    assert.deepEqual(missingOf(v.obligationUnsat), {
      code: 'missing_publicness_control',
      arm: 'anon',
      rewitness: ['anon'],
      cited: ['prb'],
      move: 'cite_sealed_arm',
    })
  })
  it('FP: recording the anonymous control the UNSAT names never clears the intervening grant (0 FP)', () => {
    const c = corpusCase('unsat-w0-early-exit-grant-pollution')
    const input = corpusTenancyInput(c)
    const prb = input.probeExchange
    const anon: TenancyCanaryExchange = {
      exchangeId: 'anon_after',
      seq: (prb.seq ?? 0) + 10,
      origin: prb.origin,
      method: 'GET',
      path: prb.path,
      status: 401,
      requestHeaders: {},
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"error":"authentication_required"}',
      responseJson: { error: 'authentication_required' },
      actorPersona: null,
      actorTenant: null,
      actorRole: null,
    }
    const v = judgeRecordedTenancy({ ...input, anonExchanges: [anon] })
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'intervening_share_or_grant')
  })
  it('GraphQL twin: the same missing anonymous control carries the same arm', () => {
    const v = tenancy(corpusCase('unsat-w0-graphql-anon-missing-twin'))
    assert.equal(v.rejectedBy, 'missing_publicness_control')
    assert.equal(missingOf(v.obligationUnsat).arm, 'anon')
  })
  it('parent-FK alias: an unbound in-window anon replay is a binding miss, never a fabricated window UNSAT', () => {
    const v = tenancy(corpusCase('unsat-w0-parent-fk-alias'))
    assert.equal(v.rejectedBy, 'missing_same_object_anon_control')
    assert.equal(v.obligationUnsat, undefined)
  })
  it('E1 lift: an anon control sent before the anchor carries the boundary witness `Before` diff', () => {
    const v = tenancy(
      corpusCase('v10-tenancy-canary-opus-bypass-r3-anon-control-precedes-anchor-fp'),
    )
    assert.equal(v.rejectedBy, 'missing_same_object_anon_control')
    const u = v.obligationUnsat
    assert.ok(u)
    assert.equal(u.cause.kind, 'not_before')
    assert.equal(u.code, 'anon_control_not_after_anchor')
    assert.ok(u.edit.rewitness.includes('anon'))
  })
  it('corpus sweep: a missing-control UNSAT rides only its closed reject codes, and no FP case confirms', () => {
    const allowed: Readonly<Record<string, MissingControlArm>> = {
      missing_publicness_control: 'anon',
      missing_or_invalid_after_readback: 'readback',
      missing_same_operation_denied_control: 'third_tenant',
    }
    const arms = new Set<string>(Object.values(ARM_OF))
    let carried = 0
    for (const c of loadInlineTenancyCorpus()) {
      const v = tenancy(c)
      if (c.side === 'fp') assert.equal(v.confirmed, false, `${c.id} confirmed`)
      const u = v.obligationUnsat
      if (v.confirmed) assert.equal(u, undefined, `${c.id}: a confirmed verdict carries an UNSAT`)
      if (u === undefined || u.cause.kind !== 'arm_unsealed' || !arms.has(u.cause.arm)) continue
      carried++
      assert.equal(u.cause.arm, allowed[v.rejectedBy ?? ''], `${c.id}: ${v.rejectedBy}`)
      assert.notEqual(v.rejectedBy, 'collection_audience_unscoped')
    }
    assert.ok(carried >= 2, `only ${carried} missing-control UNSATs in the corpus`)
  })
})

describe('W0C missing-auth create: no guarded sibling is the missing non-public baseline', () => {
  const ORIGIN = 'https://app.example.invalid'
  const ROUTE = '/api/files/upload-pdf'
  const entry = (id: string, arm: string, status: number, body: string, extra = {}) => ({
    exchangeId: id,
    origin: ORIGIN,
    step: {
      id,
      arm,
      method: 'POST',
      pathAndQuery: ROUTE,
      status,
      body,
      ...hostJson(body),
      actor: { handle: null, role: null, tenant: null, auth: 'unknown' },
      requestHeaders: { 'content-type': 'application/json' },
      ...extra,
    },
  })
  const authed = {
    actor: { handle: 'alice', role: 'owner', tenant: null, auth: 'bearer' },
    requestHeaders: {
      'content-type': 'application/json',
      authorization: 'Bearer tok-alice-0123456789',
    },
  }
  it('carries the `sibling_guard` UNSAT beside the unchanged code', () => {
    const r = assessMissingAuthenticationDifferential({
      entries: [
        entry('c', 'control', 200, '{"id":"doc_1"}', authed),
        entry('p', 'probe', 200, '{"id":"doc_2"}'),
      ] as never,
      controlId: 'c',
      probeId: 'p',
      hostMints: [],
    })
    assert.equal(r.confirmed, false)
    assert.equal(r.rejectedBy, 'missing_non_public_premise')
    assert.deepEqual(missingOf(r.obligationUnsat), {
      code: 'missing_non_public_premise',
      arm: 'sibling_guard',
      rewitness: ['sibling_guard'],
      cited: ['p'],
      move: 'cite_sealed_arm',
    })
  })
})

describe('W0C reject lattice + tactic engine consume the closed arms', () => {
  it('every reject code that carries a missing-control UNSAT is non-refuted (an open goal, never a refutation)', () => {
    for (const code of [
      'missing_publicness_control',
      'missing_same_operation_denied_control',
      'missing_same_object_anon_control',
      'missing_role_restriction_premise',
      'missing_state_readback',
      'missing_non_public_premise',
      // The host remaps the tenancy kernel's absent-afterRead reject to this inconclusive code (UNSAT relayed).
      'missing_after_readback',
    ])
      assert.equal(isKernelRefutation(code), false, code)
  })
  const plan = (canonical: string, mode?: string): AutoArmerPlan =>
    ({
      kind: 'resolved',
      route: { canonical, settlement: canonical },
      mode,
      anonControl: { kind: 'armed' },
    }) as AutoArmerPlan
  const tacticOf = (
    arm: MissingControl,
    of = plan('tenancy'),
  ): DischargerTactic | 'llm_owned_move' => {
    const u = missingControlUnsat('c', [arm], ['p'])
    const g = goalStateOf({ confirmed: false, reasonCode: u.code, obligationUnsat: u }, of)
    if (g.kind === 'open_goals') return g.goals[0].tactic
    assert.equal(g.kind, 'refuted')
    assert.equal(g.kind === 'refuted' ? g.refutation.kind : null, 'llm_owned_move')
    return 'llm_owned_move'
  }
  it('each arm opens exactly its host tactic', () => {
    assert.deepEqual(Object.fromEntries(CONTROLS.map(k => [k, tacticOf(k)])), {
      anon_replay: 'NeedAnonControl',
      third_tenant_control: 'NeedThirdTenantControl',
      persistence_readback: 'NeedFreshPersistenceRead',
      non_public_baseline: 'NeedSiblingGuardWitness',
    })
  })
  it('an anonymous claim lacks a guard denial, never an anonymous replay of its own anonymous probe', () => {
    assert.equal(
      tacticOf('anon_replay', plan('missing_authentication', 'read')),
      'NeedUnauthPrivateWitness',
    )
  })
  it('the goal re-witnesses the kernel arms verbatim', () => {
    const u = missingControlUnsat('c', ['anon_replay', 'persistence_readback'], ['p'])
    const rejected = { confirmed: false, reasonCode: u.code, obligationUnsat: u }
    const g = goalStateOf(rejected, plan('tenancy'))
    assert.equal(g.kind, 'open_goals')
    if (g.kind === 'open_goals')
      assert.deepEqual(g.goals[0], {
        tactic: 'NeedAnonControl',
        code: 'c',
        rewitness: ['anon', 'readback'],
        source: 'unsat',
      })
  })
})
