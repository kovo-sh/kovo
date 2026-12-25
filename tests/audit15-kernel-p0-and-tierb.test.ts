/**
 * Audit 15 kernel soundness gaps (@kernel) and the Tier-B small-scope axiom check over the real kernel.
 *
 * Each gap is pinned with a rejecting FP counterexample that confirmed (or credited) on the pre-fix kernel, plus a
 * recall control that must keep working:
 *
 * 1. A1, `publicness.ts`: an anonymous same-route 2xx whose body was cut on the wire still proves the route public.
 * 2. A2, `oracle-invariants-2.ts`: a tenant slug only EQUALS a mailbox domain / label, never a substring of it.
 * 3. A1, `reflection.ts` + `oracle-invariants-2.ts`: a read the 256-leaf flatten ceiling cut credits no delta.
 * 5. A3, `oracle-invariants-8.ts`: the same-tenant denial arm binds over every denial, never the first one cited.
 * 7. A2, `oracle-invariants-1.ts`: a tenant name inside `(...)` is never read as a role word.
 *
 * Tier B (`scripts/lib/clean-twin-tierb-axioms.mts`): every refused one-axis cell of every relational corpus seed stays
 * refused under wire loss, principal renaming, citation permutation and exact replay; blind kernels are caught.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  assessAuthorizationImpact,
  assessPublicness,
  parseRoleLabel,
  type ActorIdentity,
  type ImpactInput,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'
import {
  hasForeignTenantOrOwnerDisclosure,
  probeDelta,
} from '../src/server/kernel/invariants/oracle-invariants-2.ts'
import type { HostAttestedTier } from '../src/server/kernel/ir/oracle-invariants-types.ts'
import { flattenJson, flattenJsonPathExact } from '../src/server/proof-kernel/reflection.ts'
import { KERNEL_JSON_WALK_MAX_NODES } from '../src/server/kernel/support/bounded-json-walk.ts'
import {
  corpusCausalSeeds,
  evaluateEither,
  MODEL_EVALUATORS,
  modelSeedsOf,
} from '../scripts/lib/clean-twin-corpus-seeds.mts'
import {
  baselineCellOf,
  type ModelEvaluator,
  realizeCell,
} from '../scripts/lib/clean-twin-model-cells.mts'
import { tierBCheck } from '../scripts/lib/clean-twin-tierb-axioms.mts'
import {
  credentialOf,
  exchangeIndex,
  identityOf,
  isExchange,
  reissueAs,
  sameActor,
  subjectRoot,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-subject.mts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const actor = (handle: string | null, tenant: string | null): ActorIdentity => ({
  handle,
  role: null,
  tenant,
  auth: handle === null ? 'unknown' : 'cookie',
  sameSite: null,
})

describe('Audit 15 finding 1: a cut anonymous read keeps the publicness veto (A1) @kernel', () => {
  const record = { id: 'n1', title: 'Quarterly plan', body: 'roadmap draft' }
  const wire = JSON.stringify(record)
  const json = { 'content-type': 'application/json' }
  const get = (id: string, arm: ImpactStep['arm'], who: ActorIdentity): ImpactStep => ({
    id,
    arm,
    method: 'GET',
    route: '/api/notes/n1',
    pathAndQuery: '/api/notes/n1',
    status: 200,
    actor: who,
    json: record,
    body: wire,
    responseHeaders: json,
  })
  const probe = get('probe', 'probe', actor('mallory', 'beta'))
  const anonWhole = get('anon', 'control', actor(null, null))
  // The recorded bytes stop short of the declared length: no codec reads a JSON view, so `json` is absent.
  const anonCut: ImpactStep = {
    ...anonWhole,
    json: undefined,
    body: wire.slice(0, 20),
    responseHeaders: { ...json, 'content-length': String(wire.length) },
  }

  test('the whole anonymous read proves the route public (control)', () => {
    assert.equal(assessPublicness({ steps: [anonWhole, probe], probe }).public, true)
  })

  test('FP counterexample: the same anonymous read cut on the wire is still public (pre-fix: not public)', () => {
    const r = assessPublicness({ steps: [anonCut, probe], probe })
    assert.equal(r.public, true, r.reason)
    assert.equal(r.referenceId, 'anon')
  })

  test('an anonymous non-2xx or a complete non-JSON body is still no veto', () => {
    const denied: ImpactStep = { ...anonCut, status: 401 }
    assert.equal(assessPublicness({ steps: [denied, probe], probe }).public, false)
    const text: ImpactStep = { ...anonWhole, json: undefined, body: 'ok', responseHeaders: {} }
    assert.equal(assessPublicness({ steps: [text, probe], probe }).public, false)
  })
})

describe('Audit 15 finding 2: tenant names match by equality only (A2) @kernel', () => {
  const disclose = (otherTenant: string, author: string): boolean => {
    const probe: ImpactStep = {
      id: 'probe',
      arm: 'probe',
      method: 'GET',
      route: '/api/notes',
      pathAndQuery: '/api/notes',
      status: 200,
      actor: actor('alice', 'acme'),
      json: [{ id: 'n1', author, title: 'own note' }],
    }
    const peer: ImpactStep = {
      id: 'peer',
      arm: 'control',
      method: 'GET',
      route: '/api/notes',
      pathAndQuery: '/api/notes',
      status: 200,
      actor: actor('bob', otherTenant),
      json: [],
    }
    return hasForeignTenantOrOwnerDisclosure([peer, probe], probe)
  }

  test('FP counterexample: `bart@mail.test` is no disclosure of tenant `art` (pre-fix: foreign)', () => {
    assert.equal(disclose('art', 'bart@mail.test'), false)
  })

  test('renaming tenant `art` never flips the verdict on the same evidence', () => {
    for (const other of ['art', 'zed', 'ar', 'mail-x'])
      assert.equal(disclose(other, 'bart@mail.test'), false, other)
  })

  test('recall: a mailbox whose domain or domain label IS the foreign tenant still discloses', () => {
    assert.equal(disclose('art', 'carol@art'), true)
    assert.equal(disclose('art', 'carol@art.test'), true)
    assert.equal(disclose('art', 'art'), true)
  })
})

describe('Audit 15 finding 3: a ceiling-cut flatten credits no delta (A1) @kernel', () => {
  // W4 (S7-N19): the ceiling is the registered kernel walk budget (root + one node per entry), not a private 256-leaf
  // cage: `wide(false)` fills it exactly and one benign leading field pushes the trailing `is_admin` past it.
  const wide = (extraLeading: boolean): Record<string, unknown> => {
    const o: Record<string, unknown> = {}
    if (extraLeading) o.aaa_note = 'benign added field'
    for (let i = 0; i < KERNEL_JSON_WALK_MAX_NODES - 2; i++)
      o[`f${String(i).padStart(4, '0')}`] = 'v'
    o.is_admin = false
    return o
  }
  const read = (id: string, json: unknown): ImpactStep => ({
    id,
    arm: 'control',
    method: 'GET',
    route: '/api/me',
    pathAndQuery: '/api/me',
    status: 200,
    actor: actor('mallory', 'beta'),
    json,
  })
  const write: ImpactStep = { ...read('write', {}), arm: 'probe', method: 'PATCH' }

  test('the flatten walk reports the leaf ceiling and path collisions as exhausted', () => {
    assert.equal(flattenJsonPathExact(wide(true)).kind, 'exhausted')
    assert.equal(flattenJson(wide(true)).has('is_admin'), false, 'the ceiling drops the tail leaf')
    assert.equal(flattenJsonPathExact({ 'a.b': 1, a: { b: 2 } }).kind, 'exhausted')
    const small = flattenJsonPathExact({ a: [1, 2], b: { c: 'x' } })
    assert.equal(small.kind, 'path_exact')
    // Depth and array-item ceilings are fixed by the path itself, so they stay path-exact.
    assert.equal(
      flattenJsonPathExact({ xs: Array.from({ length: 40 }, () => 1) }).kind,
      'path_exact',
    )
  })

  test('FP counterexample: a benign added field never reads as a removed `is_admin` (pre-fix: removed)', () => {
    const [before, after] = [read('before', wide(false)), read('after', wide(true))]
    const d = probeDelta([before, write, after], write, before, after, false)
    assert.deepEqual(d, { changed: [], added: [], removed: [], deleted: false })
  })

  test('recall: a path-exact read pair still credits the protected field change', () => {
    const before = read('before', { name: 'm', is_admin: false })
    const after = read('after', { name: 'm', is_admin: true })
    const d = probeDelta([before, write, after], write, before, after, false)
    assert.deepEqual(d.changed, ['is_admin'])
  })
})

describe('Audit 15 finding 5: the denial arm binds over every denial (A3) @kernel', () => {
  const ROUTE = '/api/admin/reports'
  const tier = (label: string, n: number): HostAttestedTier => ({
    ladder: 'host-ladder:tenant-a',
    label,
    tier: n,
  })
  const on = (handle: string, t: HostAttestedTier): ActorIdentity => ({
    ...actor(handle, 'tenant-a'),
    auth: 'bearer',
    attestedTier: t,
  })
  const [controller, billing, agent, intern] = [
    on('controller_a', tier('org_controller', 3)),
    on('billing_a', tier('billing_admin', 2)),
    on('agent_a', tier('support_agent', 1)),
    on('intern_a', tier('intern', 0)),
  ]
  const rows = { items: [{ id: 'rp_1', title: 'Quarterly revenue', tenantId: 'tenant-a' }] }
  const read = (id: string, arm: ImpactStep['arm'], who: ActorIdentity, status: number) => ({
    id,
    arm,
    method: 'GET',
    route: ROUTE,
    pathAndQuery: ROUTE,
    status,
    actor: who,
    json: status === 200 ? rows : { error: 'forbidden' },
  })
  const premise: ImpactInput['verifiedRolePremise'] = {
    hostVerified: hostVerifiedPremiseForTest(),
    method: 'GET',
    route: ROUTE,
  }
  const bfla = (denied: readonly ActorIdentity[]) =>
    assessAuthorizationImpact({
      impactClass: 'bfla',
      verifiedRolePremise: premise,
      steps: [
        read('top', 'control', controller, 200),
        ...denied.map((d, i) => read(`ctl${i}`, 'control', d, 403)),
        read('prb', 'probe', agent, 200),
      ],
    })

  test('the verdict is the same under every citation order of the denials (pre-fix: order-dependent)', () => {
    const forward = bfla([billing, intern])
    const reversed = bfla([intern, billing])
    assert.equal(forward.satisfied, true, forward.reason)
    assert.equal(reversed.satisfied, forward.satisfied, reversed.reason)
  })

  test('rejecting control: a denial at or under the probe tier alone proves no gate above the probe', () => {
    const r = bfla([intern])
    assert.equal(r.satisfied, false, r.reason)
    assert.doesNotMatch(r.reason, /Vertical read differential/)
  })
})

describe('Audit 15 finding 7: a tenant name is never a role word (A2) @kernel', () => {
  test('FP counterexample: `auditor (admin-org)` carries no role (pre-fix: admin)', () => {
    assert.deepEqual(parseRoleLabel('auditor (admin-org)'), { role: null, tenant: 'admin-org' })
  })

  test('renaming the tenant never changes the parsed role; real role words still parse', () => {
    assert.deepEqual(parseRoleLabel('auditor (zeta-org)'), { role: null, tenant: 'zeta-org' })
    assert.deepEqual(parseRoleLabel('member (admin-org)'), { role: 'member', tenant: 'admin-org' })
    assert.deepEqual(parseRoleLabel('owner (acme)'), { role: 'owner', tenant: 'acme' })
    assert.deepEqual(parseRoleLabel('admin@org_a'), { role: 'admin', tenant: 'org_a' })
  })
})

describe('Tier-B small-scope axiom check over the untouched kernel', () => {
  const seeds = modelSeedsOf(corpusCausalSeeds())

  test('a causal capsule confirms when either kernel entrypoint confirms, in either order', () => {
    const ok: ModelEvaluator = {
      name: 'ok',
      evaluate: () => ({ confirmed: true, rejectedBy: null }),
    }
    const no: ModelEvaluator = {
      name: 'no',
      evaluate: () => ({ confirmed: false, rejectedBy: 'r' }),
    }
    const s = seeds[0]!.subject
    assert.deepEqual(evaluateEither(s, [ok, no]), { confirmed: true, rejectedBy: null })
    assert.deepEqual(evaluateEither(s, [no, ok]), { confirmed: true, rejectedBy: null })
    assert.deepEqual(evaluateEither(s, [no, no]), { confirmed: false, rejectedBy: 'no:r,no:r' })
  })

  test('a role move no sealed rank carries is an unrealized anchor, never the seed itself', () => {
    const stripPeerRole = (v: unknown): unknown =>
      Array.isArray(v)
        ? v.map(stripPeerRole)
        : typeof v === 'object' && v !== null
          ? Object.fromEntries(
              Object.entries(v)
                .filter(([k]) => k !== 'peerRole')
                .map(([k, x]) => [k, stripPeerRole(x)]),
            )
          : v
    assert.ok(seeds.length > 0)
    for (const { seed, subject } of seeds) {
      const base = baselineCellOf(subject)
      assert.equal(realizeCell(subject, base, { ...base, role: 'editor' }).kind, 'unrealized', seed)
      const bare = stripPeerRole(subject) as FuzzSubject
      const cross = { ...base, tenant: 'cross_tenant' as const }
      assert.equal(realizeCell(bare, cross, { ...cross, role: 'admin' }).kind, 'unrealized', seed)
    }
  })

  test('every refused one-axis cell stays refused under A1-A4 on both entrypoints (< 5s)', () => {
    const started = performance.now()
    const r = tierBCheck(seeds, MODEL_EVALUATORS)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'tier-b-axiom-check',
      ms: performance.now() - started,
      budgetMs: 5000,
    })
    assert.ok(r.seeds >= 2 && r.anchors > 0 && r.checked > 0, JSON.stringify(r.perAxiom))
    assert.deepEqual(r.skippedBaselines, [], 'a non-confirming seed is a vacuous pass')
    assert.deepEqual(r.unrealizedAxioms, [])
    assert.deepEqual(r.counterexamples, [])
    // Baseline recall under A2-A4: renaming never refuses; a reordered or duplicated ledger fails closed as malformed.
    assert.equal(r.recallFlips.filter(f => f.axiom === 'A2_principal_renaming').length, 0)
    for (const f of r.recallFlips) assert.equal(f.rejectedBy, 'causal_spec_malformed', f.edit)
  })

  const blind = (name: string, confirmsAnyway: (s: FuzzSubject) => boolean): ModelEvaluator => {
    const real = MODEL_EVALUATORS[0]!
    return {
      name,
      evaluate: s => (confirmsAnyway(s) ? { confirmed: true, rejectedBy: null } : real.evaluate(s)),
    }
  }

  // A blind kernel confirms on a replayed record id: the pre-fix `.find` / first-match class over a duplicated ledger.
  const replaysAnId = (s: FuzzSubject): boolean => {
    let dup = false
    const walk = (v: unknown): void => {
      if (!Array.isArray(v)) {
        if (v !== null && typeof v === 'object') Object.values(v).forEach(walk)
        return
      }
      const ids = v.flatMap(x => (isExchange(x) ? [x.exchangeId as string] : []))
      if (new Set(ids).size < ids.length) dup = true
      v.forEach(walk)
    }
    walk(subjectRoot(s))
    return dup
  }
  // A blind kernel matches principals by substring (finding 2's class): one credential value inside another.
  const substringPrincipals = (s: FuzzSubject): boolean => {
    const names = [...exchangeIndex(subjectRoot(s)).values()].flatMap(ex =>
      Object.values(credentialOf(ex)).flatMap(v =>
        typeof v === 'string' ? v.split(';').map(p => p.slice(p.indexOf('=') + 1).trim()) : [],
      ),
    )
    return names.some(a => names.some(b => a !== b && b.includes(a)))
  }

  test('a kernel that confirms on a replayed record is caught by A4 only', () => {
    const r = tierBCheck(seeds.slice(0, 1), [blind('replay-blind', replaysAnId)])
    assert.ok(r.counterexamples.length > 0)
    assert.deepEqual([...new Set(r.counterexamples.map(c => c.axiom))], ['A4_exact_replay'])
  })

  test('a kernel that matches principal names as substrings is caught by the A2 renaming pools', () => {
    const seed = seeds.filter(s => !substringPrincipals(s.subject))
    assert.ok(seed.length > 0)
    const r = tierBCheck(seed, [blind('substring-blind', substringPrincipals)])
    const renamed = r.counterexamples.filter(c => c.axiom === 'A2_principal_renaming')
    assert.ok(
      renamed.some(c => c.edit.startsWith('superstring-chain')),
      JSON.stringify(renamed),
    )
  })
})

describe('clean-twin subject credential plane reuses the shared credential-header vocabulary', () => {
  const owner = {
    exchangeId: 'owner',
    status: 200,
    actorPersona: 'owner',
    requestHeaders: { 'X-Api-Key': 'owner-key', Accept: 'application/json' },
  }
  const outsider = {
    exchangeId: 'outsider',
    status: 200,
    requestHeaders: { 'Proxy-Authorization': 'Basic b3V0c2lkZXI=' },
  }

  test('an X-Api-Key-only exchange carries a non-empty identity', () => {
    assert.deepEqual(credentialOf(owner), { 'X-Api-Key': 'owner-key' })
    assert.notEqual(identityOf({ ...owner, actorPersona: undefined }), JSON.stringify([null, {}]))
    assert.ok(
      sameActor(
        { ...owner, exchangeId: 'o2', actorPersona: undefined },
        { ...owner, actorPersona: undefined },
      ),
    )
  })

  test('reissueAs drops the owner X-Api-Key and keeps non-credential headers', () => {
    const next = reissueAs(owner, outsider)
    assert.deepEqual(next.requestHeaders, {
      Accept: 'application/json',
      'Proxy-Authorization': 'Basic b3V0c2lkZXI=',
    })
    assert.equal('actorPersona' in next, false)
    assert.equal(sameActor(next, owner), false)
  })

  test('only the shared vocabulary is the credential plane: broker-attested vault names and shaping headers stay out', () => {
    const vault = {
      exchangeId: 'a',
      status: 200,
      attestedAuthHeaders: ['persona-vault', 'x-csrf-token'],
      requestHeaders: { 'persona-vault': 'kis-fp:a', 'x-csrf-token': 'c', 'X-Auth-Token': 't' },
    }
    assert.deepEqual(credentialOf(vault), { 'X-Auth-Token': 't' })
    const next = reissueAs(vault, owner)
    assert.deepEqual(next.requestHeaders, {
      'persona-vault': 'kis-fp:a',
      'x-csrf-token': 'c',
      'X-Api-Key': 'owner-key',
    })
    assert.equal('attestedAuthHeaders' in next, false)
  })

  test('reissueAs re-keys the host-sealed custody with the header values, never keeps the old atoms', () => {
    const custody = (who: string) => ({ kind: 'projected', custody: { personaHandle: who } })
    const ex = { ...owner, attestedAuthHeaders: ['x-api-key'], wireAuthCustody: custody('owner') }
    const as = {
      exchangeId: 'b',
      status: 200,
      actorPersona: 'bob',
      attestedAuthHeaders: ['authorization'],
      wireAuthCustody: custody('bob'),
      requestHeaders: { authorization: 'Bearer bob' },
    }
    const next = reissueAs(ex, as)
    assert.deepEqual(next.requestHeaders, {
      Accept: 'application/json',
      authorization: 'Bearer bob',
    })
    assert.deepEqual(next.wireAuthCustody, custody('bob'))
    assert.deepEqual(next.attestedAuthHeaders, ['authorization'])
    assert.equal('wireAuthCustody' in reissueAs(ex, outsider), false)
  })
})
