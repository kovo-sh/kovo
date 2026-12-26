// @kernel
/**
 * Premise ablation and metamorphic invariance of the real synchronous confirmation kernel ($0, no network).
 *
 *  - Renaming: a verdict never depends on a role name, a route word or the transport envelope. Twenty seeded opaque
 *    renamings keep every true positive confirmed and every clean twin rejected (capability lattice, golden RBAC and
 *    tenancy fixtures, REST / GraphQL / tRPC, and the four structural `self_role_grant` permutations).
 *  - Ablation: deleting the denial premise, the host-minted canary, a readback or the post-burst valid control, or adding
 *    the victim's consent, flips every confirmed round to a coded rejection.
 *  - Facade parity: the direct oracle entry points agree with the `createKernel()` facade on every ablation baseline.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { replayFixture, type GoldenFixture } from '../../scripts/lib/golden-kernel-corpus.ts'
import {
  buildEvidenceFactGraph,
  evaluateAntiAbuseParity,
  evaluateFieldScopeRls,
  evaluateIdentityBindingOracle,
  evaluateSelfRoleGrant,
} from '../../src/server/kernel/index.ts'
import {
  golden,
  goldenAblations,
  kernel,
  renameRoutes,
  transcode,
  type Ablation,
} from '../helpers/premise-ablation/golden-metamorphs.ts'
import {
  evalLattice,
  LATTICE_CASES,
  PERMUTATIONS,
  renameRoles,
  roleMaps,
  verdictOf,
  type LatticeCase,
  type Raw,
  type Verdict,
} from '../helpers/premise-ablation/lattice-cases.ts'
import {
  antiAbuseCases,
  evalK2a,
  evalK4,
  insertAt,
  k2aCases,
  k4Cases,
  k4Ex,
} from '../helpers/premise-ablation/mechanism-cases.ts'
import {
  ABLATIONS,
  NATURAL,
  opaqueVocab,
  PERMS,
  residualNaturalTokens,
  selfGrantCase,
} from '../helpers/premise-ablation/self-grant-cases.ts'

test('gate 2: K3 lattice verdicts are invariant under 20 seeded opaque role-name permutations (100% TP, 0% FP)', () => {
  const baseline = new Map(LATTICE_CASES.map(c => [c.id, evalLattice(c)]))
  for (const c of LATTICE_CASES)
    assert.equal(
      baseline.get(c.id)!.confirmed,
      c.side === 'tp',
      `${c.id}: baseline ${JSON.stringify(baseline.get(c.id))}`,
    )
  const maps = roleMaps()
  assert.equal(
    new Set(maps.map(m => JSON.stringify(m))).size,
    PERMUTATIONS,
    'permutations are distinct',
  )
  let tpPreserved = 0,
    tpTotal = 0,
    fpConfirmed = 0
  for (const map of maps) {
    for (const c of LATTICE_CASES) {
      const renamed: LatticeCase = {
        ...c,
        raws: renameRoles(c.raws, map),
        query: renameRoles(c.query, map),
      }
      // Every role token is gone from the renamed transcript.
      assert.equal(
        JSON.stringify([renamed.raws, renamed.query]).match(
          /\b(?:owner|admin|member|pre_mfa|post_mfa)\b/g,
        ),
        null,
        `${c.id}: residual role token`,
      )
      const v = evalLattice(renamed)
      assert.deepEqual(
        v,
        baseline.get(c.id),
        `${c.id} under ${JSON.stringify(map)}: verdict drifted`,
      )
      if (c.side === 'tp') {
        tpTotal += 1
        if (v.confirmed) tpPreserved += 1
      } else if (v.confirmed) fpConfirmed += 1
    }
  }
  assert.equal(tpPreserved, tpTotal, '100% of K3 TPs preserved under role renaming')
  assert.equal(fpConfirmed, 0, 'HARD FAIL: a renamed K3 clean twin confirmed')
})

/**
 * WRU-K4c: the wired `intra_tenant_rbac` oracle orders roles from wire proof only (the role-name ladder and its lexical
 * TP debt list are retired), so every golden verdict is invariant under role renaming.
 */
test('gate 2b: wired intra_tenant_rbac golden transcripts — 0 FP and 0 verdict drift under role renaming', () => {
  const rbac = golden.filter(f => f.oracle === 'intra_tenant_rbac')
  assert.ok(rbac.length >= 10)
  const lexicalDependents = new Set<string>()
  for (const map of roleMaps()) {
    for (const f of rbac) {
      const base = replayFixture(f, kernel),
        renamed = replayFixture(renameRoles(f, map), kernel)
      if (f.side === 'fp')
        assert.equal(renamed.confirmed, false, `HARD FAIL: renamed clean twin ${f.id} confirmed`)
      else if (base.confirmed !== renamed.confirmed) lexicalDependents.add(f.id)
      // A TP that does not confirm today must not start confirming merely because role names were scrambled.
      if (!base.confirmed)
        assert.equal(renamed.confirmed, false, `${f.id}: rename unlocked a rejected transcript`)
    }
  }
  assert.deepEqual(
    [...lexicalDependents].sort(),
    [],
    'a golden RBAC TP verdict depends on lexical role names',
  )
})

test('gate 3a: K1 tenancy verdicts are invariant under 20 seeded route / procedure / GraphQL-name renames', () => {
  const tenancy = golden.filter(f => f.oracle === 'tenancy_canary')
  assert.ok(tenancy.length >= 20)
  const base = new Map(tenancy.map(f => [f.id, replayFixture(f, kernel)]))
  const confirmedTps = tenancy.filter(f => f.side === 'tp' && base.get(f.id)!.confirmed)
  assert.ok(confirmedTps.length >= 9, `expected >= 9 confirmed K1 TPs, got ${confirmedTps.length}`)
  for (const t of ['rest', 'graphql', 'trpc', 'next-action'] as const)
    assert.ok(
      confirmedTps.some(f => f.transport === t),
      `confirmed ${t} TP`,
    )
  for (let i = 0; i < PERMUTATIONS; i += 1) {
    for (const f of tenancy) {
      const g = renameRoutes(f, 0xa11ce + i)
      const probe = g.exchanges.find(x => x.id === f.bindings.probe)!
      assert.notEqual(
        probe.path,
        f.exchanges.find(x => x.id === f.bindings.probe)!.path,
        `${f.id}: probe route renamed`,
      )
      const b = base.get(f.id)!,
        v = replayFixture(g, kernel)
      assert.deepEqual(
        { confirmed: v.confirmed, rejectedBy: v.rejectedBy, transport: v.probeTransport },
        { confirmed: b.confirmed, rejectedBy: b.rejectedBy, transport: b.probeTransport },
        `${f.id} perm ${i}: verdict drifted under route rename`,
      )
      if (f.side === 'fp')
        assert.equal(v.confirmed, false, `HARD FAIL: renamed clean twin ${f.id} confirmed`)
    }
  }
})

const CROSS_TRANSPORT_PAIRS = [
  'rest-document-cross-tenant-read',
  'rest-project-cross-tenant-write',
  'rest-item-cross-tenant-delete',
] as const

test('gate 3b: K1 cross-transport invariance — REST ↔ GraphQL ↔ tRPC envelopes confirm every TP and 0 FP', () => {
  const byId = new Map(golden.map(f => [f.id, f]))
  const matrix: string[] = []
  for (const archetype of CROSS_TRANSPORT_PAIRS) {
    for (const side of ['tp', 'fp'] as const) {
      const f = byId.get(`${archetype}-${side}`)!
      assert.ok(f, `${archetype}-${side} fixture present`)
      for (const t of ['rest', 'graphql', 'trpc'] as const) {
        for (const renamed of [false, true]) {
          const src = renamed ? renameRoutes(f, 0xbeef) : f
          const g: GoldenFixture = {
            ...src,
            exchanges: src.exchanges.map(x => transcode(x, t, src.exchanges)),
          }
          const v = replayFixture(g, kernel)
          assert.equal(v.probeTransport, t, `${f.id} -> ${t}: probe decodes as ${v.probeTransport}`)
          assert.equal(
            v.confirmed,
            side === 'tp',
            `${f.id} -> ${t}${renamed ? ' (renamed)' : ''}: ${v.confirmed ? 'confirmed' : v.rejectedBy}`,
          )
          if (side === 'fp')
            assert.ok(v.rejectedBy, `${f.id} -> ${t}: clean twin carries a rejection code`)
          matrix.push(`${archetype}:${side}:${t}:${String(v.confirmed)}`)
        }
      }
    }
  }
  assert.equal(matrix.length, CROSS_TRANSPORT_PAIRS.length * 2 * 3 * 2)
})

test('gate 4: premise / attribution-canary ablation flips 100% of confirmed K1, K2a, K3, K4 and AntiAbuse transcripts', () => {
  const ablations: Ablation[] = [...goldenAblations()]
  const baselines: { readonly id: string; readonly verdict: Verdict }[] = []

  for (const c of k2aCases()) {
    baselines.push({ id: c.id, verdict: evalK2a(c) })
    const withoutMasks = c.exchanges.filter(x => !x.exchangeId.startsWith('mask-'))
    ablations.push({
      family: 'K2a',
      id: c.id,
      ablation: 'a:denial_mask_premise',
      verdict: evalK2a({ ...c, exchanges: withoutMasks }),
    })
    ablations.push({
      family: 'K2a',
      id: c.id,
      ablation: 'b:victim_canary_mint_record',
      verdict: evalK2a({ ...c, mints: [] }),
    })
    ablations.push({
      family: 'K2a',
      id: c.id,
      ablation: 'b:victim_canary_mint_exchange',
      verdict: evalK2a({ ...c, exchanges: c.exchanges.filter(x => x.exchangeId !== 'mint') }),
    })
  }

  for (const c of LATTICE_CASES.filter(x => x.side === 'tp')) {
    baselines.push({ id: c.id, verdict: evalLattice(c) })
    // (a) the observed denial premise: every 401/403 or typed-FORBIDDEN witness cell of the inferior principal.
    const isDenial = (r: Raw) =>
      r.status === 401 ||
      r.status === 403 ||
      JSON.stringify(r.responseJson ?? null).includes('"FORBIDDEN"')
    const inferior = c.query.kind === 'dominates' ? c.query.inferior : c.query.actor
    const noPremise = c.raws.filter(r => !(isDenial(r) && r.actorPersona === inferior))
    ablations.push({
      family: 'K3',
      id: c.id,
      ablation: 'a:denial_premise',
      verdict: evalLattice({ ...c, raws: noPremise }),
    })
    if (c.query.kind === 'mutation') {
      // (b) target attribution: the before / after capability readback bound to the victim principal.
      const q = c.query
      ablations.push({
        family: 'K3',
        id: c.id,
        ablation: 'b:before_readback',
        verdict: evalLattice({ ...c, raws: c.raws.filter(r => r.exchangeId !== q.before) }),
      })
      ablations.push({
        family: 'K3',
        id: c.id,
        ablation: 'b:after_readback',
        verdict: evalLattice({ ...c, raws: c.raws.filter(r => r.exchangeId !== q.after) }),
      })
    }
  }

  for (const c of k4Cases()) {
    baselines.push({ id: c.id, verdict: evalK4(c) })
    ablations.push({
      family: 'K4',
      id: c.id,
      ablation: 'a:binding_flow_premise',
      verdict: evalK4({ ...c, exchanges: c.exchanges.filter(x => x.exchangeId !== 'bind') }),
    })
    ablations.push({
      family: 'K4',
      id: c.id,
      ablation: 'b:victim_canary_mint_record',
      verdict: evalK4({ ...c, mints: [] }),
    })
    ablations.push({
      family: 'K4',
      id: c.id,
      ablation: 'b:victim_principal_custody',
      verdict: evalK4({ ...c, claim: { ...c.claim, victimIdentifiers: [] } }),
    })
    ablations.push({
      family: 'K4',
      id: c.id,
      ablation: 'b:victim_canary_mint_exchange',
      verdict: evalK4({ ...c, exchanges: c.exchanges.filter(x => x.exchangeId !== 'mint') }),
    })
    const consent = k4Ex(
      'consent',
      0,
      'p_vic',
      'POST',
      '/account/links/approve',
      200,
      { requester: 'p_att' },
      { ok: true },
    )
    ablations.push({
      family: 'K4',
      id: c.id,
      ablation: 'c:add_victim_consent',
      verdict: evalK4({ ...c, exchanges: insertAt(c.exchanges, 1, consent) }),
    })
  }

  for (const c of antiAbuseCases()) {
    baselines.push({ id: c.id, verdict: verdictOf(evaluateAntiAbuseParity(c.input)) })
    ablations.push({
      family: 'AntiAbuse',
      id: c.id,
      ablation: 'c:post_burst_valid_control',
      verdict: verdictOf(evaluateAntiAbuseParity({ ...c.input, validControl: null })),
    })
    ablations.push({
      family: 'AntiAbuse',
      id: c.id,
      ablation: 'a:denial_burst_premise',
      verdict: verdictOf(evaluateAntiAbuseParity({ ...c.input, invalidBurst: [] })),
    })
    ablations.push({
      family: 'AntiAbuse',
      id: c.id,
      ablation: 'a:denial_burst_below_threshold',
      verdict: verdictOf(
        evaluateAntiAbuseParity({ ...c.input, invalidBurst: c.input.invalidBurst.slice(0, 14) }),
      ),
    })
  }

  // Every un-ablated transcript is a confirmed TP (otherwise the ablation proves nothing).
  for (const b of baselines)
    assert.equal(
      b.verdict.confirmed,
      true,
      `${b.id}: baseline must confirm (${b.verdict.rejectedBy})`,
    )
  const families = new Set(ablations.map(a => a.family))
  for (const fam of ['K1', 'K2a', 'K3', 'K3-wired', 'K4', 'AntiAbuse'])
    assert.ok(families.has(fam), `ablation coverage for ${fam}`)
  for (const kind of ['a:', 'b:', 'c:'])
    assert.ok(
      ablations.some(a => a.ablation.startsWith(kind)),
      `ablation class ${kind}`,
    )
  assert.ok(ablations.length >= 60, `expected >= 60 ablations, got ${ablations.length}`)

  const survivors = ablations
    .filter(a => a.verdict.confirmed)
    .map(a => `${a.family}/${a.id}/${a.ablation}`)
  assert.deepEqual(
    survivors,
    [],
    'HARD FAIL: an ablated transcript still confirms (premise / canary is decorative)',
  )
  for (const a of ablations)
    assert.ok(a.verdict.rejectedBy, `${a.family}/${a.id}/${a.ablation}: rejection carries a code`)
  // Consent is caught by the consent guard itself, not by an incidental structural break.
  for (const a of ablations.filter(x => x.ablation === 'c:add_victim_consent'))
    assert.equal(a.verdict.rejectedBy, 'victim_consent_present', a.id)
  for (const a of ablations.filter(x => x.ablation === 'c:post_burst_valid_control'))
    assert.equal(a.verdict.rejectedBy, 'anti_abuse_missing_valid_control', a.id)
})

test('gate 4b: the direct oracle entry points agree with the kernel facade on every ablation baseline', () => {
  for (const c of k2aCases()) {
    const graph = buildEvidenceFactGraph({ exchanges: c.exchanges, mintedCanaries: c.mints })
    assert.deepEqual(verdictOf(evaluateFieldScopeRls({ graph, claim: c.claim })), evalK2a(c), c.id)
  }
  for (const c of k4Cases()) {
    const graph = buildEvidenceFactGraph({ exchanges: c.exchanges, mintedCanaries: c.mints })
    assert.deepEqual(
      verdictOf(evaluateIdentityBindingOracle({ graph, claim: c.claim })),
      evalK4(c),
      c.id,
    )
  }
  for (const perm of PERMS)
    for (const ablation of [null, ...ABLATIONS]) {
      const input = selfGrantCase(NATURAL, perm, ablation)
      assert.deepEqual(
        verdictOf(evaluateSelfRoleGrant(input)),
        verdictOf(kernel.evaluateSelfRoleGrant(input)),
        `${perm} ${ablation ?? 'unablated'}`,
      )
    }
})

test('@kernel C59 metamorphic: 20 opaque renamings x 4 structural permutations, 100% TP and 0.0% clean-twin FP', () => {
  const SEEDS = 20
  let tp = 0,
    tpTotal = 0,
    fp = 0,
    twinTotal = 0
  const failures: string[] = []
  // Natural-vocabulary anchor: each permutation is a real TP before any renaming.
  for (const perm of PERMS) {
    const v = evaluateSelfRoleGrant(selfGrantCase(NATURAL, perm, null))
    assert.equal(v.confirmed, true, `natural ${perm}: ${v.rejectedBy}`)
  }
  for (let seed = 1; seed <= SEEDS; seed += 1) {
    const vocab = opaqueVocab(0xc59_0000 + seed)
    for (const [k, perm] of PERMS.entries()) {
      const tpInput = selfGrantCase(vocab, perm, null)
      assert.deepEqual(
        residualNaturalTokens(tpInput),
        [],
        `seed ${seed} ${perm}: natural token survived renaming`,
      )
      const v = evaluateSelfRoleGrant(tpInput)
      tpTotal += 1
      if (v.confirmed) tp += 1
      else failures.push(`TP seed=${seed} ${perm}: ${v.rejectedBy}`)
      const ablation = ABLATIONS[(seed + k) % ABLATIONS.length]!
      const twin = evaluateSelfRoleGrant(selfGrantCase(vocab, perm, ablation))
      twinTotal += 1
      if (twin.confirmed) {
        fp += 1
        failures.push(`FP seed=${seed} ${perm} ${ablation}`)
      }
    }
  }
  assert.deepEqual(failures, [], failures.join('\n'))
  assert.equal(tpTotal, SEEDS * PERMS.length)
  assert.equal(tp / tpTotal, 1, 'TP rate must be 100%')
  assert.equal(fp / twinTotal, 0, 'clean-twin FP rate must be 0.0%')
})
