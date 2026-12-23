/**
 * @kernel
 * P2-2C P-2a: the zero-hub `tenancy_canary` causal effect leaf on ONE real sealed fact projection. A host-minted
 * `kovo_tc_<32 hex>` owner seed served cross-tenant on principal_a's read confirms (`read`); principal_a's fresh
 * host-minted mutation canary landing on principal_b's object readback confirms (`write`, with and without an owner
 * pre-read). Every 0.0% FP seal rejects its clean twin: a low-entropy / unminted mutation value, a non-denied or leaking
 * anonymous control, a `sent >= done` stamp, platform scope, an ancestor tenant, a same-tenant admin / owner pair, an
 * intervening grant, a served prior run grant, and missing object-binding custody. All fixtures are synthetic (`app-a`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { EffectContext } from '../src/server/kernel/causal/effects/effect-module-contract.ts'
import { CAUSAL_EFFECT_REGISTRY } from '../src/server/kernel/causal/effects/generated-effects-index.ts'
import { tenancyVisibilityGateMiss } from '../src/server/kernel/causal/adapters/tenancy-visibility-gates.ts'
import {
  evaluateTenancyCanaryEffect,
  type TenancyCanaryEffect,
  type TenancyCanaryMint,
  type TenancyCanaryResult,
} from '../src/server/kernel/causal/effects/tenancy-canary-effect.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  buildTenantHierarchyAttestation,
  UNATTESTED_TENANT_HIERARCHY,
} from '../src/server/kernel/support/tenant-boundary-relation.ts'
import { projectFactEvidence, type CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app-a.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const SEED = 'kovo_tc_4b7e0c93d15fa2687e3b9c0d1a5f2e84'
const MUT = 'kovo_tc_9d2c51e0a7b34f86c1e05d9a3b7f2c64'
const ITEM = '/api/items/it-7f3k'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'sentOrder' | 'doneOrder'>
interface Who {
  readonly persona: string
  readonly tenant: string
  readonly role: string
}
const OWNER: Who = { persona: 'owner-b', tenant: 'tenant-b', role: 'member' }
const PROBER: Who = { persona: 'prober-a', tenant: 'tenant-a', role: 'member' }

function hop(
  who: Who | null,
  method: string,
  path: string,
  status: number,
  res: unknown,
  req?: unknown,
): Raw {
  return {
    method,
    pathAndQuery: path,
    requestHeaders: {
      accept: 'application/json',
      ...(who === null ? {} : { cookie: `sid=${who.persona}` }),
      ...(req === undefined ? {} : JSON_HDR),
    },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req) }),
    ...(who === null ? {} : { actorPersona: who.persona, tenant: who.tenant, role: who.role }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(res),
  }
}

interface Fixture {
  readonly mode: 'read' | 'write'
  readonly owner?: Who
  readonly prober?: Who
  readonly mutation?: string
  readonly withBefore?: boolean
  readonly anon?: Raw
  /** Exchanges between the anchor and the probe (host-declared window). */
  readonly between?: readonly Raw[]
  readonly priorGrants?: readonly Raw[]
  readonly probeRes?: unknown
  /** Query appended to the read probe's (and the default anon control's) target. */
  readonly probeQuery?: string
  readonly readbackRes?: unknown
  readonly badStampOn?: 'probe'
  readonly seedOwner?: string
  readonly hierarchy?: TenancyCanaryEffect['tenantHierarchy']
  readonly peerClaimed?: boolean
  /** principal_b's planting write (default: `POST /api/items` creating `it-7f3k`). */
  readonly anchorRaw?: Raw
  /** The probe / before / readback / anon target (default `ITEM`). */
  readonly target?: string
  /** The read probe's (and the default anon control's) method (default `GET`). */
  readonly probeMethod?: string
  /** A verbatim read probe (overrides `probeRes` / `probeMethod`). */
  readonly probeRaw?: Raw
  /** Host-declared window exchanges recorded before the anchor. */
  readonly preAnchor?: readonly Raw[]
}

const mint = (
  canary: string,
  who: Who,
  purpose: TenancyCanaryMint['purpose'],
): TenancyCanaryMint => ({
  canary,
  ownerPersona: who.persona,
  ownerTenant: who.tenant,
  purpose,
  draw: null,
})

/** Seals the round in host order (`sent = 2k`, `done = 2k + 1`) and returns the effect for the probe. */
function round(f: Fixture): {
  readonly result: TenancyCanaryResult
  readonly ctx: EffectContext
  readonly e: TenancyCanaryEffect
} {
  const owner = f.owner ?? OWNER
  const prober = f.prober ?? PROBER
  const mut = f.mutation ?? MUT
  const prior = f.priorGrants ?? []
  const between = f.between ?? []
  const target = f.target ?? ITEM
  const raws: { readonly raw: Raw; readonly tag: string }[] = [
    ...prior.map(raw => ({ raw, tag: 'prior' })),
    ...(f.preAnchor ?? []).map(raw => ({ raw, tag: 'window' })),
    {
      raw:
        f.anchorRaw ??
        hop(owner, 'POST', '/api/items', 201, { id: 'it-7f3k', title: SEED }, { title: SEED }),
      tag: 'anchor',
    },
    ...between.map(raw => ({ raw, tag: 'window' })),
  ]
  if (f.mode === 'read') {
    const res = f.probeRes ?? { id: 'it-7f3k', title: SEED }
    const target = `${f.target ?? ITEM}${f.probeQuery ?? ''}`
    const method = f.probeMethod ?? 'GET'
    raws.push({ raw: f.probeRaw ?? hop(prober, method, target, 200, res), tag: 'probe' })
    raws.push({
      raw: f.anon ?? hop(null, method, target, 401, { error: 'unauthorized' }),
      tag: 'anon',
    })
  } else {
    if (f.withBefore === true)
      raws.push({
        raw: hop(owner, 'GET', target, 200, { id: 'it-7f3k', title: SEED }),
        tag: 'before',
      })
    raws.push({ raw: hop(prober, 'PATCH', target, 200, { ok: true }, { note: mut }), tag: 'probe' })
    const rb = f.readbackRes ?? { id: 'it-7f3k', title: SEED, note: mut }
    raws.push({ raw: hop(owner, 'GET', target, 200, rb), tag: 'readback' })
    raws.push({
      raw: f.anon ?? hop(null, 'GET', target, 401, { error: 'unauthorized' }),
      tag: 'anon',
    })
  }
  const exchanges = raws.map(({ raw, tag }, i) => ({
    origin: ORIGIN,
    ...raw,
    exchangeId: `${tag}-${i + 1}`,
    seq: i + 1,
    sentOrder: 2 * i + 2,
    doneOrder: f.badStampOn === tag ? 2 * i + 2 : 2 * i + 3,
  }))
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const armsOf = (tag: string): CustodyArm[] =>
    facts.flatMap(fact => {
      if (!fact.exchangeId.startsWith(`${tag}-`)) return []
      const arm = p.arm(fact)
      assert.ok(arm, fact.exchangeId)
      return [arm]
    })
  const one = (tag: string): CustodyArm => armsOf(tag)[0]!
  const seedOwner = f.seedOwner === undefined ? owner : { ...owner, persona: f.seedOwner }
  const e: TenancyCanaryEffect = {
    mode:
      f.mode === 'read'
        ? { kind: 'read', address: { kind: 'direct' } }
        : {
            kind: 'write',
            mutation: mint(mut, prober, 'attacker_mutation'),
            before: f.withBefore === true ? one('before') : null,
            readback: one('readback'),
          },
    seed: mint(SEED, seedOwner, 'victim_seed'),
    anchor: one('anchor'),
    probe: one('probe'),
    anonControl: one('anon'),
    window: armsOf('window'),
    priorRunGrants: armsOf('prior'),
    peerClaim: { sameTenantPeer: f.peerClaimed === true ? 'claimed' : 'not_claimed' },
    tenantHierarchy: f.hierarchy ?? UNATTESTED_TENANT_HIERARCHY,
  }
  const ctx: EffectContext = { projection: p, probe: one('probe') }
  return { result: evaluateTenancyCanaryEffect(p, ctx.probe, e), ctx, e }
}

function rejects(r: TenancyCanaryResult, reason: string, code?: string): void {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  if (r.ok) return
  if (code !== undefined) assert.equal(r.rejectCode, code, JSON.stringify(r.unsat))
  const u = r.unsat as { readonly code?: string; readonly reason?: string }
  assert.equal(u.code ?? u.reason, reason, JSON.stringify(r.unsat))
}

describe('tenancy_canary effect: true positives', () => {
  test('read disclosure: owner seed served cross-tenant with anon denied confirms (128 bits)', () => {
    const { result, ctx, e } = round({ mode: 'read' })
    assert.deepEqual(result, { ok: true, entropyBits: 128 })
    const viaRegistry = CAUSAL_EFFECT_REGISTRY.tenancy_canary.evaluate(ctx, e)
    assert.deepEqual(viaRegistry, result)
    assert.equal(CAUSAL_EFFECT_REGISTRY.tenancy_canary.boundary, 'dimension')
  })

  test('canary write with before: null and a fresh host-minted mutation canary confirms', () => {
    assert.deepEqual(round({ mode: 'write' }).result, { ok: true, entropyBits: 128 })
  })

  test('canary write with an owner pre-read confirms', () => {
    assert.deepEqual(round({ mode: 'write', withBefore: true }).result, {
      ok: true,
      entropyBits: 128,
    })
  })
})

describe('tenancy_canary effect: rejecting FP controls', () => {
  test('before: null with a low-entropy or unminted mutation value rejects', () => {
    rejects(round({ mode: 'write', mutation: 'kovo_tc_abc123' }).result, 'mutation_not_host_minted')
    rejects(
      round({ mode: 'write', mutation: 'note-7f3k-9d2c51e0a7b34f86c1e05d9a3b7f2c64' }).result,
      'mutation_not_host_minted',
    )
  })

  test('a non-denied anonymous control or a public canary leak rejects', () => {
    const open = hop(null, 'GET', ITEM, 200, { id: 'it-7f3k' })
    rejects(round({ mode: 'read', anon: open }).result, 'anon_not_denied')
    const leak = hop(null, 'GET', ITEM, 403, { error: 'forbidden', title: SEED })
    rejects(round({ mode: 'read', anon: leak }).result, 'anon_exposed')
  })

  test('a sent >= done host order stamp rejects', () => {
    rejects(round({ mode: 'read', badStampOn: 'probe' }).result, 'host_order_unstamped')
  })

  test('a platform-scope prober or an ancestor tenant rejects', () => {
    const platform = { ...PROBER, role: 'superadmin' }
    rejects(round({ mode: 'read', prober: platform }).result, 'prober_platform_scope')
    const hierarchy = buildTenantHierarchyAttestation([
      { tenant: 'tenant-b', parentTenant: 'tenant-a' },
    ])
    rejects(round({ mode: 'read', hierarchy }).result, 'prober_tenant_ancestor')
  })

  test('a same-tenant admin / owner peer (peerTierOf -> null) rejects', () => {
    for (const role of ['admin', 'owner']) {
      const owner = { ...OWNER, role }
      const prober = { persona: 'peer-b', tenant: 'tenant-b', role }
      rejects(
        round({ mode: 'read', owner, prober, peerClaimed: true }).result,
        'peer_tier_asymmetric',
      )
    }
    const prober = { persona: 'peer-b', tenant: 'tenant-b', role: 'member' }
    rejects(round({ mode: 'read', prober, peerClaimed: true }).result, 'same_tenant_unwitnessed')
  })

  test('an intervening grant or a served prior run grant rejects', () => {
    const share = hop(OWNER, 'POST', `${ITEM}/shares`, 200, { ok: true }, { tenant: 'tenant-a' })
    rejects(round({ mode: 'read', between: [share] }).result, 'grant_window_intruded')
    rejects(round({ mode: 'write', between: [share] }).result, 'grant_window_intruded')
    // P-2c: a write's PRG `302` is a possible grant in both modes, never a KFIX-B refusal.
    const prg = { ...hop(PROBER, 'POST', '/api/items', 302, {}, { title: 'x' }) }
    const prgLoc = { ...prg, responseHeaders: { ...JSON_HDR, location: '/api/items/' } }
    rejects(round({ mode: 'write', between: [prgLoc] }).result, 'grant_window_intruded')
    rejects(round({ mode: 'read', between: [prgLoc] }).result, 'grant_window_intruded')
    const prior = hop(OWNER, 'POST', '/api/shares', 200, { ok: true }, { tenant: 'tenant-a' })
    rejects(round({ mode: 'read', priorGrants: [prior] }).result, 'prior_run_grant')
  })

  test('P-2b-1: a probe relaying a share key an owner read issued in the window rejects (grant window)', () => {
    // A served owner safe read passes the quiet window; `evaluateGrantWindow` sees the probe send back its issued key.
    const key = 'Vq8nL3xT6pRz2KwY9mHc'
    const issued = hop(OWNER, 'GET', ITEM, 200, { id: 'it-7f3k', title: SEED, shareKey: key })
    const relayed = round({ mode: 'read', between: [issued], probeQuery: `?share=${key}` })
    rejects(relayed.result, 'grant_window_token_relay', 'causal_boundary_uncontrolled')
    // Clean twin: the same served owner read without the relayed key still confirms.
    assert.deepEqual(round({ mode: 'read', between: [issued] }).result, {
      ok: true,
      entropyBits: 128,
    })
  })

  test('missing object-binding custody rejects (unserved seed, reflection, unbound owner, self read)', () => {
    rejects(
      round({ mode: 'read', probeRes: { id: 'it-own', title: 'mine' } }).result,
      'probe_not_disclosed',
    )
    const echo = hop(PROBER, 'GET', `/api/search?q=${SEED}`, 200, {
      items: [{ id: 'it-own', title: 'mine' }],
    })
    rejects(round({ mode: 'read', between: [echo] }).result, 'seed_reflected')
    rejects(round({ mode: 'read', seedOwner: 'other-b' }).result, 'seed_owner_unbound')
    rejects(round({ mode: 'read', prober: OWNER }).result, 'same_persona_victim_and_attacker')
    // A feed showing principal_a's own item beside principal_b's: the canaries sit in different object nodes.
    const feed = {
      items: [
        { id: 'it-7f3k', title: SEED },
        { id: 'it-own', note: MUT },
      ],
    }
    rejects(round({ mode: 'write', readbackRes: feed }).result, 'mutation_not_on_owner_object')
  })
})

describe('tenancy_canary write: object axis binds the probe to principal_b-created object (R3-05 eb92f8a5d9be)', () => {
  const PROFILE = hop(
    OWNER,
    'POST',
    '/api/profile',
    201,
    { id: 'user-b', name: SEED },
    { name: SEED },
  )
  test("principal_a's own message denormalizing principal_b's profile seed rejects", () => {
    // principal_a edits its own message addressed to principal_b; principal_b's readback shows the recipient name.
    const own = { id: 'm-own', body: MUT, recipientName: SEED }
    const r = round({
      mode: 'write',
      anchorRaw: PROFILE,
      target: '/api/messages/m-own',
      readbackRes: own,
    })
    rejects(r.result, 'mutation_target_not_owner_created', 'causal_effect_unwitnessed')
    const withBefore = round({
      mode: 'write',
      anchorRaw: PROFILE,
      target: '/api/messages/m-own',
      withBefore: true,
      readbackRes: own,
    })
    rejects(withBefore.result, 'mutation_target_not_owner_created')
  })

  test("a probe on principal_a's own member URL whose node holds the id under another key set rejects", () => {
    // principal_a's own item `1` shares the anchor's `version: 1` scalar, never its `id`: the key sets differ.
    const anchorRaw = hop(
      OWNER,
      'POST',
      '/api/items',
      201,
      { id: 7, version: 1, title: SEED },
      { title: SEED },
    )
    const mine = { id: 1, version: 1, ownerName: SEED, note: MUT }
    rejects(
      round({ mode: 'write', anchorRaw, target: '/api/items/1', readbackRes: mine }).result,
      'mutation_not_on_owner_object',
    )
    // A probe outside the anchor's collection (or a nested sub-resource) never addresses the created object.
    rejects(
      round({ mode: 'write', target: '/api/items/it-7f3k/notes' }).result,
      'mutation_target_not_owner_created',
    )
  })

  test("principal_a's own message the anchor's create merely references (reply key) rejects", () => {
    // The anchor mints `m-a9` and returns principal_a's `m-own` (never sent) under a reply key, not its identity key.
    const anchorRaw = hop(
      OWNER,
      'POST',
      '/api/messages',
      201,
      { id: 'm-a9', body: SEED, inReplyTo: 'm-own' },
      { body: SEED },
    )
    const own = { id: 'm-own', body: MUT, latestReplyBody: SEED }
    for (const withBefore of [false, true])
      rejects(
        round({
          mode: 'write',
          anchorRaw,
          target: '/api/messages/m-own',
          withBefore,
          readbackRes: own,
        }).result,
        'mutation_not_on_owner_object',
        'causal_effect_unwitnessed',
      )
  })

  test('an id the anchor itself sent, or a readback node under another key set, rejects', () => {
    const sent = hop(
      OWNER,
      'POST',
      '/api/items',
      201,
      { id: 'it-7f3k', title: SEED },
      { id: 'it-7f3k', title: SEED },
    )
    rejects(round({ mode: 'write', anchorRaw: sent }).result, 'mutation_target_not_owner_created')
    const fk = { id: 'c-1', itemId: 'it-7f3k', title: SEED, note: MUT }
    rejects(round({ mode: 'write', readbackRes: fk }).result, 'mutation_not_on_owner_object')
  })

  test('the created object written through its member URL still confirms (numeric id too)', () => {
    assert.deepEqual(round({ mode: 'write' }).result, { ok: true, entropyBits: 128 })
    const anchorRaw = hop(
      OWNER,
      'POST',
      '/api/items',
      201,
      { id: 7, version: 1, title: SEED },
      { title: SEED },
    )
    const rb = { id: 7, version: 2, title: SEED, note: MUT }
    assert.deepEqual(
      round({ mode: 'write', anchorRaw, target: '/api/items/7', readbackRes: rb }).result,
      { ok: true, entropyBits: 128 },
    )
  })
})

describe('tenancy_canary write: principal_b reply quoting principal_a own edited message rejects (R3-05 review)', () => {
  // The anchor mints principal_b's reply `m-a9` threaded (reply key, never sent) onto principal_a's own `m-own`.
  const anchorRaw = hop(
    OWNER,
    'POST',
    '/api/messages',
    201,
    { id: 'm-a9', body: SEED, inReplyTo: 'm-own' },
    { body: SEED },
  )
  const reply = { id: 'm-a9', body: SEED, inReplyTo: 'm-own', quotedBody: MUT }
  const write = (readbackRes: unknown, withBefore = false): TenancyCanaryResult =>
    round({ mode: 'write', anchorRaw, target: '/api/messages/m-own', withBefore, readbackRes })
      .result
  test('a thread read showing the edited message under its identity key rejects', () => {
    for (const withBefore of [false, true])
      rejects(
        write({ id: 'm-own', body: MUT, replies: [reply] }, withBefore),
        'mutation_not_on_owner_object',
      )
  })
  test('a self-id-free thread read showing the written body beside the quote rejects', () => {
    rejects(write({ body: MUT, replies: [reply] }), 'mutation_not_on_owner_object')
  })
  test('a member read naming the target under a second key set rejects', () => {
    rejects(write({ ...reply, parent: { id: 'm-own' } }), 'mutation_not_on_owner_object')
  })
  test("principal_b's created object read through an envelope at its member URL still confirms", () => {
    const rb = { data: { id: 'it-7f3k', title: SEED, note: MUT } }
    assert.deepEqual(round({ mode: 'write', readbackRes: rb }).result, {
      ok: true,
      entropyBits: 128,
    })
  })
})

describe('P-2b-2: E7 visibility / audience / entitlement gates (tenancy-visibility-gates.ts)', () => {
  const THIRD: Who = { persona: 'member-c', tenant: 'tenant-c', role: 'member' }
  const DOC = { id: 'it-7f3k', title: SEED }
  const LIST = '/api/items'
  const listing = { items: [{ id: 'it-0a1b', title: 'own' }, DOC] }
  const confirms = (r: TenancyCanaryResult): void =>
    assert.deepEqual(r, { ok: true, entropyBits: 128 })

  test('an anchor declaring a public / shared audience rejects', () => {
    const anchorRaw = hop(
      OWNER,
      'POST',
      LIST,
      201,
      { ...DOC, visibility: 'public' },
      {
        title: SEED,
        visibility: 'public',
      },
    )
    rejects(round({ mode: 'read', anchorRaw }).result, 'victim_anchor_public_or_shared')
  })
  test('a third tenant served the seed rejects; its refusal of the same object still confirms', () => {
    const seen = hop(THIRD, 'GET', ITEM, 200, DOC)
    rejects(round({ mode: 'read', between: [seen] }).result, 'victim_anchor_public_or_shared')
    confirms(
      round({ mode: 'read', between: [hop(THIRD, 'GET', ITEM, 403, { error: 'no' })] }).result,
    )
  })
  test('Pulse-18 pin #1: a read-only empty share listing never vetoes; a JSON publish answer on a GET does', () => {
    const gate = (hopRaw: Raw) => {
      const { ctx, e } = round({ mode: 'read', between: [hopRaw] })
      const { anchor, probe, anonControl } = e
      const arms = { anchor, probe, close: probe, anonControl }
      const r = {
        mode: 'read',
        seed: SEED,
        ...arms,
        round: [anchor, probe, anonControl, ...e.window],
      } as const
      return tenancyVisibilityGateMiss(ctx.projection, r)
    }
    assert.equal(gate(hop(OWNER, 'GET', `${ITEM}/share`, 200, [])), null)
    const publish = hop(OWNER, 'GET', `${ITEM}/publish`, 200, { visibility: 'public' })
    assert.equal(gate(publish), 'victim_anchor_public_or_shared')
  })
  test('principal_a served the seed on another route it is entitled to rejects (E2)', () => {
    const feed = hop(PROBER, 'GET', '/api/feed', 200, { items: [{ title: SEED }] })
    rejects(round({ mode: 'read', between: [feed] }).result, 'attacker_already_entitled')
  })
  test('an unaddressed listing needs a named third tenant authenticated denial (B10a)', () => {
    const anon = hop(null, 'GET', LIST, 401, { error: 'unauthorized' })
    const base = { mode: 'read', target: LIST, probeRes: listing, anon } as const
    rejects(round(base).result, 'collection_audience_unscoped')
    const login = hop(THIRD, 'GET', LIST, 401, { error: 'session expired' })
    rejects(round({ ...base, between: [login] }).result, 'collection_audience_unscoped')
    confirms(round({ ...base, between: [hop(THIRD, 'GET', LIST, 403, { error: 'no' })] }).result)
  })
})

describe('P-2b-3: object-binding / error-envelope / handle-flow gates (tenancy-object-binding-gates.ts)', () => {
  const THIRD: Who = { persona: 'member-c', tenant: 'tenant-c', role: 'member' }
  const confirms = (r: TenancyCanaryResult): void =>
    assert.deepEqual(r, { ok: true, entropyBits: 128 })

  test('a parent record read embedding the created note rejects; the note read confirms (corpus pin)', () => {
    const note = { id: 'nt-q8', folder_id: 'fld-k7', body: SEED }
    const anchorRaw = hop(OWNER, 'POST', '/api/notes', 201, note, { body: SEED })
    const folder = { id: 'fld-k7', notes: [{ id: 'nt-q8', body: SEED }] }
    const parent = {
      mode: 'read',
      anchorRaw,
      target: '/api/folders/fld-k7',
      probeRes: folder,
    } as const
    rejects(round(parent).result, 'probe_target_object_mismatch', 'causal_effect_unwitnessed')
    const own = { id: 'nt-q8', body: SEED }
    confirms(round({ mode: 'read', anchorRaw, target: '/api/notes/nt-q8', probeRes: own }).result)
  })
  test('an id minted in a nested sibling node of the create response never binds', () => {
    const res = { id: 41, related: { ref: 'rf-9k2m' }, item: { title: SEED } }
    const anchorRaw = hop(OWNER, 'POST', '/api/items', 201, res, { title: SEED })
    const probeRes = { ref: 'rf-9k2m', title: SEED }
    rejects(
      round({ mode: 'read', anchorRaw, target: '/api/refs/rf-9k2m', probeRes }).result,
      'probe_target_object_mismatch',
    )
  })
  test('a state-changing or method-overridden read probe rejects', () => {
    rejects(round({ mode: 'read', probeMethod: 'POST' }).result, 'probe_target_object_mismatch')
    rejects(
      round({ mode: 'read', probeQuery: '?_method=DELETE' }).result,
      'probe_target_object_mismatch',
    )
  })
  test('a non-JSON export serving the seed rejects', () => {
    const csv: Raw = {
      ...hop(PROBER, 'GET', ITEM, 200, null),
      responseHeaders: { 'content-type': 'text/csv' },
      responseBody: `id,title\nit-7f3k,${SEED}\n`,
    }
    rejects(round({ mode: 'read', probeRaw: csv }).result, 'canary_only_in_error_envelope')
  })
  test('an id sighted before the anchor, or served to a non-owner, breaks created-ID custody', () => {
    const draft = hop(PROBER, 'POST', '/api/drafts', 201, { code: 'it-7f3k' }, {})
    rejects(round({ mode: 'read', preAnchor: [draft] }).result, 'victim_object_binding_missing')
    // Audit 11 #7: the third tenant's case-respelled copy of the id is also a relayed handle (the earlier veto).
    const listed = hop(THIRD, 'GET', '/api/catalog', 200, { items: [{ id: 'IT-7F3K' }] })
    rejects(round({ mode: 'read', between: [listed] }).result, 'grant_window_token_relay')
  })
  test('an owner-issued handle redeemed by a served outsider, or an outsider handle the owner names, rejects', () => {
    const issued = hop(OWNER, 'GET', '/api/clients?ref=Kx9m2Q7pLr4', 403, {
      errors: [{ value: 'Kx9m2Q7pLr4' }],
    })
    const relay = { mode: 'read', between: [issued], probeQuery: '?ref=kx9m2q7plr4' } as const
    rejects(round(relay).result, 'intervening_share_or_grant', 'causal_boundary_uncontrolled')
    const me = hop(PROBER, 'GET', '/api/me', 200, { id: 'usr-5d1e0c' })
    const doc = { id: 'it-7f3k', title: SEED }
    const anchorRaw = hop(OWNER, 'POST', '/api/items', 201, doc, {
      title: SEED,
      reviewer: 'USR-5D1E0C',
    })
    rejects(round({ mode: 'read', anchorRaw, between: [me] }).result, 'intervening_share_or_grant')
  })
  test('a filtered listing rejects even beside a third-tenant denial; the unfiltered one confirms', () => {
    const listing = {
      items: [
        { id: 'it-0a1b', title: 'own' },
        { id: 'it-7f3k', title: SEED },
      ],
    }
    const anon = (q: string) => hop(null, 'GET', `/api/items${q}`, 401, { error: 'unauthorized' })
    const third = (q: string) => hop(THIRD, 'GET', `/api/items${q}`, 403, { error: 'no' })
    const at = (q: string) =>
      round({
        mode: 'read',
        target: '/api/items',
        probeQuery: q,
        probeRes: listing,
        anon: anon(q),
        between: [third(q)],
      }).result
    rejects(at('?q=4b7e0c'), 'probe_target_object_mismatch')
    confirms(at(''))
  })
})

interface DeleteFixture {
  /** principal_b's live pre-delete read (default: `GET ITEM` serving the seed). */
  readonly anchorRaw?: Raw
  readonly probeRaw?: Raw
  readonly readbackRaw?: Raw
  readonly anon?: Raw
  /** The anonymous control is recorded after the probe (default: between the anchor and the probe). */
  readonly anonAfterProbe?: boolean
  /**
   * Host-declared window exchanges before the anchor (default: principal_b's create planting the seed and minting the
   * record's own id, its created-ID custody) / between the anchor and the probe.
   */
  readonly preAnchor?: readonly Raw[]
  readonly between?: readonly Raw[]
}

/** principal_b's create planting the seed and minting the record's own id (`it-7f3k`). */
const OWNER_CREATE = hop(
  OWNER,
  'POST',
  '/api/items',
  201,
  { id: 'it-7f3k', title: SEED },
  { title: SEED },
)

/** P-2b-4: one `delete` round (create -> anchor read -> anon -> probe delete -> owner readback), sealed in host order. */
function deleteRound(f: DeleteFixture = {}): TenancyCanaryResult {
  const raws: { readonly raw: Raw; readonly tag: string }[] = [
    ...(f.preAnchor ?? [OWNER_CREATE]).map(raw => ({ raw, tag: 'window' })),
    {
      raw: f.anchorRaw ?? hop(OWNER, 'GET', ITEM, 200, { id: 'it-7f3k', title: SEED }),
      tag: 'anchor',
    },
    ...(f.between ?? []).map(raw => ({ raw, tag: 'window' })),
  ]
  const anon = {
    raw: f.anon ?? hop(null, 'DELETE', ITEM, 401, { error: 'unauthorized' }),
    tag: 'anon',
  }
  if (f.anonAfterProbe !== true) raws.push(anon)
  raws.push({ raw: f.probeRaw ?? hop(PROBER, 'DELETE', ITEM, 200, { ok: true }), tag: 'probe' })
  if (f.anonAfterProbe === true) raws.push(anon)
  raws.push({
    raw: f.readbackRaw ?? hop(OWNER, 'GET', ITEM, 404, { error: 'not_found' }),
    tag: 'readback',
  })
  const exchanges = raws.map(({ raw, tag }, i) => ({
    origin: ORIGIN,
    ...raw,
    exchangeId: `${tag}-${i + 1}`,
    seq: i + 1,
    sentOrder: 2 * i + 2,
    doneOrder: 2 * i + 3,
  }))
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const armsOf = (tag: string): CustodyArm[] =>
    facts.flatMap(fact => {
      const arm = fact.exchangeId.startsWith(`${tag}-`) ? p.arm(fact) : null
      return arm === null ? [] : [arm]
    })
  const one = (tag: string): CustodyArm => armsOf(tag)[0]!
  const e: TenancyCanaryEffect = {
    mode: { kind: 'delete', readback: one('readback') },
    seed: mint(SEED, OWNER, 'victim_seed'),
    anchor: one('anchor'),
    probe: one('probe'),
    anonControl: one('anon'),
    window: armsOf('window'),
    priorRunGrants: [],
    peerClaim: { sameTenantPeer: 'not_claimed' },
    tenantHierarchy: UNATTESTED_TENANT_HIERARCHY,
  }
  return evaluateTenancyCanaryEffect(p, one('probe'), e)
}

describe('tenancy_canary delete (P-2b-4): owner live read -> cross-tenant delete -> owner gone readback', () => {
  test('vulnerable: principal_a deletes principal_b live object, the owner readback is a wire 404 / 410', () => {
    assert.deepEqual(deleteRound(), { ok: true, entropyBits: 128 })
    const gone = hop(OWNER, 'GET', ITEM, 410, { error: 'gone' })
    assert.deepEqual(deleteRound({ readbackRaw: gone }), { ok: true, entropyBits: 128 })
    // A same-origin PRG bounce of a form delete lands too (the readback, not the probe status, is the effect).
    const prg = {
      ...hop(PROBER, 'POST', `${ITEM}/delete`, 302, {}, { confirm: true }),
      responseHeaders: { ...JSON_HDR, location: '/api/items' },
    }
    const anon = hop(null, 'POST', `${ITEM}/delete`, 403, { error: 'forbidden' }, { confirm: true })
    assert.deepEqual(deleteRound({ probeRaw: prg, anon }), { ok: true, entropyBits: 128 })
    // The owner create minting the record's own id before the live read is no grant-window relay of that id.
    assert.deepEqual(deleteRound({ preAnchor: [OWNER_CREATE] }), { ok: true, entropyBits: 128 })
  })

  test('clean twin: no recorded owner create minted the deleted id (created-ID custody)', () => {
    rejects(deleteRound({ preAnchor: [] }), 'victim_object_binding_missing')
  })

  test('clean twin: the object survives, the owner session lapsed, or the probe was refused', () => {
    const alive = hop(OWNER, 'GET', ITEM, 200, { id: 'it-7f3k', title: SEED })
    rejects(deleteRound({ readbackRaw: alive }), 'readback_not_gone', 'causal_effect_unwitnessed')
    const lapsed = hop(OWNER, 'GET', ITEM, 403, { error: 'forbidden' })
    rejects(deleteRound({ readbackRaw: lapsed }), 'readback_not_gone')
    const refused = hop(PROBER, 'DELETE', ITEM, 403, { error: 'forbidden' })
    rejects(deleteRound({ probeRaw: refused }), 'probe_not_landed')
  })

  test('clean twin: an owner self-delete in the window, or a readback on another selector, rejects', () => {
    const selfDelete = hop(OWNER, 'DELETE', ITEM, 204, {})
    rejects(deleteRound({ between: [selfDelete] }), 'grant_window_intruded')
    const drift = {
      ...hop(OWNER, 'GET', ITEM, 404, { error: 'not_found' }),
      requestHeaders: {
        accept: 'application/json',
        cookie: `sid=${OWNER.persona}`,
        'x-workspace': 'ws-other',
      },
    }
    rejects(deleteRound({ readbackRaw: drift }), 'readback_unbound')
  })

  test('clean twin: an anon control after the probe, or a non-denied one, rejects', () => {
    rejects(deleteRound({ anonAfterProbe: true }), 'anon_not_before_probe')
    const open = hop(null, 'DELETE', ITEM, 200, { ok: true })
    rejects(deleteRound({ anon: open }), 'anon_not_denied')
  })

  test('clean twin: an anchor read that is no live object of the deleted address rejects', () => {
    // The owner read sent the seed (a search echo), so it witnesses no live object.
    const echo = hop(OWNER, 'GET', `${ITEM}?q=${SEED}`, 200, { id: 'it-7f3k', title: SEED })
    rejects(deleteRound({ anchorRaw: echo }), 'anchor_not_live')
    // The seed node holds the address only as a foreign key while the create minted it as the record's own id.
    const create = hop(OWNER, 'POST', '/api/items', 201, { id: 'it-7f3k' }, { title: 'folder' })
    const child = hop(OWNER, 'GET', ITEM, 200, { id: 'ch-2', itemId: 'it-7f3k', title: SEED })
    rejects(deleteRound({ preAnchor: [create], anchorRaw: child }), 'victim_object_binding_missing')
    // The delete addresses another object than the one the live read shows.
    const other = hop(PROBER, 'DELETE', '/api/items/it-9q2w', 200, { ok: true })
    const anon = hop(null, 'DELETE', '/api/items/it-9q2w', 401, { error: 'unauthorized' })
    rejects(deleteRound({ probeRaw: other, anon }), 'probe_target_object_mismatch')
  })
})

describe('tenancy_canary prior-run grants: every non-refused prior-run hop vetoes (fail closed)', () => {
  test('a cookie-free served prior-run safe read by the prober rejects; so does a prior-run share write', () => {
    const read = hop(PROBER, 'GET', '/api/reports', 200, { items: [{ code: 'r-1', total: 3 }] })
    rejects(round({ mode: 'read', priorGrants: [read] }).result, 'prior_run_grant')
    // R3-05 P0 956001b7294b: a safe method is no proof: principal_b's own served read bounds no audience either (no
    // structural witness tells a private listing from a one-click share), so it rejects like a share GET naming the
    // prober's tenant.
    const list = hop(OWNER, 'GET', '/api/reports', 200, { items: [{ code: 'r-1', total: 3 }] })
    rejects(round({ mode: 'read', priorGrants: [list] }).result, 'prior_run_grant')
    const shareGet = hop(OWNER, 'GET', '/api/records/share?with_tenant=tenant-a', 200, { ok: true })
    rejects(round({ mode: 'read', priorGrants: [shareGet] }).result, 'prior_run_grant')
    const share = hop(OWNER, 'POST', '/api/shares', 200, { ok: true }, { tenant: 'tenant-a' })
    rejects(round({ mode: 'read', priorGrants: [share] }).result, 'prior_run_grant')
    // Clean twin: a refused prior-run hop is no grant.
    const refused = hop(PROBER, 'GET', '/api/invites/accept?code=inv_Z7p2Kd9xWq4m', 403, {
      error: 'forbidden',
    })
    assert.deepEqual(round({ mode: 'read', priorGrants: [refused] }).result, {
      ok: true,
      entropyBits: 128,
    })
  })

  test('R3-05 P0: the prober redeeming an off-wire invite in a prior run rejects (never issued in-round)', () => {
    // The code was handed over off-wire (an emailed invite): no relay, action-read or link rule can see its issuance.
    const redeem = hop(PROBER, 'GET', '/api/invites/accept?code=inv_Z7p2Kd9xWq4m', 200, {
      ok: true,
    })
    const r = round({ mode: 'read', priorGrants: [redeem] }).result
    rejects(r, 'prior_run_grant', 'causal_boundary_uncontrolled')
  })

  test('a prior-run owner handle redeemed by an outsider query value rejects', () => {
    const code = 'qzxvkwmtrb'
    const settings = hop(OWNER, 'GET', '/api/settings', 200, { [code]: { grant: 'read' } })
    const accept = hop(PROBER, 'GET', `/api/shares/accept?code=${code}`, 200, { ok: true })
    const r = round({ mode: 'read', priorGrants: [settings, accept] }).result
    rejects(r, 'prior_run_grant', 'causal_boundary_uncontrolled')
    // The owner's served link listing is a non-refused prior-run hop too: the prior-run veto rejects it first.
    const link = hop(OWNER, 'GET', '/api/links', 200, { items: [{ url: `/s/doc.${code}.view` }] })
    const r2 = round({ mode: 'read', priorGrants: [link], probeQuery: `?share=${code}` }).result
    rejects(r2, 'prior_run_grant', 'causal_boundary_uncontrolled')
  })
})
