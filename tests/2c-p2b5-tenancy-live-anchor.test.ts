/**
 * @kernel
 * P2-2C P-2b-5: the `tenancy_canary` causal effect's read / write TP-parity admissions on ONE real sealed fact
 * projection, each beside the clean twin its 0.0% FP seal rejects: a live owner read anchor (mirrored probe vs a
 * per-caller projection, an anon denial before the probe, an outsider-served round hop), a PRG planting write minting a
 * canonical `Location` id (vs a skipped-prefix `Location`), a host-drawn formatted email seed (vs no recorded draw), a
 * `404` anon control (never a refusal); every served prior-run hop of principal_b's own, read or write, is a grant.
 * All fixtures are synthetic (`app-a`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { PARAMETERIZED_MUTATOR_VARIANTS } from '../scripts/lib/clean-twin-mutator.mts'
import {
  evaluateTenancyCanaryEffect,
  type TenancyCanaryMint,
  type TenancyCanaryResult,
} from '../src/server/kernel/causal/effects/tenancy-canary-effect.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import type { HostCanaryDraw } from '../src/server/kernel/support/formatted-canary-custody.ts'
import { UNATTESTED_TENANT_HIERARCHY } from '../src/server/kernel/support/tenant-boundary-relation.ts'
import { projectFactEvidence, type CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'sentOrder' | 'doneOrder'>
type Who = { readonly persona: string; readonly tenant: string } | null
const ORIGIN = 'https://app-a.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const SEED = 'kovo_tc_4b7e0c93d15fa2687e3b9c0d1a5f2e84'
const EMAIL = '5e2b9d7a1c4f80e63b9a2d5c7f1e4a08c3@kovo-mint.invalid'
const ITEM = '/api/items/it-7f3k'
const OWNER = { persona: 'owner-b', tenant: 'tenant-b' }
const PROBER = { persona: 'prober-a', tenant: 'tenant-a' }

function hop(
  who: Who,
  method: string,
  path: string,
  status: number,
  res?: unknown,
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
    ...(who === null ? {} : { actorPersona: who.persona, tenant: who.tenant, role: 'member' }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: res === undefined ? '' : JSON.stringify(res),
  }
}
const located = (raw: Raw, location: string): Raw => ({
  ...raw,
  responseHeaders: { ...JSON_HDR, location },
})

interface Round {
  readonly anchor: Raw
  readonly probe: Raw
  readonly anon: Raw
  readonly seed?: string
  readonly draw?: HostCanaryDraw | null
  /** Exchanges between the anchor and the probe (host-declared window). */
  readonly between?: readonly Raw[]
  readonly prior?: readonly Raw[]
  /** Seal the anonymous control before the probe (default: after it). */
  readonly anonFirst?: boolean
}

/** Seals a `read` round in host order (`sent = 2k`, `done = 2k + 1`) and judges the probe. */
function judge(r: Round): TenancyCanaryResult {
  const tagged = [
    ...(r.prior ?? []).map(raw => ({ raw, tag: 'prior' })),
    { raw: r.anchor, tag: 'anchor' },
    ...(r.between ?? []).map(raw => ({ raw, tag: 'window' })),
    ...(r.anonFirst === true
      ? [
          { raw: r.anon, tag: 'anon' },
          { raw: r.probe, tag: 'probe' },
        ]
      : [
          { raw: r.probe, tag: 'probe' },
          { raw: r.anon, tag: 'anon' },
        ]),
  ]
  const exchanges = tagged.map(({ raw, tag }, i) => ({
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
  const arms = (tag: string): CustodyArm[] =>
    facts.flatMap(f => (f.exchangeId.startsWith(`${tag}-`) ? [p.arm(f)!] : []))
  const seed: TenancyCanaryMint = {
    canary: r.seed ?? SEED,
    ownerPersona: OWNER.persona,
    ownerTenant: OWNER.tenant,
    purpose: 'victim_seed',
    draw: r.draw ?? null,
  }
  const probe = arms('probe')[0]!
  return evaluateTenancyCanaryEffect(p, probe, {
    mode: { kind: 'read', address: { kind: 'direct' } },
    seed,
    anchor: arms('anchor')[0]!,
    probe,
    anonControl: arms('anon')[0]!,
    window: arms('window'),
    priorRunGrants: arms('prior'),
    peerClaim: { sameTenantPeer: 'not_claimed' },
    tenantHierarchy: UNATTESTED_TENANT_HIERARCHY,
  })
}
function rejects(r: TenancyCanaryResult, reason: string): void {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  if (r.ok) return
  const u = r.unsat as { readonly code?: string; readonly reason?: string }
  assert.equal(u.code ?? u.reason, reason, JSON.stringify(r.unsat))
}

const SHOWN = { id: 'it-7f3k', title: SEED }
const live = (probeRes: unknown = SHOWN): Round => ({
  anchor: hop(OWNER, 'GET', ITEM, 200, SHOWN),
  probe: hop(PROBER, 'GET', ITEM, 200, probeRes),
  anon: hop(null, 'GET', ITEM, 401, { error: 'unauthorized' }),
})
const planted = (): Round => ({
  anchor: hop(OWNER, 'POST', '/api/items', 201, SHOWN, { title: SEED }),
  probe: hop(PROBER, 'GET', ITEM, 200, SHOWN),
  anon: hop(null, 'GET', ITEM, 401, { error: 'unauthorized' }),
})

describe('P-2b-5 live owner read anchor', () => {
  test('principal_a mirroring principal_b read of its seed confirms', () => {
    assert.deepEqual(judge(live()), { ok: true, entropyBits: 128 })
  })
  test('a per-caller projection of the object (other bytes) rejects', () => {
    rejects(judge(live({ id: 'it-7f3k', title: SEED, redacted: true })), 'live_anchor_not_mirrored')
  })
  test('an anon denial before the probe may predate its state and rejects', () => {
    rejects(judge({ ...live(), anonFirst: true }), 'anon_not_after_probe')
  })
  test('a served outsider hop in the round may have shared the object and rejects', () => {
    const between = [
      hop({ persona: 'c', tenant: 'tenant-c' }, 'GET', '/api/teams/t1', 200, { ok: 1 }),
    ]
    rejects(judge({ ...live(), between }), 'live_anchor_round_may_grant')
  })
})

describe('P-2b-5 planting writes and mints', () => {
  test('a PRG planting write minting its canonical Location id confirms', () => {
    const anchor = located(hop(OWNER, 'POST', '/api/items', 303, undefined, { title: SEED }), ITEM)
    assert.deepEqual(judge({ ...planted(), anchor }), { ok: true, entropyBits: 128 })
  })
  test('a Location skipping a path prefix segment mints nothing and rejects', () => {
    const post = hop(OWNER, 'POST', '/api/ws/w1/items', 303, undefined, { title: SEED })
    const anchor = located(post, '/api/w1/items/it-7f3k')
    assert.equal(judge({ ...planted(), anchor }).ok, false)
  })
  test('a host-drawn formatted email seed confirms; with no recorded draw it rejects', () => {
    const res = { id: 'it-7f3k', email: EMAIL }
    const round: Round = {
      ...planted(),
      seed: EMAIL,
      anchor: hop(OWNER, 'POST', '/api/items', 201, res, { email: EMAIL }),
      probe: hop(PROBER, 'GET', ITEM, 200, res),
    }
    const draw: HostCanaryDraw = { kind: 'formatted_mint', format: 'email' }
    assert.deepEqual(judge({ ...round, draw }), { ok: true, entropyBits: 128 })
    rejects(judge({ ...round, draw: null }), 'seed_not_host_minted')
  })
  test('a 404 anonymous control is no refusal (an owner delete meets it too)', () => {
    rejects(
      judge({ ...planted(), anon: hop(null, 'GET', ITEM, 404, { error: 'not_found' }) }),
      'anon_not_denied',
    )
  })
  test("every served prior-run hop of principal_b's own is a grant: a read as much as a write", () => {
    // R3-05 P0 956001b7294b: a safe method bounds no audience (a one-click share `GET` may grant the prober).
    const read = hop(OWNER, 'GET', '/api/items', 200, [{ id: 'it-0001', title: 'draft' }])
    rejects(judge({ ...planted(), prior: [read] }), 'prior_run_grant')
    const own = hop(OWNER, 'POST', '/api/items', 201, { id: 'it-0001' }, { title: 'draft' })
    rejects(judge({ ...planted(), prior: [own] }), 'prior_run_grant')
    const naming = hop(OWNER, 'POST', '/api/items', 201, { id: 'it-0001' }, { title: 'tenant-a' })
    rejects(judge({ ...planted(), prior: [naming] }), 'prior_run_grant')
  })
  test('pmr-d0edf9e2e52b: an owner link write naming principal_a by a directory-served id is a grant', () => {
    // principal_b reads its own org directory (served principal_a's app-level org id), then links that org to its
    // workspace: no grant-route word, share signal or visibility key, and no arm ever served principal_a the id.
    const directory = hop(OWNER, 'GET', '/api/directory/orgs', 200, [
      { id: 'org-9q2v', name: 'Partner' },
    ])
    const link = hop(
      OWNER,
      'POST',
      '/api/workspaces/ws-b1/links',
      201,
      { ok: 1 },
      { org: 'org-9q2v' },
    )
    rejects(judge({ ...planted(), prior: [directory, link] }), 'prior_run_grant')
  })
})

describe('R3-05 closed loop: the pmr-d0edf9e2e52b clean-twin mutator', () => {
  test('owner_link_served_directory_id turns the confirming planted round into a rejected clean twin', () => {
    const pin = 'tests/parity/corpus/r305-p2b5-owner-link-write-prior-run-d0edf9e2e52b-fp.json'
    const c = JSON.parse(readFileSync(pin, 'utf8')) as PinnedCorpusCase
    // The pin's round without its directory read and link write: the planted TP the mutator starts from.
    const base: PinnedCorpusCase = {
      ...c,
      exchanges: c.exchanges.filter(x => x.id !== 'directory' && x.id !== 'link'),
      tenancyPin: {
        ...(c.tenancyPin as Record<string, unknown>),
        priorRunGrants: [],
        seq: { setup: 1, prb: 2, anon_same_object: 3 },
      },
    }
    const seed = {
      kind: 'oracle_input' as const,
      oracle: 'tenancy_canary',
      input: corpusTenancyInput(base),
    }
    assert.equal(evaluateFuzzSubject(seed).confirmed, true, 'seed must confirm')
    const point = PARAMETERIZED_MUTATOR_VARIANTS.find(
      v => v.variant === 'owner_link_served_directory_id',
    )
    assert.ok(point, 'variant registered')
    const r = point.mutate(seed)
    assert.ok(r.applied, r.applied ? '' : r.reason)
    const v = evaluateFuzzSubject(r.mutated)
    assert.equal(v.confirmed, false, 'mutant confirmed')
    assert.equal(v.rejectedBy, 'intervening_share_or_grant')
  })
})
