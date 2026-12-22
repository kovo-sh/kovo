/**
 * QA-7D42-A (c60-fdcd666e57), structural refusal leak 4: veto sites read served-ness in CREDIT polarity (`served`, a
 * sealed fold's `kind === 'ok'`), so a `2xx` serving a record beside a refusal member (the typed fold reads it `error`)
 * never tripped the veto. Veto sites now ask `sealedMayHaveLanded` (`MayHaveLanded`, fact-graph predicates):
 *  - `tookGrantEffect`: a safe-read grant verb served beside a refusal still declares the audience
 *    (`victim_anchor_public_or_shared`);
 *  - `attacker_already_entitled`: principal_a's own-tenant read served the seed beside a refusal (read AND write mode);
 *  - `servedOutsiders` (handle flow): a non-owner redeeming an owner-held handle beside a refusal;
 *  - `db-row-read-stage`: an outsider served the exact request beside a refusal (`db_row_diff_control_not_denied`), or
 *    the canary beside one after the probe (`db_row_diff_read_universal`).
 * Each pin sits beside its confirming twin (a wire `403` of the same exchange), so the veto is no blanket reject.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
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
import { UNATTESTED_TENANT_HIERARCHY } from '../src/server/kernel/support/tenant-boundary-relation.ts'
import {
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../src/server/kernel/support/typed-outcome.ts'
import {
  assertConfirmed,
  CANARY,
  deniedReplay,
  ex,
  PEER,
  PK,
  reasonOf,
  settle,
  snap,
  STRANGER,
  wire,
  type BracketScenario,
} from './helpers/dj-dbop-bracket.ts'

const ORIGIN = 'https://app-a.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const SEED = 'kovo_tc_4b7e0c93d15fa2687e3b9c0d1a5f2e84'
const MUT = 'kovo_tc_9d2c51e0a7b34f86c1e05d9a3b7f2c64'
const ITEM = '/api/items/it-7f3k'
/** The refusal member a served `2xx` carries beside its record (the typed fold reads it `error`). */
const REFUSAL = { code: 'FORBIDDEN', message: 'forbidden' }

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'sentOrder' | 'doneOrder'>
interface Who {
  readonly persona: string
  readonly tenant: string
}
const OWNER: Who = { persona: 'owner-b', tenant: 'tenant-b' }
const PROBER: Who = { persona: 'prober-a', tenant: 'tenant-a' }
const THIRD: Who = { persona: 'member-c', tenant: 'tenant-c' }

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
    ...(who === null ? {} : { actorPersona: who.persona, tenant: who.tenant, role: 'member' }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(res),
  }
}

/**
 * One sealed `tenancy_canary` round in host order: anchor, `before` (window), probe (+ readback), anon control, `after`
 * (window, after the probe: the P-2b-1 grant window never judges a post-probe hop, so only the E7 / P-2b-3 gates see it).
 */
function seal(
  mode: 'read' | 'write',
  after: readonly Raw[],
  between: readonly Raw[] = [],
): { readonly p: FactEvidenceProjection; readonly e: TenancyCanaryEffect } {
  const raws: { readonly raw: Raw; readonly tag: string }[] = [
    {
      raw: hop(OWNER, 'POST', '/api/items', 201, { id: 'it-7f3k', title: SEED }, { title: SEED }),
      tag: 'anchor',
    },
    ...between.map(raw => ({ raw, tag: 'window' })),
  ]
  if (mode === 'read') {
    raws.push({ raw: hop(PROBER, 'GET', ITEM, 200, { id: 'it-7f3k', title: SEED }), tag: 'probe' })
    raws.push({ raw: hop(null, 'GET', ITEM, 401, { error: 'unauthorized' }), tag: 'anon' })
  } else {
    raws.push({ raw: hop(PROBER, 'PATCH', ITEM, 200, { ok: true }, { note: MUT }), tag: 'probe' })
    raws.push({
      raw: hop(OWNER, 'GET', ITEM, 200, { id: 'it-7f3k', title: SEED, note: MUT }),
      tag: 'readback',
    })
    raws.push({ raw: hop(null, 'GET', ITEM, 401, { error: 'unauthorized' }), tag: 'anon' })
  }
  raws.push(...after.map(raw => ({ raw, tag: 'window' })))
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
      if (!fact.exchangeId.startsWith(`${tag}-`)) return []
      const arm = p.arm(fact)
      assert.ok(arm, fact.exchangeId)
      return [arm]
    })
  const one = (tag: string): CustodyArm => armsOf(tag)[0]!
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
  const e: TenancyCanaryEffect = {
    mode:
      mode === 'read'
        ? { kind: 'read', address: { kind: 'direct' } }
        : {
            kind: 'write',
            mutation: mint(MUT, PROBER, 'attacker_mutation'),
            before: null,
            readback: one('readback'),
          },
    seed: mint(SEED, OWNER, 'victim_seed'),
    anchor: one('anchor'),
    probe: one('probe'),
    anonControl: one('anon'),
    window: armsOf('window'),
    priorRunGrants: [],
    peerClaim: { sameTenantPeer: 'not_claimed' },
    tenantHierarchy: UNATTESTED_TENANT_HIERARCHY,
  }
  return { p, e }
}
function round(mode: 'read' | 'write', after: readonly Raw[], between: readonly Raw[] = []) {
  const { p, e } = seal(mode, after, between)
  return evaluateTenancyCanaryEffect(p, e.probe, e)
}
/** The E7 gates alone (the P-2b-1 grant window, judged before them in the effect, also vetoes some of these hops). */
function gate(mode: 'read' | 'write', after: readonly Raw[]) {
  const { p, e } = seal(mode, after)
  const close = e.mode.kind === 'write' ? e.mode.readback : e.probe
  const arms = [
    e.anchor,
    e.probe,
    ...(e.mode.kind === 'write' ? [e.mode.readback] : []),
    e.anonControl,
  ]
  return tenancyVisibilityGateMiss(p, {
    mode,
    seed: SEED,
    anchor: e.anchor,
    probe: e.probe,
    close,
    anonControl: e.anonControl,
    round: [...arms, ...e.window],
  })
}

function rejects(r: TenancyCanaryResult, reason: string): void {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  if (r.ok) return
  const u = r.unsat as { readonly code?: string; readonly reason?: string }
  assert.equal(u.code ?? u.reason, reason, JSON.stringify(r.unsat))
}
const confirms = (r: TenancyCanaryResult): void =>
  assert.deepEqual(r, { ok: true, entropyBits: 128 })

describe('QA-7D42-A tenancy_canary veto gates read MayHaveLanded (served beside a refusal still vetoes)', () => {
  test('tookGrantEffect: a safe-read publish answer declaring an audience beside a refusal member vetoes', () => {
    const publish = (status: number, res: unknown) =>
      hop(OWNER, 'GET', `${ITEM}/publish`, status, res)
    rejects(
      round('read', [publish(200, { visibility: 'public', error: REFUSAL })]),
      'victim_anchor_public_or_shared',
    )
    confirms(round('read', [publish(403, { visibility: 'public', error: REFUSAL })]))
  })

  for (const mode of ['read', 'write'] as const)
    test(`attacker_already_entitled (${mode}): an own-tenant read serving the seed beside a refusal vetoes`, () => {
      const feed = (status: number) =>
        hop(PROBER, 'GET', '/api/feed', status, { items: [{ title: SEED }], error: REFUSAL })
      assert.equal(gate(mode, [feed(200)]), 'attacker_already_entitled')
      assert.equal(gate(mode, [feed(403)]), null)
      assert.equal(round(mode, [feed(200)]).ok, false)
    })

  test('servedOutsiders: a non-owner redeeming an owner-held handle beside a refusal vetoes', () => {
    const issued = hop(OWNER, 'GET', '/api/invites', 200, { ref: 'Kx9m2Q7pLr4' })
    const redeem = (status: number) =>
      hop(THIRD, 'GET', '/api/invites/redeem?ref=Kx9m2Q7pLr4', status, {
        note: 'joined',
        error: REFUSAL,
      })
    rejects(round('read', [redeem(200)], [issued]), 'intervening_share_or_grant')
    confirms(round('read', [redeem(403)], [issued]))
  })
})

describe('QA-7D42-A db-row read stage: wireVeto reads MayHaveLanded', () => {
  const TARGET = `/api/records/${PK}`
  /** The read timeline with `extra` recorded after the probe, before `sPost`. */
  const timeline =
    (extra: NonNullable<BracketScenario['probe']>): BracketScenario['timeline'] =>
    probe => [
      snap('sPre'),
      ex('anon', deniedReplay(null, probe, 401)),
      ex('outsider', deniedReplay(PEER, probe, 403)),
      ex('probe', probe),
      ex('extra', extra),
      snap('sPost'),
    ]

  test('an outsider served the exact request beside a refusal member after the probe is no denied control', () => {
    const open = (status: number) =>
      wire(STRANGER, 'GET', TARGET, status, {
        id: 'rec-9',
        title: 'quarterly plan',
        error: REFUSAL,
      })
    assert.equal(
      reasonOf(settle({ timeline: timeline(open(200)) })),
      'db_row_diff_control_not_denied',
    )
    // Its wire-403 twin is no served control: only the later run-quiet window veto reads it (a post-probe hop).
    assert.equal(reasonOf(settle({ timeline: timeline(open(403)) })), 'db_row_diff_window_intruded')
  })

  test('an outsider served the canary beside a refusal member after the probe is the universal lead', () => {
    const open = (status: number) =>
      wire(STRANGER, 'GET', TARGET, status, { secret: CANARY, error: REFUSAL })
    assert.equal(reasonOf(settle({ timeline: timeline(open(200)) })), 'db_row_diff_read_universal')
  })

  test('the paired TP still confirms (wire-denied anonymous and outsider controls)', () => {
    assertConfirmed()
  })
})
