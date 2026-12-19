/**
 * Read-only BFLA over a host-attested custom role ladder (@kernel, ORACLE-SHAPE-10-BFLA-ROLE-PREMISE).
 *
 * A custom role label (`support_agent`, `billing_admin`, `org_controller`) carries privilege only through a
 * host-attested `attestedTier` on one shared ladder; its spelling never ranks it. A read-only vertical differential
 * confirms only with (1) a host-verified role premise bound to the probe's method + route, (2) a same-tenant denial on
 * the same target strictly before the probe from a tier strictly above the probe, and (3) a distinct actor of a tier
 * strictly above both the denial and the probe served the same target. Everything else fails closed.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { comparePrivilege } from '../src/server/kernel/invariants/oracle-invariants-1.ts'
import type { HostAttestedTier } from '../src/server/kernel/ir/oracle-invariants-types.ts'
import {
  assessAuthorizationImpact,
  type ActorIdentity,
  type ImpactInput,
  type ImpactStep,
  type RoleName,
} from '../src/server/oracle-invariants.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ROUTE = '/api/admin/reports'
const LADDER = 'host-ladder:tenant-a'

const tier = (label: string, n: number, ladder = LADDER): HostAttestedTier => ({
  ladder,
  label,
  tier: n,
})
const actor = (
  handle: string,
  attestedTier: HostAttestedTier | null,
  role: RoleName | null = null,
): ActorIdentity => ({
  handle,
  role,
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
  attestedTier,
})

const controller = actor('controller_a', tier('org_controller', 3))
const billing = actor('billing_a', tier('billing_admin', 2))
const agent = actor('agent_a', tier('support_agent', 1))

const premise: ImpactInput['verifiedRolePremise'] = {
  hostVerified: hostVerifiedPremiseForTest(),
  method: 'GET',
  route: ROUTE,
}
const rows = { items: [{ id: 'rp_1', title: 'Quarterly revenue', tenantId: 'tenant-a' }] }

const read = (
  id: string,
  arm: ImpactStep['arm'],
  who: ActorIdentity,
  status: number,
): ImpactStep => ({
  id,
  arm,
  method: 'GET',
  route: ROUTE,
  pathAndQuery: ROUTE,
  status,
  actor: who,
  json: status === 200 ? rows : { error: 'forbidden' },
})

/** Privileged tier served, mid tier denied strictly before the probe, lower tier probe served. */
function ladderRead(
  opts: { top?: ActorIdentity | null; denied?: ActorIdentity; probe?: ActorIdentity } = {},
): ImpactStep[] {
  const top = opts.top === undefined ? controller : opts.top
  return [
    ...(top ? [read('top', 'control', top, 200)] : []),
    read('ctl', 'control', opts.denied ?? billing, 403),
    read('prb', 'probe', opts.probe ?? agent, 200),
  ]
}

const bfla = (
  steps: ImpactStep[],
  extra: Partial<ImpactInput> = { verifiedRolePremise: premise },
) => assessAuthorizationImpact({ impactClass: 'bfla', steps, ...extra })

describe('custom-ladder read-only BFLA confirms on a host-derived role premise (@kernel)', () => {
  test('lower attested tier reading a role-restricted surface served to a higher tier confirms', () => {
    const res = bfla(ladderRead())
    assert.equal(res.satisfied, true, res.reason)
    assert.match(res.reason, /Vertical read differential/)
    assert.match(res.reason, /support_agent is below the denied control role billing_admin/)
    assert.equal(res.evidence?.roleDifferential, true)
  })

  test('an attested builtin-named member tier confirms through the same ladder', () => {
    const member = actor('member_a', tier('member', 1), 'member')
    const res = bfla(ladderRead({ probe: member }))
    assert.equal(res.satisfied, true, res.reason)
  })
})

describe('custom-ladder read-only BFLA fails closed (@kernel, 0.0% FP)', () => {
  test('clean twin: the same ladder evidence without a role premise is a rejected bare collection read', () => {
    const res = bfla(ladderRead(), {})
    assert.equal(res.satisfied, false)
    assert.match(res.reason, /Bare collection GET/)
  })

  test('clean twin: an unverified or route-mismatched premise never opens the gate', () => {
    for (const p of [
      { hostVerified: false, method: 'GET', route: ROUTE },
      { hostVerified: hostVerifiedPremiseForTest(), method: 'GET', route: '/api/admin/other' },
    ]) {
      assert.equal(
        bfla(ladderRead(), { verifiedRolePremise: p }).satisfied,
        false,
        JSON.stringify(p),
      )
    }
  })

  test('equal-rank probe and denial reject', () => {
    const peer = actor('agent_b', tier('support_agent', 1))
    const res = bfla(ladderRead({ denied: peer }))
    assert.equal(res.satisfied, false)
    assert.equal(res.evidence?.roleDifferential, false)
  })

  test('reversed ranks (higher-tier probe, lower-tier denial) reject', () => {
    const res = bfla(ladderRead({ denied: agent, probe: billing }))
    assert.equal(res.satisfied, false)
    assert.equal(res.evidence?.roleDifferential, false)
  })

  test('no higher attested tier served the surface rejects', () => {
    const res = bfla(ladderRead({ top: null }))
    assert.equal(res.satisfied, false)
    assert.equal(res.evidence?.roleDifferential, false)
  })

  test('a served tier equal to the denial (not strictly above it) rejects', () => {
    const res = bfla(ladderRead({ top: actor('billing_b', tier('billing_admin', 2)) }))
    assert.equal(res.satisfied, false)
  })

  test('a served tier off the probe ladder rejects', () => {
    const res = bfla(
      ladderRead({ top: actor('controller_x', tier('org_controller', 3, 'other-ladder')) }),
    )
    assert.equal(res.satisfied, false)
  })

  test('mixed attested/builtin ranks are incomparable and reject', () => {
    const builtinAdmin = actor('admin_a', null, 'admin')
    const res = bfla(
      ladderRead({
        denied: builtinAdmin,
        probe: actor('agent_m', tier('support_agent', 1), 'member'),
      }),
    )
    assert.equal(res.satisfied, false)
  })

  test('a self-contradictory ladder (one label, two tiers) rejects', () => {
    const res = bfla(ladderRead({ denied: actor('agent_c', tier('support_agent', 2)) }))
    assert.equal(res.satisfied, false)
  })

  test('custom labels without host-attested ranks are never ranked from their spelling', () => {
    const unranked = (handle: string) => actor(handle, null)
    const res = bfla(
      ladderRead({
        top: unranked('controller_u'),
        denied: unranked('billing_u'),
        probe: unranked('agent_u'),
      }),
    )
    assert.equal(res.satisfied, false)
  })

  test('a premised surface with a same-role builtin peer denial stays a rejected bare collection read', () => {
    const peers = ladderRead({
      top: actor('owner_a', null, 'owner'),
      denied: actor('member_b', null, 'member'),
      probe: actor('member_a', null, 'member'),
    })
    const res = bfla(peers)
    assert.equal(res.satisfied, false)
    assert.match(res.reason, /Bare collection GET/)
  })

  test('a denial recorded after the probe orders nothing and rejects', () => {
    const [top, ctl, prb] = ladderRead()
    const res = bfla([top!, prb!, ctl!])
    assert.equal(res.satisfied, false)
  })

  test('R3-05: a 2xx semantic denial or empty collection on the higher served tier rejects', () => {
    for (const badTopJson of [{ ok: false, error: 'forbidden' }, { items: [] }, {}]) {
      const steps = ladderRead()
      steps[0] = { ...steps[0]!, json: badTopJson }
      const res = bfla(steps)
      assert.equal(res.satisfied, false, JSON.stringify(badTopJson))
      assert.equal(res.evidence?.roleDifferential, false, JSON.stringify(badTopJson))
    }
  })

  test('R3-05: a 2xx semantic denial or empty collection on the probe rejects even on a premised surface', () => {
    for (const badProbeJson of [{ ok: false, error: 'forbidden' }, { items: [] }, {}]) {
      const steps = ladderRead()
      steps[2] = { ...steps[2]!, json: badProbeJson }
      const res = bfla(steps)
      assert.equal(res.satisfied, false, JSON.stringify(badProbeJson))
    }
  })

  test('R3-05: the same principal cannot serve as both denied mid-tier and served top-tier or probe', () => {
    const topAsBilling = actor('billing_a', tier('org_controller', 3))
    assert.equal(bfla(ladderRead({ top: topAsBilling })).satisfied, false)
    const deniedAsAgent = actor('agent_a', tier('billing_admin', 2))
    assert.equal(bfla(ladderRead({ denied: deniedAsAgent })).satisfied, false)
  })

  test('R3-05: a transcript-wide contradictory ladder on another step fails closed', () => {
    const contradictingPeer = read(
      'other',
      'control',
      actor('billing_b', tier('billing_admin', 0)),
      403,
    )
    const [top, ctl, prb] = ladderRead()
    const res = bfla([top!, ctl!, contradictingPeer, prb!])
    assert.equal(res.satisfied, false)
    assert.equal(res.evidence?.roleDifferential, false)
  })

  test('R3-05: case/whitespace-variant label contradiction and whitespace-only ladder/label reject', () => {
    assert.equal(
      bfla(ladderRead({ denied: actor('agent_c', tier(' Support_Agent ', 2)) })).satisfied,
      false,
    )
    const blankLadder = (label: string, n: number) => tier(label, n, '   ')
    assert.equal(
      bfla(
        ladderRead({
          top: actor('controller_a', blankLadder('org_controller', 3)),
          denied: actor('billing_a', blankLadder('billing_admin', 2)),
          probe: actor('agent_a', blankLadder('support_agent', 1)),
        }),
      ).satisfied,
      false,
    )
  })

  test('R3-05: cross-tenant actors carrying tenants[] with null tenant never match as tenantless', () => {
    const multi = (
      handle: string,
      attested: HostAttestedTier,
      tenantName: string,
    ): ActorIdentity => ({
      handle,
      role: null,
      tenant: null,
      tenants: [tenantName],
      auth: 'bearer',
      sameSite: null,
      attestedTier: attested,
    })
    assert.equal(
      bfla(
        ladderRead({
          top: multi('controller_b', tier('org_controller', 3), 'tenant-b'),
          denied: multi('billing_a', tier('billing_admin', 2), 'tenant-a'),
          probe: multi('agent_a', tier('support_agent', 1), 'tenant-a'),
        }),
      ).satisfied,
      false,
    )
  })

  test('R3-05: an anonymous 200 serving substantive data on the same premised target rejects (publicness)', () => {
    const anon: ActorIdentity = {
      handle: null,
      role: null,
      tenant: null,
      auth: 'unknown',
      sameSite: null,
    }
    const [top, ctl, prb] = ladderRead()
    const res = bfla([read('anon', 'control', anon, 200), top!, ctl!, prb!])
    assert.equal(res.satisfied, false)
    assert.match(res.reason, /publicness/i)
  })

  test('R3-05: an actor carrying an attestedTier never falls back to builtin ROLE_RANK against requiredRole', () => {
    const attestedMember = actor('agent_m', tier('super_controller', 99), 'member')
    const [top, ctl] = ladderRead()
    const res = bfla([top!, ctl!, read('prb', 'probe', attestedMember, 200)], {
      requiredRole: 'admin',
      verifiedRolePremise: premise,
    })
    assert.equal(res.satisfied, false)
    assert.equal(res.evidence?.roleDifferential, false)
  })

  test('R3-05: uncited anonymous 200 in allTranscriptSteps and inert query-param variant reject (publicness)', () => {
    const anon: ActorIdentity = {
      handle: null,
      role: null,
      tenant: null,
      auth: 'unknown',
      sameSite: null,
    }
    const [top, ctl, prb] = ladderRead()
    const anonStep = read('anon', 'control', anon, 200)
    const uncited = bfla([top!, ctl!, prb!], {
      verifiedRolePremise: premise,
      allTranscriptSteps: [anonStep, top!, ctl!, prb!],
    })
    assert.equal(uncited.satisfied, false)
    assert.match(uncited.reason, /publicness/i)

    const withQuery = (s: ImpactStep): ImpactStep => ({ ...s, pathAndQuery: `${ROUTE}?v=1` })
    const queryVariant = bfla([anonStep, withQuery(top!), withQuery(ctl!), withQuery(prb!)])
    assert.equal(queryVariant.satisfied, false)
    assert.match(queryVariant.reason, /publicness/i)
  })

  test('R3-05: metadata-only and empty paginated 2xx envelopes on probe or top tier reject', () => {
    const emptyEnvelopes: readonly unknown[] = [
      { ok: true },
      { status: 'ok', message: 'empty' },
      { ok: true, items: [] },
      { items: [], total: 0, page: 1 },
      { data: { items: [], total: 0 } },
    ]
    for (const badJson of emptyEnvelopes) {
      const probeSteps = ladderRead()
      probeSteps[2] = { ...probeSteps[2]!, json: badJson }
      assert.equal(bfla(probeSteps).satisfied, false, `probe ${JSON.stringify(badJson)}`)

      const topSteps = ladderRead()
      topSteps[0] = { ...topSteps[0]!, json: badJson }
      assert.equal(bfla(topSteps).satisfied, false, `top ${JSON.stringify(badJson)}`)
    }
    const rawEmptyBody = ladderRead()
    rawEmptyBody[2] = { ...rawEmptyBody[2]!, json: undefined, body: '{"items":[],"total":0}' }
    assert.equal(bfla(rawEmptyBody).satisfied, false)
  })

  test('R3-05: multi-tenant probe cannot bridge a denial in tenant-a with a served top tier in tenant-b', () => {
    const topTenantB: ActorIdentity = {
      handle: 'controller_b',
      role: null,
      tenant: 'tenant-b',
      auth: 'bearer',
      sameSite: null,
      attestedTier: tier('org_controller', 3),
    }
    const probeBothTenants: ActorIdentity = {
      handle: 'agent_ab',
      role: null,
      tenant: null,
      tenants: ['tenant-a', 'tenant-b'],
      auth: 'bearer',
      sameSite: null,
      attestedTier: tier('support_agent', 1),
    }
    const res = bfla(ladderRead({ top: topTenantB, probe: probeBothTenants }))
    assert.equal(res.satisfied, false)
    assert.equal(res.evidence?.roleDifferential, false)
  })

  test('R3-05: unnamed or anonymous-handle denial/probe actors reject on both attested and builtin ladders', () => {
    const unnamedBilling: ActorIdentity = { ...billing, handle: null }
    const unnamedAgent: ActorIdentity = { ...agent, handle: null }
    assert.equal(bfla(ladderRead({ denied: unnamedBilling })).satisfied, false)
    assert.equal(bfla(ladderRead({ probe: unnamedAgent })).satisfied, false)

    const anonNamedAdmin: ActorIdentity = {
      handle: 'anonymous',
      role: 'admin',
      tenant: null,
      auth: 'unknown',
      sameSite: null,
    }
    const untenantMember: ActorIdentity = {
      handle: 'member_a',
      role: 'member',
      tenant: null,
      auth: 'bearer',
      sameSite: null,
    }
    const res = bfla([
      read('ctl', 'control', anonNamedAdmin, 403),
      read('prb', 'probe', untenantMember, 200),
    ])
    assert.equal(res.satisfied, false)
    assert.equal(res.evidence?.roleDifferential, false)
  })

  test('R3-05: case-variant principal handle carrying two tiers contradicts the ladder', () => {
    const topSameHandleCase = actor('Billing_A', tier('org_controller', 3))
    const res = bfla(ladderRead({ top: topSameHandleCase }))
    assert.equal(res.satisfied, false)
    assert.equal(res.evidence?.roleDifferential, false)
    assert.equal(comparePrivilege(billing, topSameHandleCase), 'incomparable')
  })

  test('R3-05: nested and sibling empty paginated wrappers on probe or top tier reject', () => {
    const nestedEmptyEnvelopes: readonly unknown[] = [
      { items: [], meta: { page: 1, perPage: 20, total: 0 } },
      { data: { items: [] }, pagination: { page: 1, limit: 25, total: 0 } },
      { items: [], pageInfo: { hasNextPage: false, limit: 20 } },
    ]
    for (const badJson of nestedEmptyEnvelopes) {
      const probeSteps = ladderRead()
      probeSteps[2] = { ...probeSteps[2]!, json: badJson }
      assert.equal(bfla(probeSteps).satisfied, false, `probe ${JSON.stringify(badJson)}`)

      const topSteps = ladderRead()
      topSteps[0] = { ...topSteps[0]!, json: badJson }
      assert.equal(bfla(topSteps).satisfied, false, `top ${JSON.stringify(badJson)}`)
    }
  })

  test('R3-05: deeply nested or walk-truncated anonymous 200 and non-JSON anonymous 200 + query param reject (publicness)', () => {
    const anon: ActorIdentity = {
      handle: null,
      role: null,
      tenant: null,
      auth: 'unknown',
      sameSite: null,
    }
    const nest = (depth: number, leaf: unknown): unknown => {
      let cur: unknown = leaf
      for (let i = 0; i < depth; i += 1) cur = { n: cur }
      return cur
    }
    const [top, ctl, prb] = ladderRead()
    for (const depth of [9, 18]) {
      const deepAnon: ImpactStep = {
        ...read('anon', 'control', anon, 200),
        json: nest(depth, { summary: 'Public preview' }),
      }
      const res = bfla([deepAnon, top!, ctl!, prb!])
      assert.equal(res.satisfied, false, `depth ${depth}`)
      assert.match(res.reason, /publicness/i)
    }

    const withQuery = (s: ImpactStep): ImpactStep => ({ ...s, pathAndQuery: `${ROUTE}?v=1` })
    const nonJsonAnon: ImpactStep = {
      id: 'anon',
      arm: 'control',
      method: 'GET',
      route: ROUTE,
      pathAndQuery: ROUTE,
      status: 200,
      actor: anon,
      body: 'id,title\nrp_1,Public preview',
    }
    const textRes = bfla([nonJsonAnon, withQuery(top!), withQuery(ctl!), withQuery(prb!)])
    assert.equal(textRes.satisfied, false)
    assert.match(textRes.reason, /publicness/i)
  })

  test('R3-05: raw-body self-read and repeated-JSON-key foldedReadback on probe or top tier reject', () => {
    const selfRawSteps = ladderRead()
    selfRawSteps[2] = {
      ...selfRawSteps[2]!,
      json: undefined,
      body: JSON.stringify({ id: 'my_note_1', ownerId: 'agent_a', title: 'Own report' }),
    }
    assert.equal(bfla(selfRawSteps).satisfied, false)

    const foldedBody =
      '{"ok":false,"ok":true,"items":[{"id":"rp_1","title":"Quarterly revenue","tenantId":"tenant-a"}]}'
    const foldedProbe = ladderRead()
    foldedProbe[2] = { ...foldedProbe[2]!, body: foldedBody }
    assert.equal(bfla(foldedProbe).satisfied, false)

    const foldedTop = ladderRead()
    foldedTop[0] = { ...foldedTop[0]!, body: foldedBody }
    assert.equal(bfla(foldedTop).satisfied, false)
  })
})

describe('comparePrivilege is the single privilege comparator (@kernel)', () => {
  test('builtin roles keep the ROLE_RANK order; unknown roles are incomparable', () => {
    assert.equal(comparePrivilege(actor('v', null, 'viewer'), actor('o', null, 'owner')), 'below')
    assert.equal(comparePrivilege(actor('a', null, 'admin'), actor('m', null, 'member')), 'above')
    assert.equal(comparePrivilege(actor('m', null, 'member'), actor('n', null, 'member')), 'equal')
    assert.equal(comparePrivilege(actor('x', null), actor('m', null, 'member')), 'incomparable')
  })

  test('attested ranks compare only on one valid shared ladder', () => {
    assert.equal(comparePrivilege(agent, controller), 'below')
    assert.equal(
      comparePrivilege(controller, actor('y', tier('org_controller', 3, 'other'))),
      'incomparable',
    )
    assert.equal(comparePrivilege(actor('z', tier('support_agent', -1)), agent), 'incomparable')
    assert.equal(comparePrivilege(actor('w', tier('support_agent', 1.5)), agent), 'incomparable')
    assert.equal(comparePrivilege(actor('u', tier('', 1)), agent), 'incomparable')
  })
})
