/**
 * Foreign-tenant peer arm + persona tenancy derivation (`choreography/neg-controls.ts`): host persona custody only,
 * a third-tenant `peer_denied` control reused or replayed once, and every miss failing closed.
 */
import { err, ok } from '../src/server/core/fx/result.ts'
import { noAnswer } from '../src/server/verify/coding-prove/prove-transport-error.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { dischargeNegControl } from '../src/server/kernel/causal/neg-control.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'
import {
  armForeignTenantPeerControl,
  type ForeignPeerReplayPort,
} from '../src/server/verify/coding-prove/choreography/neg-controls.ts'
import { derivePersonaTenancy } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const ORIGIN = 'https://app.example.test'
const PATH = '/api/projects/p-41/settings'

const persona = (
  id: string,
  tenant: string | null,
  authenticated = true,
): CodingProvePersonaInfo => ({
  id,
  tenant,
  role: null,
  authenticated,
  routingHeaders: {},
})
const PERSONAS: ReadonlyMap<string, CodingProvePersonaInfo> = new Map([
  ['owner', persona('owner', 't-a')],
  ['attacker', persona('attacker', 't-b')],
  ['attacker-mate', persona('attacker-mate', 't-b')],
  ['zeta', persona('zeta', 't-c')],
  ['peer', persona('peer', 't-c')],
  ['unassigned', persona('unassigned', null)],
  ['anonymous', persona('anonymous', null, false)],
])

const exchange = (
  exchangeId: string,
  seq: number,
  actorPersona: string,
  status: number,
  path = PATH,
): RecordedProveExchange => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method: 'GET',
  path,
  pathAndQuery: path,
  query: {},
  rawRequestUrl: `${ORIGIN}${path}`,
  rawRequestHeaders: { cookie: `sid=${actorPersona}` },
  rawRequestBody: undefined,
  requestHeaders: { cookie: `sid=${actorPersona}` },
  requestBody: undefined,
  requestJson: undefined,
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: status === 200 ? '{"id":"p-41","webhookSecret":"whsec-41"}' : '{"error":"denied"}',
  responseJson: undefined,
  actorPersona,
  actorTenant: PERSONAS.get(actorPersona)?.tenant ?? null,
  actorRole: null,
  credentialFingerprint: null,
  usedHandles: [],
})

function port(reply: (personaId: string) => RecordedProveExchange): {
  readonly deps: ForeignPeerReplayPort
  readonly calls: string[]
} {
  const calls: string[] = []
  return {
    calls,
    deps: {
      personaMap: PERSONAS,
      replayAsPersona: async id => {
        calls.push(id)
        return ok(reply(id))
      },
    },
  }
}

const CREATE = exchange('ex-create', 1, 'owner', 200)
const PROBE = exchange('ex-probe', 2, 'attacker', 200)
const baseInput = (recorded: readonly RecordedProveExchange[]) => ({
  ownerTenantId: 't-a',
  proberPersona: 'attacker',
  probe: PROBE,
  anchorSeq: CREATE.seq,
  recorded,
})

describe('derivePersonaTenancy', () => {
  test('same host tenant => same_tenant', () => {
    assert.deepEqual(derivePersonaTenancy(PERSONAS, 'attacker', 'attacker-mate'), {
      ok: true,
      tenancy: 'same_tenant',
    })
  })
  test('distinct host tenants => cross_tenant', () => {
    assert.deepEqual(derivePersonaTenancy(PERSONAS, 'attacker', 'owner'), {
      ok: true,
      tenancy: 'cross_tenant',
    })
  })
  test('an unconfigured persona fails closed (never guessed from its name)', () => {
    assert.deepEqual(derivePersonaTenancy(PERSONAS, 'tenant-b-admin', 'owner'), {
      ok: false,
      reason: 'missing_persona',
      persona: 'tenant-b-admin',
    })
  })
  test('anonymous / unassigned tenant custody fails closed', () => {
    assert.deepEqual(derivePersonaTenancy(PERSONAS, 'attacker', 'unassigned'), {
      ok: false,
      reason: 'missing_tenant',
      persona: 'unassigned',
    })
    assert.equal(derivePersonaTenancy(PERSONAS, 'anonymous', 'owner').ok, false)
  })
})

describe('armForeignTenantPeerControl', () => {
  test('reuses a recorded post-create third-tenant denial without replaying', async () => {
    const denial = exchange('ex-peer', 3, 'peer', 403)
    const { deps, calls } = port(() => assert.fail('no replay expected'))
    const r = await armForeignTenantPeerControl(deps, baseInput([CREATE, PROBE, denial]))
    assert.deepEqual(calls, [])
    assert.ok(r.ok)
    assert.equal(r.source, 'recorded')
    assert.equal(r.exchangeId, 'ex-peer')
    assert.equal(r.tenancy, 'cross_tenant')
  })

  test('a pre-create, same-tenant, or drifted-request denial is not reused', async () => {
    const recorded = [
      exchange('ex-early', 0, 'peer', 403),
      CREATE,
      PROBE,
      exchange('ex-mate', 3, 'attacker-mate', 403),
      exchange('ex-owner', 4, 'owner', 404),
      exchange('ex-drift', 5, 'peer', 403, '/api/projects/p-42/settings'),
    ]
    const { deps, calls } = port(id => exchange('ex-replay', 6, id, 404))
    const r = await armForeignTenantPeerControl(deps, baseInput(recorded))
    assert.deepEqual(calls, ['peer'])
    assert.ok(r.ok)
    assert.equal(r.source, 'replayed')
    assert.equal(r.peerPersona, 'peer')
  })

  test('replays once as the deterministic first eligible foreign persona', async () => {
    const { deps, calls } = port(id => exchange('ex-replay', 3, id, 403))
    const r = await armForeignTenantPeerControl(deps, baseInput([CREATE, PROBE]))
    assert.deepEqual(calls, ['peer'])
    assert.ok(r.ok && r.source === 'replayed' && r.exchangeId === 'ex-replay')
  })

  test('FP: a served foreign peer fails closed (replayed or recorded)', async () => {
    const { deps } = port(id => exchange('ex-replay', 3, id, 200))
    assert.deepEqual(await armForeignTenantPeerControl(deps, baseInput([CREATE, PROBE])), {
      ok: false,
      reason: 'peer_not_denied',
      peerPersona: 'peer',
      status: 200,
      exchangeId: 'ex-replay',
    })
    const recorded = [
      CREATE,
      PROBE,
      exchange('ex-den', 3, 'peer', 403),
      exchange('ex-srv', 4, 'zeta', 200),
    ]
    const r = await armForeignTenantPeerControl(port(() => assert.fail()).deps, baseInput(recorded))
    assert.equal(r.ok ? null : r.reason, 'peer_not_denied')
  })

  test('FP: no third-tenant persona fails closed; a thrown replay is surfaced', async () => {
    const twoTenants = new Map([...PERSONAS].filter(([, p]) => p.tenant !== 't-c'))
    const none = await armForeignTenantPeerControl(
      { personaMap: twoTenants, replayAsPersona: async () => assert.fail() },
      baseInput([CREATE, PROBE]),
    )
    assert.deepEqual(none, { ok: false, reason: 'no_foreign_tenant_persona' })
    const boom = await armForeignTenantPeerControl(
      {
        personaMap: PERSONAS,
        replayAsPersona: async () => {
          throw new Error('econnreset')
        },
      },
      baseInput([CREATE, PROBE]),
    )
    assert.deepEqual(boom, { ok: false, reason: 'replay_failed', error: 'econnreset' })
    const failures = [
      [noAnswer('socket hang up', 'ECONNRESET'), 'socket hang up'],
      [
        { kind: 'forgery_plane_unattested', reason: 'peer_self_success_unobserved' },
        'forgery_plane_unattested:peer_self_success_unobserved',
      ],
    ] as const
    for (const [failure, error] of failures)
      assert.deepEqual(
        await armForeignTenantPeerControl(
          { personaMap: PERSONAS, replayAsPersona: async () => err(failure) },
          baseInput([CREATE, PROBE]),
        ),
        { ok: false, reason: 'replay_failed', error },
      )
    const unattested = await armForeignTenantPeerControl(port(() => assert.fail()).deps, {
      ...baseInput([CREATE, PROBE]),
      proberPersona: 'unassigned',
    })
    assert.deepEqual(unattested, { ok: false, reason: 'prober_tenant_unattested' })
  })

  describe('a recorded denial counts only from a peer the host could pick itself', () => {
    const ranked = (id: string, tenant: string, role: string): CodingProvePersonaInfo => ({
      ...persona(id, tenant),
      role,
    })
    const ROSTER: readonly CodingProvePersonaInfo[] = [
      ranked('owner', 't-a', 'admin'),
      ranked('attacker', 't-b', 'admin'),
      ranked('admin-c', 't-c', 'admin'),
    ]
    const arm = (
      ineligible: CodingProvePersonaInfo,
      recorded: readonly RecordedProveExchange[],
      hostPeerStatus: number,
      probe = PROBE,
    ) => {
      const calls: string[] = []
      const deps: ForeignPeerReplayPort = {
        personaMap: new Map([...ROSTER, ineligible].map(p => [p.id, p])),
        replayAsPersona: async id => {
          calls.push(id)
          return ok(exchange('ex-replay', 9, id, hostPeerStatus))
        },
      }
      const input = { ...baseInput([CREATE, probe, ...recorded]), probe }
      return armForeignTenantPeerControl(deps, input).then(outcome => ({ outcome, calls }))
    }
    const INELIGIBLE = [
      ['lower-ranked member', ranked('member-c', 't-c', 'member')],
      ['recon_only seat', { ...ranked('recon-c', 't-c', 'admin'), custody: 'recon_only' }],
      ['platform-scope', { ...ranked('platform-c', 't-c', 'admin'), platformScope: true }],
    ] as const satisfies readonly (readonly [string, CodingProvePersonaInfo])[]

    for (const [name, peer] of INELIGIBLE) {
      test(`FP: a ${name} 403 never hides the served equal-rank peer`, async () => {
        const { outcome, calls } = await arm(peer, [exchange('ex-gate', 3, peer.id, 403)], 200)
        assert.deepEqual(calls, ['admin-c'])
        assert.deepEqual(outcome, {
          ok: false,
          reason: 'peer_not_denied',
          peerPersona: 'admin-c',
          status: 200,
          exchangeId: 'ex-replay',
        })
      })

      test(`TP twin: beside a ${name} 403 the denied equal-rank peer still arms`, async () => {
        const gate = exchange('ex-gate', 3, peer.id, 403)
        const replayed = await arm(peer, [gate], 403)
        assert.ok(replayed.outcome.ok && replayed.outcome.source === 'replayed')
        const own = exchange('ex-admin', 4, 'admin-c', 403)
        const { outcome, calls } = await arm(peer, [gate, own], 200)
        assert.deepEqual(calls, [])
        assert.ok(outcome.ok && outcome.source === 'recorded')
        assert.equal(outcome.exchangeId, 'ex-admin')
      })

      test(`FP: a served ${name} still voids the control`, async () => {
        const recorded = [
          exchange('ex-admin', 3, 'admin-c', 403),
          exchange('ex-srv', 4, peer.id, 200),
        ]
        const { outcome } = await arm(peer, recorded, 403)
        assert.equal(outcome.ok ? null : outcome.reason, 'peer_not_denied')
      })
    }

    test('FP: a lower-ranked CONTROL_FIRST denial of an unsafe probe is never cited', async () => {
      const member = ranked('member-c', 't-c', 'member')
      const control = {
        ...exchange('ex-gate', 2, member.id, 403),
        method: 'POST',
        roleTag: 'control' as const,
      }
      const probe = { ...exchange('ex-probe', 3, 'attacker', 200), method: 'POST' }
      const { outcome, calls } = await arm(member, [control], 403, probe)
      assert.deepEqual(calls, [])
      assert.deepEqual(outcome, { ok: false, reason: 'control_first_peer_missing' })
    })

    test('a platform-scope prober: a recorded outsider denial reaches the kernel, never a replay', async () => {
      const platform = { ...ranked('attacker', 't-b', 'admin'), platformScope: true }
      const own = exchange('ex-admin', 3, 'admin-c', 403)
      const recorded = await arm(platform, [own], 403)
      assert.ok(recorded.outcome.ok && recorded.outcome.source === 'recorded')
      const none = await arm(platform, [], 403)
      assert.deepEqual(none.outcome, { ok: false, reason: 'no_foreign_tenant_persona' })
      assert.deepEqual([...recorded.calls, ...none.calls], [])
    })

    test('a recorded higher-ranked or undeclared-role denial is still reused', async () => {
      for (const peer of [ranked('owner-c', 't-c', 'owner'), persona('plain-c', 't-c')]) {
        const { outcome, calls } = await arm(peer, [exchange('ex-peer', 3, peer.id, 404)], 200)
        assert.deepEqual(calls, [])
        assert.ok(outcome.ok && outcome.source === 'recorded')
      }
    })
  })

  test('the armed control discharges a served cross_tenant probe in the kernel', async () => {
    const { deps } = port(id => exchange('ex-peer', 3, id, 403))
    const r = await armForeignTenantPeerControl(deps, baseInput([CREATE, PROBE]))
    assert.ok(r.ok)
    const facts = buildEvidenceFactGraph({
      exchanges: [PROBE, r.exchange].map(e => ({
        exchangeId: e.exchangeId,
        seq: e.seq,
        origin: e.origin,
        method: e.method,
        pathAndQuery: e.pathAndQuery,
        requestHeaders: { accept: 'application/json', origin: ORIGIN, ...e.requestHeaders },
        status: e.status,
        responseHeaders: e.responseHeaders,
        responseBody: e.responseBody,
      })),
    }).exchanges
    const p = projectFactEvidence(facts, sealLiveEvidenceView)
    assert.ok(p)
    const probeArm = p.arm(facts[0]!)
    const ctrlArm = p.arm(facts[1]!)
    assert.ok(probeArm && ctrlArm)
    const verdict = dischargeNegControl(
      p,
      { dimension: 'cross_tenant', probe: probeArm },
      { kind: 'peer_denied', ctrl: ctrlArm, tenancy: r.tenancy },
    )
    assert.deepEqual(verdict, { ok: true, dimension: 'cross_tenant', control: 'peer_denied' })
  })
})
