/**
 * BH40-CONTROL-OBJECT-BINDING (assessReadDisclosure): the "another principal" differential must come from a
 * control on the probe's own object. A different principal's control on a sibling object id is no differential.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  KERNEL_JSON_WALK_MAX_NODES,
} from '../src/server/kernel/support/bounded-json-walk.ts'
import {
  assessAuthorizationImpact,
  assessReadDisclosure,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const actor = (handle: string): ActorIdentity => ({
  handle,
  role: 'member',
  tenant: null,
  auth: 'bearer',
  sameSite: null,
})

function read(
  id: string,
  arm: ImpactStep['arm'],
  path: string,
  who: string,
  json: unknown,
): ImpactStep {
  return {
    id,
    arm,
    method: 'GET',
    route: path,
    pathAndQuery: path,
    status: 200,
    actor: actor(who),
    json,
    body: JSON.stringify(json),
  }
}

const note1042 = { id: 1042, title: 'quarterly review', body: 'planning notes for q3' }
const probe = read('prb', 'probe', '/api/notes/1042', 'user_a', note1042)

test('a control on a sibling object id is no differential for the probe object', () => {
  const steps = [
    read('ctl', 'control', '/api/notes/2077', 'user_b', {
      id: 2077,
      title: 'groceries',
      body: 'eggs and milk',
    }),
    probe,
  ]
  const direct = assessReadDisclosure({ steps, probe })
  assert.equal(direct.satisfied, false, direct.reason)
  const viaAuthz = assessAuthorizationImpact({ impactClass: 'authorization', steps })
  assert.equal(viaAuthz.satisfied, false, viaAuthz.reason)
})

test('clean twin: the other principal controls the same object it owns', () => {
  const steps = [
    read('ctl', 'control', '/api/notes/1042', 'user_b', { ...note1042, owner_id: 'owner_b' }),
    read('prb', 'probe', '/api/notes/1042', 'user_a', { ...note1042, owner_id: 'owner_b' }),
  ]
  const r = assessReadDisclosure({ steps, probe: steps[1]! })
  assert.equal(r.satisfied, true, r.reason)
})

describe('QA-4C9322568-FLUSH2 & R3-05: baseline walk completeness and self-control exclusion', () => {
  const nest = (leaf: unknown, depth: number): unknown => {
    let cur = leaf
    for (let i = 0; i < depth; i += 1) cur = { n: cur }
    return cur
  }
  const peerDenied = (path: string): ImpactStep => ({
    ...read('ctl_deny', 'control', path, 'user_c', { error: 'forbidden' }),
    status: 403,
  })
  const ownOrder = read('prb', 'probe', '/api/orders/ord_b1', 'user_b', {
    id: 'ord_b1',
    owner_id: 'acct_bob_42',
  })

  test('own baseline past 256 leaves (within walk ceiling) still suppresses own owner_id', () => {
    const pad = Object.fromEntries(Array.from({ length: 300 }, (_, i) => [`k${i}`, i]))
    const steps = [
      peerDenied('/api/orders/ord_b1'),
      read('base', 'control', '/api/orders/ord_b1', 'user_b', { ...pad, owner_id: 'acct_bob_42' }),
      ownOrder,
    ]
    assert.equal(
      assessReadDisclosure({ steps, probe: ownOrder, allowSameTenantOrgFields: true }).satisfied,
      false,
    )
  })

  test('exhausted baseline (nodes or depth ceiling) never fires absence, difference, or self-control binding', () => {
    const wide = {
      owner_id: 'acct_bob_42',
      pad: Array.from({ length: KERNEL_JSON_WALK_MAX_NODES + 20 }, (_, i) => i),
    }
    const deep = { owner_id: 'acct_bob_42', pad: nest(1, KERNEL_JSON_WALK_MAX_DEPTH + 2) }
    for (const arm of ['setup', 'control'] as const) {
      for (const json of [wide, deep]) {
        const steps = [
          peerDenied('/api/orders/ord_b1'),
          read('base', arm, '/api/orders/mine', 'user_b', json),
          ownOrder,
        ]
        assert.equal(
          assessReadDisclosure({ steps, probe: ownOrder, allowSameTenantOrgFields: true })
            .satisfied,
          false,
        )
        assert.equal(
          assessAuthorizationImpact({ impactClass: 'authorization', steps }).satisfied,
          false,
        )
      }
    }
  })

  test('probe actor own control baseline never satisfies boundToControl', () => {
    const steps = [
      peerDenied('/api/orders/ord_b1'),
      read('self_ctl', 'control', '/api/orders/ord_b1', 'user_b', {
        id: 'ord_b1',
        owner_id: 'acct_bob_42',
      }),
      ownOrder,
    ]
    assert.equal(
      assessReadDisclosure({ steps, probe: ownOrder, allowSameTenantOrgFields: true }).satisfied,
      false,
    )
    assert.equal(
      assessAuthorizationImpact({ impactClass: 'authorization', steps }).satisfied,
      false,
    )
  })

  test('null/scalar, folded duplicate-key, and unrelated-route probe baselines never attest absence', () => {
    const folded: ImpactStep = {
      ...read('folded', 'control', '/api/orders/ord_b0', 'user_b', { owner_id: 'other' }),
      body: '{"owner_id":"acct_bob_42","owner_id":"other"}',
    }
    const cases: ImpactStep[] = [
      read('null_base', 'setup', '/api/orders/ord_b1', 'user_b', null),
      read('scalar_base', 'setup', '/api/orders/ord_b1', 'user_b', true),
      read('alive_base', 'setup', '/api/me', 'user_b', { status: 'ok' }),
      folded,
    ]
    for (const baseline of cases) {
      const steps = [peerDenied('/api/orders/ord_b1'), baseline, ownOrder]
      assert.equal(
        assessReadDisclosure({ steps, probe: ownOrder, allowSameTenantOrgFields: true }).satisfied,
        false,
        `baseline ${baseline.id} must not confirm`,
      )
    }
  })

  test('clean twin: foreign owner_id differing from probe own baseline or bound to another control confirms', () => {
    const foreignOrder = read('prb', 'probe', '/api/orders/ord_a1', 'user_b', {
      id: 'ord_a1',
      owner_id: 'acct_alice_99',
    })
    const viaDiff = [
      peerDenied('/api/orders/ord_a1'),
      read('self_ctl', 'control', '/api/orders/ord_b1', 'user_b', {
        id: 'ord_b1',
        owner_id: 'acct_bob_42',
      }),
      foreignOrder,
    ]
    assert.equal(
      assessReadDisclosure({ steps: viaDiff, probe: foreignOrder, allowSameTenantOrgFields: true })
        .satisfied,
      true,
    )
    assert.equal(
      assessAuthorizationImpact({ impactClass: 'authorization', steps: viaDiff }).satisfied,
      true,
    )

    const viaSameTargetAbsence = [
      peerDenied('/api/orders/ord_a1'),
      read('self_before', 'control', '/api/orders/ord_a1', 'user_b', { id: 'ord_a1' }),
      foreignOrder,
    ]
    assert.equal(
      assessReadDisclosure({
        steps: viaSameTargetAbsence,
        probe: foreignOrder,
        allowSameTenantOrgFields: true,
      }).satisfied,
      true,
    )
  })

  test('200 semantic error envelope baseline never triggers absentFromBaseline on own order', () => {
    const cases: ImpactStep[] = [
      read('err_rest', 'control', '/api/orders/ord_b1', 'user_b', {
        ok: false,
        error: 'rate_limited',
      }),
      read('err_gql', 'control', '/api/orders/ord_b1', 'user_b', {
        data: null,
        errors: [{ message: 'retry' }],
      }),
    ]
    for (const errBase of cases) {
      const steps = [peerDenied('/api/orders/ord_b1'), errBase, ownOrder]
      assert.equal(
        assessReadDisclosure({ steps, probe: ownOrder, allowSameTenantOrgFields: true }).satisfied,
        false,
        `${errBase.id} must not confirm`,
      )
      assert.equal(
        assessAuthorizationImpact({ impactClass: 'authorization', steps }).satisfied,
        false,
        `${errBase.id} authz must not confirm`,
      )
    }
  })

  test('sibling-object peer control and own-baseline shared org fields never satisfy boundToControl', () => {
    const ownWithOrg = read('prb', 'probe', '/api/orders/ord_b1', 'user_b', {
      id: 'ord_b1',
      tenant_id: 'org_uuid_42',
      owner_id: 'acct_bob_42',
    })
    const peerOwnOrder = read('peer_own', 'control', '/api/orders/ord_c1', 'user_c', {
      id: 'ord_c1',
      tenant_id: 'org_uuid_42',
      owner_id: 'acct_charlie_99',
    })
    const selfBase = read('self_base', 'control', '/api/orders/ord_b0', 'user_b', {
      id: 'ord_b0',
      tenant_id: 'org_uuid_42',
      owner_id: 'acct_bob_42',
    })
    for (const steps of [
      [peerDenied('/api/orders/ord_b1'), peerOwnOrder, selfBase, ownWithOrg],
      [peerDenied('/api/orders/ord_b1'), peerOwnOrder, ownWithOrg],
    ]) {
      assert.equal(
        assessReadDisclosure({ steps, probe: ownWithOrg, allowSameTenantOrgFields: true })
          .satisfied,
        false,
      )
      assert.equal(
        assessAuthorizationImpact({ impactClass: 'authorization', steps }).satisfied,
        false,
      )
    }
  })

  test('whitespace-only handles, denied higher-role controls, and folded probe/control bodies never bind', () => {
    const wsControl = read('ws_ctl', 'control', '/api/orders/ord_b1', '   ', {
      id: 'ord_b1',
      owner_id: 'acct_bob_42',
    })
    const wsProbe = read('prb', 'probe', '/api/orders/ord_b1', '   ', {
      id: 'ord_b1',
      owner_id: 'acct_bob_42',
    })
    const otherOk = read('other_ok', 'control', '/api/orders/ord_b1', 'user_d', {
      id: 'ord_b1',
      owner_id: 'acct_bob_42',
    })
    const adminDenied: ImpactStep = {
      ...read('admin_deny', 'control', '/api/orders/ord_b1', 'admin_c', { error: 'forbidden' }),
      status: 403,
      actor: {
        handle: 'admin_c',
        role: 'admin',
        tenant: 'tenant-a',
        auth: 'bearer',
        sameSite: null,
      },
    }
    const ownAdminSeeded: ImpactStep = {
      ...read('prb', 'probe', '/api/orders/ord_b1', 'user_b', {
        id: 'ord_b1',
        created_by: 'admin',
      }),
      actor: {
        handle: 'user_b',
        role: 'member',
        tenant: 'tenant-a',
        auth: 'bearer',
        sameSite: null,
      },
    }
    const foldedProbe: ImpactStep = {
      ...ownOrder,
      body: '{"id":"ord_b1","owner_id":"user_b","owner_id":"acct_other_99"}',
      json: { id: 'ord_b1', owner_id: 'acct_other_99' },
    }
    const foldedControl: ImpactStep = {
      ...otherOk,
      body: '{"id":"ord_b1","owner_id":"acct_other_99","owner_id":"acct_bob_42"}',
    }
    for (const [label, steps, prb] of [
      [
        'whitespace control handle',
        [peerDenied('/api/orders/ord_b1'), wsControl, ownOrder],
        ownOrder,
      ],
      ['whitespace probe handle', [peerDenied('/api/orders/ord_b1'), otherOk, wsProbe], wsProbe],
      ['denied admin role leak', [adminDenied, ownAdminSeeded], ownAdminSeeded],
      ['folded probe body', [peerDenied('/api/orders/ord_b1'), otherOk, foldedProbe], foldedProbe],
      [
        'folded control body',
        [peerDenied('/api/orders/ord_b1'), foldedControl, ownOrder],
        ownOrder,
      ],
    ] as const) {
      assert.equal(
        assessReadDisclosure({ steps, probe: prb, allowSameTenantOrgFields: true }).satisfied,
        false,
        `${label} must reject`,
      )
    }
  })

  test('clean twin: other principal serving the same target object still confirms boundToControl', () => {
    const foreignOrder = read('prb', 'probe', '/api/orders/ord_a1', 'user_b', {
      id: 'ord_a1',
      owner_id: 'acct_alice_99',
    })
    const victimRead = read('victim_ok', 'control', '/api/orders/ord_a1', 'user_a', {
      id: 'ord_a1',
      owner_id: 'acct_alice_99',
    })
    const steps = [peerDenied('/api/orders/ord_a1'), victimRead, foreignOrder]
    assert.equal(
      assessReadDisclosure({ steps, probe: foreignOrder, allowSameTenantOrgFields: true })
        .satisfied,
      true,
    )
    assert.equal(assessAuthorizationImpact({ impactClass: 'authorization', steps }).satisfied, true)
  })
})
