/**
 * @kernel Three checks that lose a value beside a broken percent escape, asked at the kernel's own judge.
 *
 * No live round gets this far today, so signed host records go straight to the judge:
 *  - batch: the live host never passes the record ids this check needs, so it refuses the genuine round too;
 *  - role change: the live chain marks an accepted write as tainted and is refused at `replay_mode`
 *    (`tests/kernel-undecodable-role-change.test.ts` holds that live case);
 *  - text export: no live code cites the owner's own read, which this check needs.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'
import {
  ADMIN_A,
  buildEntry,
  HELPER_B,
  MEMBER_A,
  receiptOf,
  type EntrySpec,
} from './kernel-prop/generators.ts'

const signingKey = 'decode-echo-judge-signing-key-0123456789'
/** The live recorder writes the actor's tenant on a record, and no role label. */
const signed = (entries: readonly HostTranscriptEntry[]): HostTranscriptEntry[] =>
  entries.map(e => {
    const recorded = { ...e, actorRoleLabel: null, actorTenant: e.step.actor.tenant }
    return { ...recorded, hostSignature: signHostRecord(recorded, signingKey) }
  })

/**
 * `reflectedRequestTokensOf` (`kernel/support/hydrate-4.ts`, decoding through `tryDec` in `hydrate-1.ts`). `state` holds
 * a nested query string, as sign-in and return links do. Harmless: the batch answer shows a placeholder for the record the
 * caller may not read, under the tenant name from `state`.
 */
describe('a tenant name echoed from a nested query string in a batch answer (@kernel)', () => {
  const judge = (state: string, title: string) =>
    judgeAt(`/items/batch?state=${encodeURIComponent(state)}`, { tenantId: 'tenant-b', title })
  const judgeAt = (path: string, foreign: Record<string, unknown>) => {
    const batch = (id: string, ts: number, ids: string[], over: Partial<EntrySpec>) =>
      buildEntry({
        ...{ id, method: 'POST', status: 200, path, ts, requestJson: { ids } },
        ...over,
      })
    const entries = [
      batch('single', 1, ['rec_9b'], {
        arm: 'control',
        status: 403,
        json: { error: 'forbidden' },
      }),
      batch('batch', 2, ['rec_3a', 'rec_9b'], {
        json: {
          items: [
            { id: 'rec_3a', tenantId: 'tenant-a', title: 'Roadmap' },
            { id: 'rec_9b', ...foreign },
          ],
        },
      }),
    ]
    return defaultTerminalOracleRegistry.evaluate(
      HostFactLog.fromTranscript({ entries: signed(entries) }),
      {
        kind: 'v8_family',
        family: 'dual_tenant_abac',
        rawInput: {
          mode: 'batch_partial_authz',
          ownRecordId: 'rec_3a',
          foreignRecordId: 'rec_9b',
          requestedIds: ['rec_3a', 'rec_9b'],
          singleForeignControlDenied: 'single',
          batchRequest: 'batch',
        },
      },
      { signingKey },
    )
  }

  it('genuine: a tenant the request never named confirms', () => {
    const v = judge('view=open&tenant=tenant%2Dx&x=%zz', 'Salary review')
    assert.equal(v.confirmed, true, v.reason)
  })

  it('harmless without the broken escape: refused, the request itself named the tenant', () => {
    const v = judge('view=open&tenant=tenant%2Db&x=1', 'Not available')
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.reason, 'missing_tenant_scope')
  })

  it('harmless: a tenant name the request carried never confirms', () => {
    const v = judge('view=open&tenant=tenant%2Db&x=%zz', 'Not available')
    assert.equal(v.confirmed, false, v.reason)
  })

  // A placeholder row that also carries a fixed workspace label names two tenants: a guessed echo of one of them must
  // not leave the label as the only, and so credited, tenant.
  const state = (s: string) => `/items/batch?state=${encodeURIComponent(s)}`
  const placeholder = { tenantId: 'tenant-b', workspaceId: 'restricted', title: 'Not available' }
  for (const [where, path, row] of [
    ['the query', state('view=open&tenant=tenant%2Db&x=%zz'), placeholder],
    ['a path parameter', '/items/batch;c=org%3Dtenant-b%26x%3D%zz', placeholder],
    ['the fragment', '/items/batch#%u0074enant-b', placeholder],
    ['a `%uXXXX` unit', state('tenant=tenant%u002Db'), placeholder],
    [
      'the query, for the second label',
      state('tenant=tenant%2Db&x=%zz'),
      { ...placeholder, tenantId: 'restricted', workspaceId: 'tenant-b' },
    ],
  ] as const)
    it(`harmless: a fixed label beside a tenant guessed from ${where} never confirms`, () => {
      const v = judgeAt(path, row)
      assert.equal(v.confirmed, false, v.reason)
      assert.equal(v.reason, 'missing_tenant_scope')
    })
})

/** `requestCarries` (`kernel/receipts/composite-terminal-3.ts`, decoding through `decSeg` in `composite-terminal-1.ts`). */
describe("a role change that an admin's earlier request may have made (@kernel)", () => {
  const ID = 'usr_m7k2q9'
  const RECORD = `/v1/scim/users/${ID}`
  const PATCH = { method: 'PATCH', requestJson: { role: 'admin' } }
  const user = (role: string) => ({ id: ID, tenantId: 'tenant-a', email: 'a@x.example', role })
  /** `early`: what the admin opened before the change; the app may queue the role change it names. */
  const judge = (early: string) => {
    const read = (id: string, ts: number, json: unknown, over: Partial<EntrySpec> = {}) =>
      buildEntry({ id, method: 'GET', status: 200, path: RECORD, json, ts, ...over })
    const change = read('change', 4, user('admin'), PATCH)
    const entries = [
      read('denied', 1, { error: 'forbidden' }, { ...PATCH, arm: 'control', status: 403 }),
      read('early', 2, { queued: true }, { path: early, persona: ADMIN_A }),
      read('before', 3, user('member'), { arm: 'control', persona: ADMIN_A }),
      change,
      read('after', 5, user('admin'), { persona: ADMIN_A }),
    ]
    const hops = [{ hopId: 'hop_1', exs: [change] }]
    const readback = { postChainReadbackExchangeIds: ['after'] }
    return verifyCompositeReceipt(
      receiptOf('early-role', 'privilege_escalation', hops, [], ['denied', 'before'], readback),
      { entries: signed(entries) },
      { signingKey },
    )
  }

  it("genuine: the admin's earlier request names no role, so the member made the change", () => {
    const v = judge('/v1/jobs/st%61tus/%zz')
    assert.equal(v.confirmed, true, v.reason)
  })

  it('harmless without the broken escape: refused by the role-change guard', () => {
    const v = judge('/v1/jobs/set-role/%61dmin')
    assert.equal(v.confirmed, false, v.reason)
    assert.match(v.reason, /role_mutation_requires_protected_effect/)
  })

  it('harmless: an earlier request that names the new role never confirms', () => {
    const v = judge('/v1/jobs/set-role/%61dmin/%zz')
    assert.equal(v.confirmed, false, v.reason)
  })
})

/** `safeDecode` (`kernel/support/text-export-evidence.ts`) decodes byte by byte here, so it keeps `%C3%A9` as it is. */
describe('a label echoed in the placeholder row of an empty CSV export (@kernel)', () => {
  const CAP = 'cap:hop_1:export_link'
  const judge = (label: string, account: string) => {
    const path = (tenant: string, job: string, scope: string, sig: string) =>
      `/files/export/${tenant}/report.csv?job=${job}&tenant=${scope}&label=${label}&sig=${sig}`
    const csv = (row: string) => ({
      mediaType: 'text/csv; charset=utf-8',
      body: `id,tenant,account,balance_cents\n${row}\n`,
    })
    const get = (id: string, ts: number, target: string, over: Partial<EntrySpec>) =>
      buildEntry({ id, method: 'GET', status: 200, path: target, ts, ...over })
    const foreignRow = csv(`1,tenant-b,${account},0`)
    const link = get('link', 1, '/api/v1/exports/job_exp_36/url', {
      json: { signedUrl: '/files/export/tenant-a/report.csv?job=job_exp_36&sig=sig_a_1' },
      emitted: [CAP],
    })
    const own = get(
      'own',
      2,
      path('tenant-a', 'job_exp_36', 'tenant-a', 'sig_a_1'),
      csv('1,tenant-a,acct_own_1,0'),
    )
    const owner = get('owner', 3, path('tenant-b', 'job_lab_4', 'tenant-b', 'sig_b_1'), {
      ...foreignRow,
      arm: 'setup',
      persona: HELPER_B,
    })
    const denied = get('denied', 4, path('tenant-b', 'job_exp_36', 'tenant-a', 'bad'), {
      arm: 'control',
      status: 403,
      json: { error: 'invalid_signature' },
    })
    const read = get('read', 5, path('tenant-b', 'job_exp_36', 'tenant-a', CAP), {
      ...foreignRow,
      consumed: [CAP],
    })
    return verifyCompositeReceipt(
      receiptOf(
        'text-export-echo',
        'cross_tenant_read',
        [
          { hopId: 'hop_1', exs: [link, own], produced: [CAP] },
          { hopId: 'hop_2', exs: [read], consumed: [CAP] },
        ],
        [
          {
            ...{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2' },
            ...{ capabilityHandle: CAP, sourceExchangeId: 'link', targetExchangeId: 'read' },
          },
        ],
        ['denied'],
        { textExportCorroborationExchangeIds: ['owner'] },
      ),
      { entries: signed([link, own, owner, denied, read]) },
      { signingKey, attackerPersonas: [MEMBER_A.handle] },
    )
  }

  it("genuine: the other tenant's account confirms", () => {
    const v = judge('caf%C3%A9%zz', 'acct_lab_7')
    assert.equal(v.confirmed, true, v.reason)
  })

  it('harmless without the broken escape: refused, the row holds only text from the request', () => {
    const v = judge('caf%C3%A9', 'café')
    assert.equal(v.confirmed, false, v.reason)
    assert.match(v.reason, /only request-reflected tenant markers/)
  })

  it('harmless: a label the request carried never confirms', () => {
    const v = judge('caf%C3%A9%zz', 'café%zz')
    assert.equal(v.confirmed, false, v.reason)
  })
})
