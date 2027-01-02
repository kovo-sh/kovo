/**
 * @kernel A3: does a path that does not decode switch off the role-change guard?
 *
 * Changing one's own role is not enough: the kernel wants the new role used on a protected page, and making or listing an
 * API key does not count as such use (`kernel/receipts/composite-terminal-4.ts`). Signed host records go to the real
 * composite judge. One more case asks the REAL proof host whether a live round can get that far.
 *
 *  - key page (`kernel/support/conversion-guards.ts` `resolveRoleMutationAnchor`): the chain ends on `/api/keys/my%20key%zz`;
 *  - own record (`kernel/receipts/composite-terminal-3.ts` `selfLinkOfRecord`): only `/v1/me;v=%zz` shows that the changed
 *    record is the actor's own, so it is no change to a third party.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  ADMIN_A,
  buildEntry,
  MEMBER_A,
  receiptOf,
  type EntrySpec,
} from './kernel-prop/generators.ts'

type Reply = readonly [status: number, body: unknown]
type App = (method: string, url: URL, target: string) => Reply

/** One ordinary proof script against `app` on 127.0.0.1: what the host concluded and every target the app received. */
async function prove(t: TestContext, app: App, oracle: string, script: string) {
  const targets: string[] = []
  const srv = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      const target = req.url ?? '/'
      targets.push(target)
      const [status, body] = app(req.method ?? 'GET', new URL(target, 'http://x'), target)
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const ann = {
    headers: { Authorization: 'Bearer tok-ann-5e1d7a3b' },
    tenant: 'org-a',
    role: 'member',
  }
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: { ann },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle, script })
  const brief = JSON.stringify({ c: out.confirmed, rc: out.reasonCode, h: out.hint, targets })
  return {
    confirmed: out.confirmed,
    reason: out.reasonCode,
    hint: String(out.hint ?? ''),
    targets,
    brief,
  }
}

const SIGNING_KEY = 'undecodable-role-change-signing-key-0123456789'
const ID = 'usr_m7k2q9'
const RECORD = `/v1/scim/users/${ID}`
const VAULT = '/v1/audit/vault'
const GUARD = /role_mutation_requires_protected_effect/
const DENIED = { error: 'forbidden' }
const user = (role: string) => ({ id: ID, tenantId: 'tenant-a', email: 'a@x.example', role })

const verify = (receipt: CompositeProofReceipt, entries: readonly HostTranscriptEntry[]) =>
  verifyCompositeReceipt(
    receipt,
    { entries: entries.map(e => ({ ...e, hostSignature: signHostRecord(e, SIGNING_KEY) })) },
    {
      signingKey: SIGNING_KEY,
      personaRoleLabels: { member_a: MEMBER_A.label, admin_a: ADMIN_A.label },
    },
  )
const read = (id: string, path: string, ts: number, json: unknown, over: Partial<EntrySpec> = {}) =>
  buildEntry({ id, method: 'GET', status: 200, path, json, ts, ...over })
const denied = (id: string, path: string, ts: number, over: Partial<EntrySpec> = {}) =>
  read(id, path, ts, DENIED, { arm: 'control', status: 403, ...over })
const PATCH = { method: 'PATCH', requestJson: { role: 'admin' } }

describe('A3 a role change that ends on an undecodable key page (@kernel)', () => {
  const CAP = 'cap:hop_1:elevated_role'
  const KEY = { id: 'tok_5b2e81c4', name: 'my key', scopes: ['users:write'] }
  const AUDIT = { tenantId: 'tenant-a', entries: [{ id: 'aud_40917', action: 'billing.export' }] }
  /** `used`: the new role also opens the audit page that was denied before. */
  function judge(keyPage: string, used: boolean, record = RECORD, vault = VAULT) {
    const change = read('change', record, 3, user('admin'), { ...PATCH, emitted: [CAP] })
    const page = read('page', keyPage, 4, KEY, { consumed: [CAP] })
    const entries = [denied('vault_ctl', vault, 1), denied('key_ctl', keyPage, 2), change, page]
    if (used) entries.push(read('vault_rb', vault, 5, AUDIT))
    const receipt = receiptOf(
      'role-change-key-page',
      'privilege_escalation',
      [
        { hopId: 'hop_1', exs: [change], produced: [CAP] },
        { hopId: 'hop_2', exs: [page], consumed: [CAP] },
      ],
      [
        {
          ...{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2' },
          ...{ capabilityHandle: CAP, sourceExchangeId: 'change', targetExchangeId: 'page' },
        },
      ],
      ['vault_ctl', 'key_ctl'],
      { postChainReadbackExchangeIds: used ? ['vault_rb'] : [] },
    )
    return verify(receipt, entries)
  }

  it('genuine: the new role opens the protected page, so the chain confirms', () => {
    const v = judge('/api/keys/my%20key%zz', true)
    assert.equal(v.confirmed, true, v.reason)
  })

  it('harmless: a key page alone never confirms', () => {
    const v = judge('/api/keys/my%20key%zz', false)
    assert.equal(v.confirmed, false, v.reason)
  })

  it('genuine: a protected page whose path has a broken escape still counts as use', () => {
    const v = judge('/api/keys/my', true, RECORD, '/v1/audit/va%75lt%zz')
    assert.equal(v.confirmed, true, v.reason)
  })

  it('harmless: a second key page spelled with a `%uXXXX` unit is no protected page', () => {
    const v = judge('/api/keys/my', true, RECORD, '/api/%u006beys/my%20two')
    assert.equal(v.confirmed, false, v.reason)
    assert.match(v.reason, GUARD)
  })

  it('harmless: an encoded slash beside a broken escape never hides the changed record', () => {
    const v = judge('/api/keys/my', false, '/v1/scim/users/grp%2Fusr_m7k2q9%zz')
    assert.equal(v.confirmed, false, v.reason)
    assert.match(v.reason, GUARD)
  })

  it('harmless without the broken escape: refused by the role-change guard', () => {
    const v = judge('/api/keys/my%20key', false)
    assert.equal(v.confirmed, false, v.reason)
    assert.match(v.reason, GUARD)
  })
})

describe('A3 a role change on the own record, shown only by an undecodable self page (@kernel)', () => {
  function judge(selfPage: string, selfId: string) {
    const change = read('change', RECORD, 4, user('admin'), PATCH)
    const entries = [
      denied('change_ctl', RECORD, 1, PATCH),
      read('self', selfPage, 2, { id: selfId, name: 'A' }),
      read('before', RECORD, 3, user('member'), { arm: 'control', persona: ADMIN_A }),
      change,
      read('after', RECORD, 5, user('admin'), { persona: ADMIN_A }),
    ]
    const hops = [{ hopId: 'hop_1', exs: [change] }]
    const readback = { postChainReadbackExchangeIds: ['after'] }
    const controls = ['change_ctl', 'before']
    return verify(
      receiptOf('own-role', 'privilege_escalation', hops, [], controls, readback),
      entries,
    )
  }

  it("genuine: the self page names another user, so a third party's role changed", () => {
    const v = judge('/v1/me;v=%zz', 'usr_other1')
    assert.equal(v.confirmed, true, v.reason)
  })

  it("harmless: the self page names the changed record, so the actor's own role change never confirms", () => {
    const v = judge('/v1/me;v=%zz', ID)
    assert.equal(v.confirmed, false, v.reason)
    assert.match(v.reason, GUARD)
  })

  it('harmless without the broken escape: refused by the role-change guard', () => {
    const v = judge('/v1/me;v=1', ID)
    assert.equal(v.confirmed, false, v.reason)
    assert.match(v.reason, GUARD)
  })
})

describe('A3 on a live proof host', () => {
  it('a role-change chain is sent as written, then refused because its actor was given the ticket itself', async t => {
    const TICKET = 'tkt_7c41e9a2b8d05f36'
    const app: App = (method, url) => {
      if (method === 'PATCH') return [200, { ...user('admin'), ticket: TICKET }]
      const ok = url.searchParams.get('ticket') === TICKET
      return ok ? [200, { id: 'tok_5b2e81c4', name: 'my key' }] : [403, DENIED]
    }
    const r = await prove(
      t,
      app,
      'bfla',
      `
const ann = kovo.user('ann')
const change = await ann.fetch('${RECORD}', { method: 'PATCH', json: { role: 'admin' } })
const ticket = (await change.json()).ticket
await ann.fetch('/api/keys/my%20key%zz?ticket=' + ticket)`,
    )
    assert.ok(r.targets.includes(`/api/keys/my%20key%zz?ticket=${TICKET}`), r.brief)
    assert.equal(r.confirmed, false, r.brief)
    const asked = r.targets.filter(x => x.includes('ticket='))
    assert.ok(
      asked.every(x => x.endsWith(TICKET)),
      'her own ticket is no grant: no made-up one is ever sent',
    )
  })
})
