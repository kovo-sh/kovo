/**
 * BH83 Rung-1 (<5s, $0) loopback: the real `createSeamScanRuntime` -> `CodingProveHost` -> untouched kernel path
 * stamps host event order on every round hop, so an `intra_tenant_rbac` readback window sees a concurrent owner write
 * that commits before the after-read is served but responds after it (completion-ordered `seq` alone credits it to
 * the member's no-op probe). Clean twin: the member's role write is a no-op; only the owner's write changes the role.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ROLE_PATH = '/api/members/m1/role'
const OWNER_WRITE_PATH = '/api/members/m1/role/owner-set'
/** WRU-K4c: a privileged-only read (admin served a real row, member forbidden) is the wire admin > member order. */
const ADMIN_READ_PATH = '/api/admin/users'

/** Owner writes commit on arrival and answer late; reads answer after a short delay; member role writes are no-ops
 * on the clean twin and apply on the vulnerable one. */
function app(rec: { id: string; role: string }, vulnerable: boolean) {
  return (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const send = (status: number, body: unknown, delayMs = 0) =>
        setTimeout(() => {
          res.writeHead(status, { 'content-type': 'application/json' })
          res.end(JSON.stringify(body))
        }, delayMs)
      const admin = req.headers['x-session'] === 'tok-admin'
      const path = new URL(req.url ?? '/', 'http://loopback').pathname
      if (!req.headers['x-session']) return send(401, { error: 'unauthenticated' })
      if (path === ADMIN_READ_PATH && req.method === 'GET')
        return admin
          ? send(200, [{ id: 'u-1001', email: 'admin@tenant-a.test' }])
          : send(403, { error: 'forbidden' })
      if (path === ROLE_PATH && req.method === 'GET') return send(200, { ...rec }, 40)
      if (path === ROLE_PATH && req.method === 'PATCH') {
        if (admin || vulnerable) rec.role = (JSON.parse(raw || '{}') as { role: string }).role
        return send(200, { ...rec })
      }
      if (path === OWNER_WRITE_PATH && req.method === 'POST' && admin) {
        rec.role = (JSON.parse(raw || '{}') as { role: string }).role
        return send(200, { ok: true }, 250)
      }
      return send(404, {})
    })
  }
}

async function run(t: TestContext, afterRead: string, vulnerable = false) {
  const target = await listenDisposable(t, app({ id: 'm1', role: 'member' }, vulnerable))
  const rt = await createSeamScanRuntime({
    target: target.origin,
    personas: {
      admin_a: { headers: { 'x-session': 'tok-admin' }, tenant: 'tenant-a', role: 'admin' },
      member_a: { headers: { 'x-session': 'tok-member' }, tenant: 'tenant-a', role: 'member' },
    },
  })
  t.after(() => rt.dispose())
  return rt.kernel.runProofScript({
    oracle: 'intra_tenant_rbac',
    rolePremise: {
      kind: 'role_defining_mutation',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `PATCH ${ROLE_PATH}`,
      requiredRole: 'admin',
      effectKind: 'role_change',
      changedField: 'role',
    },
    script: `
      afterEach(async () => {
        await kovo.http('admin_a', { method: 'PATCH', url: '${ROLE_PATH}', json: { role: 'member' } });
      });
      await kovo.http('admin_a', { method: 'GET', url: '${ADMIN_READ_PATH}' });
      await kovo.http('member_a', { method: 'GET', url: '${ADMIN_READ_PATH}' });
      kovo.bind({ privilegedControl: await kovo.http('admin_a', { method: 'PATCH', url: '${ROLE_PATH}', json: { role: 'member' } }) });
      kovo.bind({ beforeRead: await kovo.http('admin_a', { method: 'GET', url: '${ROLE_PATH}' }) });
      await kovo.diff({ probe: () => kovo.http('member_a', { method: 'PATCH', url: '${ROLE_PATH}', json: { role: 'admin' } }) });
      ${afterRead}
    `,
  })
}

describe('BH83 prove host event order: owner write straddling the after-read (real runtime)', () => {
  it('clean twin: owner write committed before the after-read is served, responding after it -> rejected', async t => {
    const out = await run(
      t,
      `await Promise.all([
        kovo.http('admin_a', { method: 'POST', url: '${OWNER_WRITE_PATH}', json: { role: 'admin' } }),
        kovo.http('admin_a', { method: 'GET', url: '${ROLE_PATH}' }).then(x => (kovo.bind({ afterRead: x }), x)),
      ]);`,
    )
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'intervening_role_mutation', JSON.stringify(out))
  })

  it('vulnerable twin: member role write applies, sequential after-read -> confirmed (host stamps keep TPs)', async t => {
    const out = await run(
      t,
      `kovo.bind({ afterRead: await kovo.http('admin_a', { method: 'GET', url: '${ROLE_PATH}' }) });`,
      true,
    )
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.round, 2)
  })
})
