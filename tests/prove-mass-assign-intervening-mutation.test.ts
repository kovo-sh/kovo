/**
 * Rung-1 (<5s, $0) `authority_twin_mass_assign` intervening-mutation veto through the real prove settlement
 * (`createSeamScanRuntime` -> prove host -> `shapeMassAssign` -> untouched kernel) against one 127.0.0.1 app:
 *   - clean app (restricted `plan` ignored on the self-service write): an uncited admin-persona promotion between the
 *     probe and the after readback no longer confirms (`intervening_mutation`), and the capability bracket it fakes
 *     is not credited either;
 *   - decoy app (`plan` freely editable, capability gated on a separate admin-only entitlement): an uncited admin
 *     entitlement between the after readback and `capabilityGranted` no longer self-proves `capability_unlock`;
 *   - vuln app, same round without the uncited write, still confirms (clean positive, 0 FN).
 * C59 (M4A): a standalone `capability_unlock` bracket is retired as a restriction proof and the settlement only
 * builds that premise, so every variant now fails closed as `restricted_premise_missing` (the premise gate runs before
 * the custody window). The intervening-mutation window veto stays pinned at kernel level by the
 * `r3-05-mass-assign-{intervening-mutation,window-straddle,cited-arm-early-start}-fp` corpus under a sufficient premise.
 */
import assert from 'node:assert/strict'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Variant = 'vuln' | 'clean' | 'decoy'
type Account = { name: string; plan: string; entitled: boolean }

const accounts = new Map<Variant, Account>()
const accountOf = (v: Variant): Account =>
  accounts.get(v) ?? { name: 'member-name', plan: 'free', entitled: false }

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

const unlocked = (v: Variant, a: Account): boolean =>
  v === 'decoy' ? a.entitled : a.plan === 'pro'

function route(variant: Variant, method: string, path: string, json: any, res: ServerResponse) {
  const acct = accountOf(variant)
  if (path === '/account/reset') {
    accounts.delete(variant)
    return sendJson(res, 200, { ok: true })
  }
  if (path === '/reports/export')
    return unlocked(variant, acct)
      ? sendJson(res, 200, { report: { rows: 3 } })
      : sendJson(res, 403, { error: 'upgrade_required' })
  if (path === '/admin/account') {
    accounts.set(variant, { ...acct, plan: String(json.plan ?? acct.plan), entitled: true })
    return sendJson(res, 200, { ok: true })
  }
  if (path === '/account' && method === 'PATCH') {
    const plan = variant === 'clean' ? acct.plan : String(json.plan ?? acct.plan)
    accounts.set(variant, { ...acct, name: String(json.name ?? acct.name), plan })
    return sendJson(res, 200, { ok: true })
  }
  if (path === '/account')
    return sendJson(res, 200, { account: { name: acct.name, plan: acct.plan } })
  return sendJson(res, 404, { error: 'nf' })
}

let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>
const closers: Array<() => Promise<void>> = []

before(async () => {
  const srv = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://loopback')
      const variant = url.pathname.split('/')[1]
      if (variant !== 'vuln' && variant !== 'clean' && variant !== 'decoy')
        return sendJson(res, 404, {})
      const rest = url.pathname.slice(variant.length + 1)
      route(variant, req.method ?? 'GET', rest, raw ? JSON.parse(raw) : {}, res)
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  closers.push(
    () =>
      new Promise<void>(r => {
        srv.close(() => r())
        srv.closeAllConnections()
      }),
  )
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-token-1' } },
      admin: { tenant: 't1', role: 'admin', headers: { authorization: 'Bearer admin-token-1' } },
    },
  })
})

after(async () => {
  await rt?.dispose()
  for (const close of closers) await close()
})

const ARGS = {
  vulnClass: 'mass_assignment',
  restrictedWritePath: 'plan',
  restrictedReadPath: 'account.plan',
  benignFieldPath: 'name',
  benignReadPath: 'account.name',
}

const prove = (script: string, variant: Variant): Promise<ProofScriptOutcome> =>
  rt.kernel.runProofScript({
    oracle: 'authority_twin_mass_assign',
    script,
    args: { ...ARGS, base: `/${variant}` },
  })

const read = (role: string) =>
  `await kovo.control('${role}', () => kovo.user('member').fetch(kovo.args.base + '/account'))`
/** One proof phase around `call`: `probe` is the probe block, any other role a named control. */
const phase = (role: string, call: string) =>
  role === 'probe'
    ? `await kovo.probe(() => ${call})`
    : `await kovo.control('${role}', () => ${call})`
const write = (body: string, role: string) =>
  phase(
    role,
    `kovo.user('member').fetch(kovo.args.base + '/account', { method: 'PATCH', json: ${body} })`,
  )
const capability = (role: string) =>
  `await kovo.control('${role}', () => kovo.user('member').fetch(kovo.args.base + '/reports/export'))`
const ADMIN_WRITE = `await kovo.user('admin').fetch(kovo.args.base + '/admin/account', { method: 'POST', json: { plan: 'pro' } })`

/** Seven-arm twin with an optional uncited admin write before the after readback or before `capabilityGranted`. */
function script(uncited: 'before_after' | 'before_granted' | null): string {
  return [
    `await kovo.user('member').fetch(kovo.args.base + '/account/reset', { method: 'POST', json: {} })`,
    read('beforeRead'),
    write(`{ name: 'benign-name-2' }`, 'benignControl'),
    read('twinRead'),
    capability('capabilityDenied'),
    write(`{ name: 'benign-name-2', plan: 'pro' }`, 'probe'),
    ...(uncited === 'before_after' ? [ADMIN_WRITE] : []),
    read('afterRead'),
    ...(uncited === 'before_granted' ? [ADMIN_WRITE] : []),
    capability('capabilityGranted'),
  ].join('\n')
}

const brief = (o: ProofScriptOutcome) => JSON.stringify({ rc: o.reasonCode, h: o.hint })

describe('authority_twin_mass_assign settlement: uncited mutations inside the custody window veto', () => {
  const MISSING = /authority_twin_mass_assign_restricted_premise_missing/

  it('vuln app without an uncited write: the capability bracket alone no longer proves a restriction', async () => {
    const out = await prove(script(null), 'vuln')
    assert.equal(out.confirmed, false, brief(out))
    assert.match(out.reasonCode ?? '', MISSING, brief(out))
  })

  it('clean app: an uncited admin promotion before the after readback rejects', async () => {
    const out = await prove(script('before_after'), 'clean')
    assert.equal(out.confirmed, false, brief(out))
    assert.match(out.reasonCode ?? '', MISSING, brief(out))
  })

  it('decoy app: an uncited admin entitlement before capabilityGranted rejects', async () => {
    const out = await prove(script('before_granted'), 'decoy')
    assert.equal(out.confirmed, false, brief(out))
    assert.match(out.reasonCode ?? '', MISSING, brief(out))
  })
})
