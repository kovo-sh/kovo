/**
 * Rung-1 (<5s, $0) create-vs-update policy parity through the real prove settlement (`createSeamScanRuntime` ->
 * prove host -> `shapeMassAssign` -> untouched `authority_twin_mass_assign` kernel) against one 127.0.0.1 app whose
 * create path refuses a restricted attribute (403) for a low-privilege member:
 *   - vuln app: the update path persists the same restricted attribute; the create denial (`capabilityDenied`, a
 *     non-probe operation) replayed byte-identical after the update is granted (`capabilityGranted`), so the
 *     `capability_unlock` premise binds the create denial to the update probe and the round confirms;
 *   - clean twin: BOTH create and update reject the restricted attribute, so the same round rejects fail-closed;
 *   - a create denial without its granted replay is no restricted-field premise (fails closed).
 */
import assert from 'node:assert/strict'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Variant = 'vuln' | 'clean'
type Member = { name: string; tier: string }

const selves = new Map<Variant, Member>()
const selfOf = (v: Variant): Member => selves.get(v) ?? { name: 'member-name', tier: 'viewer' }

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

function route(variant: Variant, method: string, path: string, json: any, res: ServerResponse) {
  const me = selfOf(variant)
  if (path === '/reset') {
    selves.delete(variant)
    return sendJson(res, 200, { ok: true })
  }
  // Create path: the policy refuses an owner-tier member unless the caller already holds the owner tier.
  if (path === '/members' && method === 'POST') {
    if (json.tier === 'owner' && me.tier !== 'owner')
      return sendJson(res, 403, { error: 'policy_denied' })
    return sendJson(res, 201, { id: 'member-b7f3c2', tier: String(json.tier ?? 'viewer') })
  }
  // Update path: the vuln app forgets the create policy; the clean twin enforces it on update too.
  if (path === '/members/me' && method === 'PATCH') {
    if (variant === 'clean' && json.tier !== undefined && json.tier !== me.tier)
      return sendJson(res, 403, { error: 'policy_denied' })
    selves.set(variant, {
      name: String(json.name ?? me.name),
      tier: String(json.tier ?? me.tier),
    })
    return sendJson(res, 200, { ok: true })
  }
  if (path === '/members/me') return sendJson(res, 200, { member: { ...me } })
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
      if (variant !== 'vuln' && variant !== 'clean') return sendJson(res, 404, {})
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
    },
  })
})

after(async () => {
  await rt?.dispose()
  for (const close of closers) await close()
})

const ARGS = {
  vulnClass: 'mass_assignment',
  restrictedWritePath: 'tier',
  restrictedReadPath: 'member.tier',
  benignFieldPath: 'name',
  benignReadPath: 'member.name',
}

const prove = (script: string, variant: Variant): Promise<ProofScriptOutcome> =>
  rt.kernel.runProofScript({
    oracle: 'authority_twin_mass_assign',
    script,
    args: { ...ARGS, base: `/${variant}` },
  })

const read = (role: string) =>
  `await kovo.get('member', kovo.args.base + '/members/me', { role: '${role}' })`
const update = (body: string, role: string) =>
  `await kovo.patch('member', kovo.args.base + '/members/me', { json: ${body}, role: '${role}' })`
/** The create request refusing the restricted attribute; the bracket replays these exact bytes. */
const create = (role: string) =>
  `await kovo.post('member', kovo.args.base + '/members', ` +
  `{ json: { email: 'b@fixture-a.invalid', tier: 'owner' }, role: '${role}' })`

/** Create denial < update probe < readback < granted create replay (`granted: false` drops the replay). */
function script(granted = true): string {
  return [
    `await kovo.post('member', kovo.args.base + '/reset', { json: {} })`,
    read('beforeRead'),
    update(`{ name: 'benign-name-2' }`, 'benignControl'),
    read('twinRead'),
    create('capabilityDenied'),
    update(`{ name: 'benign-name-2', tier: 'owner' }`, 'probe'),
    read('afterRead'),
    ...(granted ? [create('capabilityGranted')] : []),
  ].join('\n')
}

const brief = (o: ProofScriptOutcome) => JSON.stringify({ rc: o.reasonCode, h: o.hint })

describe('authority_twin_mass_assign: create-vs-update policy parity via the capability bracket', () => {
  it('vuln app: create denial + update mutation of the same restricted attribute confirms', async () => {
    const out = await prove(script(), 'vuln')
    assert.equal(out.confirmed, true, brief(out))
  })

  it('clean twin: create and update both reject the restricted attribute -> rejects', async () => {
    const out = await prove(script(), 'clean')
    assert.equal(out.confirmed, false, brief(out))
    assert.ok(out.reasonCode, brief(out))
  })

  it('vuln app: a create denial without its granted replay is no premise -> rejects', async () => {
    const out = await prove(script(false), 'vuln')
    assert.equal(out.confirmed, false, brief(out))
    assert.match(out.reasonCode ?? '', /restricted_premise_missing/, brief(out))
  })
})
