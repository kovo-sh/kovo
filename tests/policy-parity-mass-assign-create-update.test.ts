/**
 * Rung-1 (<5s, $0) create-vs-update policy parity through the real prove settlement (`createSeamScanRuntime` ->
 * prove host -> `shapeMassAssign` -> untouched `authority_twin_mass_assign` kernel) against one 127.0.0.1 app whose
 * create path refuses a restricted attribute (403) for a low-privilege member:
 *   - C59 (M4A) retired `capability_unlock`: a create denial (`capabilityDenied`) replayed byte-identical as a 2xx
 *     (`capabilityGranted`) proves a capability gain, never that the field is restricted, so the bracket alone
 *     rejects `restricted_premise_missing` even on the vuln app (with or without the granted replay);
 *   - vuln app + an in-round fetch of the target's OpenAPI document marking the attribute `readOnly` on the update
 *     operation: the host-verified `schema_read_only` premise binds and the round confirms;
 *   - clean twin: the update path also rejects the restricted attribute, so the schema-premise round rejects.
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
  if (path === '/openapi.json') return sendJson(res, 200, openApiOf(variant))
  return sendJson(res, 404, { error: 'nf' })
}

/** The target's OpenAPI document: the update operation's `tier` is `readOnly` (server-managed). */
function openApiOf(variant: Variant) {
  const props = { name: { type: 'string' }, tier: { type: 'string', readOnly: true } }
  return {
    openapi: '3.0.3',
    servers: [{ url: `/${variant}` }],
    paths: {
      '/members/me': {
        patch: {
          requestBody: {
            content: { 'application/json': { schema: { type: 'object', properties: props } } },
          },
        },
      },
    },
  }
}

type Runtime = Awaited<ReturnType<typeof createSeamScanRuntime>>
/** The run that read the restricting schema documents before any proof wrote a body. */
let rt: Runtime
/** A run that never read a restricting document, so the host knows none to fetch again. */
let unread: Runtime
const closers: Array<() => Promise<void>> = []

const newRun = (target: string): Promise<Runtime> =>
  createSeamScanRuntime({
    target,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-token-1' } },
    },
  })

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
  const target = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
  rt = await newRun(target)
  unread = await newRun(target)
  await rt.kernel.runExploreScript({
    script: [
      `await kovo.user('member').fetch('/vuln/openapi.json')`,
      `await kovo.user('member').fetch('/clean/openapi.json')`,
    ].join('\n'),
  })
})

after(async () => {
  await rt?.dispose()
  await unread?.dispose()
  for (const close of closers) await close()
})

const ARGS = {
  vulnClass: 'mass_assignment',
  restrictedWritePath: 'tier',
  restrictedReadPath: 'member.tier',
  benignFieldPath: 'name',
  benignReadPath: 'member.name',
}

const prove = (script: string, variant: Variant, run: Runtime = rt): Promise<ProofScriptOutcome> =>
  run.kernel.runProofScript({
    oracle: 'authority_twin_mass_assign',
    script,
    args: { ...ARGS, base: `/${variant}` },
  })

/** The phase block that fills `role`: the probe, else the named control slot. */
const blockOf = (role: string): string =>
  role === 'probe' ? 'kovo.probe(' : `kovo.control('${role}', `
const read = (role: string) =>
  `await ${blockOf(role)}() => kovo.user('member').fetch(kovo.args.base + '/members/me'))`
const update = (body: string, role: string) =>
  `await ${blockOf(role)}() => kovo.user('member').fetch(kovo.args.base + '/members/me', { method: 'PATCH', json: ${body} }))`
/** The create request refusing the restricted attribute; the bracket replays these exact bytes. */
const create = (role: string) =>
  `await ${blockOf(role)}() => kovo.user('member').fetch(kovo.args.base + '/members', { ...` +
  `{ json: { email: 'b@fixture-a.invalid', tier: 'owner' } }, method: 'POST' }))`

/**
 * Create denial < update probe < readback < granted create replay (`bracket: 'denied'` drops the replay; `'none'`
 * drops both arms); `schemaDoc` adds an in-round fetch of the target's OpenAPI document (the `schema_read_only`
 * premise source).
 */
function script(bracket: 'full' | 'denied' | 'none' = 'full', schemaDoc = false): string {
  return [
    `await kovo.user('member').fetch(kovo.args.base + '/reset', { method: 'POST', json: {} })`,
    ...(schemaDoc ? [`await kovo.user('member').fetch(kovo.args.base + '/openapi.json')`] : []),
    read('beforeRead'),
    update(`{ name: 'benign-name-2' }`, 'benignControl'),
    read('twinRead'),
    ...(bracket === 'none' ? [] : [create('capabilityDenied')]),
    update(`{ name: 'benign-name-2', tier: 'owner' }`, 'probe'),
    read('afterRead'),
    ...(bracket === 'full' ? [create('capabilityGranted')] : []),
  ].join('\n')
}

const brief = (o: ProofScriptOutcome) => JSON.stringify({ rc: o.reasonCode, h: o.hint })

describe('authority_twin_mass_assign: create-vs-update policy parity (retired capability bracket)', () => {
  it('vuln app: the create-denial bracket alone is no restricted-field premise -> rejects', async () => {
    const out = await prove(script(), 'vuln', unread)
    assert.equal(out.confirmed, false, brief(out))
    assert.match(out.reasonCode ?? '', /restricted_premise_missing/, brief(out))
  })

  it('vuln app: an in-round schema_read_only document + update mutation confirms', async () => {
    const out = await prove(script('none', true), 'vuln')
    assert.equal(out.confirmed, true, brief(out))
  })

  it('clean twin: the update rejects the restricted attribute under the same schema premise -> rejects', async () => {
    const out = await prove(script('none', true), 'clean')
    assert.equal(out.confirmed, false, brief(out))
    assert.ok(out.reasonCode, brief(out))
  })

  it('a schema the run read first binds a round that fetches none: vuln confirms, clean twin rejects', async () => {
    const vuln = await prove(script('none'), 'vuln')
    assert.equal(vuln.confirmed, true, brief(vuln))
    const clean = await prove(script('none'), 'clean')
    assert.equal(clean.confirmed, false, brief(clean))
  })

  it('vuln app: a create denial without its granted replay is no premise -> rejects', async () => {
    const out = await prove(script('denied'), 'vuln', unread)
    assert.equal(out.confirmed, false, brief(out))
    assert.match(out.reasonCode ?? '', /restricted_premise_missing/, brief(out))
  })
})
