/**
 * Raw structural facts on the two most frequent prove rejections, against 127.0.0.1 loopback apps (no LLM, no Docker):
 *   - `missing_role_restriction_premise` names the first live-premise check that failed (`unresolved=`), never a
 *     script-declared premise; a read probe below a denied parent does not broker a retired parent-gate sandwich and
 *     fails closed with the framing diagnostic; a valid sibling denial witness still confirms;
 *   - `missing_host_victim_canary` rejects an integer-id probe with no mint, naming the mint for an object the round
 *     created and the read-only pivot (whose oracle routes) for a seeded one; a minted canary written by the victim
 *     tenant in a 2xx setup binds and confirms.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

function json(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

async function listen(
  handle: (req: IncomingMessage, res: ServerResponse, body: string) => void,
): Promise<string> {
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  disposers.push(() => new Promise<void>(resolve => srv.close(() => resolve())))
  return `http://127.0.0.1:${addr.port}`
}

/** C50: a vault-attested JWT bearer whose RFC 7519 `sub` is the persona's app user id (its custody anchor). */
const subjectJwt = (sub: string): string =>
  [{ alg: 'none', typ: 'JWT' }, { sub }]
    .map(part => Buffer.from(JSON.stringify(part)).toString('base64url'))
    .concat('kovo-fixture-signature')
    .join('.')
const BEARER = {
  owner: `Bearer ${subjectJwt('u_owner7')}`,
  member: `Bearer ${subjectJwt('u_member7')}`,
  viewer: `Bearer ${subjectJwt('u_viewer7')}`,
} as const

/** One-tenant projects app: only the owner reads a project; anyone in the tenant may PUT its settings (vulnerable). */
async function rbacHarness() {
  const sessions: Readonly<Record<string, string>> = {
    [BEARER.owner]: 'owner',
    [BEARER.member]: 'member',
    [BEARER.viewer]: 'viewer',
  }
  const project = { id: 'p_owner_99', title: 'seed' }
  let enforce = false
  const origin = await listen((req, res, body) => {
    const who = sessions[String(req.headers.authorization ?? '')]
    const path = new URL(req.url ?? '/', 'http://loopback').pathname
    if (!who) return json(res, 401, { error: 'unauthorized' })
    if (path === '/api/me') return json(res, 200, { id: `u_${who}7`, email: `${who}@example.test` })
    if (path === '/api/projects/p_owner_99' && req.method === 'GET')
      return who === 'owner' ? json(res, 200, project) : json(res, 403, { error: 'forbidden' })
    // A tenant-wide read below no denied parent: its probe binds no parent read gate (framing diagnostic only).
    if (path === '/api/projects' && req.method === 'GET') return json(res, 200, { count: 1 })
    if (path === '/api/projects/p_owner_99/settings' && req.method === 'GET')
      return json(res, 200, { id: project.id, title: project.title })
    if (path === '/api/projects/p_owner_99/settings' && req.method === 'PUT') {
      if (enforce && who !== 'owner') return json(res, 403, { error: 'forbidden' })
      project.title = String((JSON.parse(body || '{}') as { title?: unknown }).title ?? '')
      return json(res, 200, { ok: true, id: project.id })
    }
    json(res, 404, { error: 'not_found' })
  })
  // A credential header, so the live denial ledger's non-credential header parity pairs the personas; its JWT `sub`
  // is the custody anchor that attests the member's `/api/me` self read (C50: no key-name self-identity).
  const persona = (bearer: string, role: string) => ({
    headers: { authorization: bearer },
    tenant: 'tenant-a',
    role,
  })
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: {
      owner: persona(BEARER.owner, 'owner'),
      member: persona(BEARER.member, 'member'),
      viewer: persona(BEARER.viewer, 'member'),
    },
  })
  disposers.push(() => rt.dispose())
  return {
    enforce: () => (enforce = true),
    prove: (script: string) => rt.kernel.runProofScript({ oracle: 'intra_tenant_rbac', script }),
  }
}

/** Witness: owner 2xx + `denied` 403 on the sibling GET, then the denied persona's active-session GET. */
const witness = (denied: string) => `
  await kovo.user('owner').fetch('/api/projects/p_owner_99');
  await kovo.user('${denied}').fetch('/api/projects/p_owner_99');
  await kovo.user('${denied}').fetch('/api/me');
`
const MUTATING_PROBE = `
  const mark = kovo.mint('mutationCanary');
  await kovo.control('privilegedControl', () => kovo.user('owner').fetch('/api/projects/p_owner_99/settings', {
    method: 'PUT',
    json: { title: 'owner-set' },
  }));
  await kovo.probe(() => kovo.user('member').fetch('/api/projects/p_owner_99/settings', {
    method: 'PUT',
    json: { title: mark },
  }), { observe: () => kovo.user('owner').fetch('/api/projects/p_owner_99') });
`

describe('an open role policy names raw facts only (no recipe prose)', () => {
  const assertOpen = (
    out: Awaited<ReturnType<Awaited<ReturnType<typeof rbacHarness>>['prove']>>,
  ) => {
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.doesNotMatch(
      out.hint ?? '',
      /white-box guard premise|stop retrying|pursue|cannot confirm|declared rolePremise/,
    )
  }

  it('a read probe below a denied parent sends no further owner or re-denial read of the parent', async () => {
    const { prove } = await rbacHarness()
    const out = await prove(`${witness('member')}
      await kovo.control('privilegedControl', () => kovo.user('owner').fetch('/api/projects/p_owner_99/settings'));
      await kovo.probe(() => kovo.user('member').fetch('/api/projects/p_owner_99/settings'));
    `)
    const trace = out.trace ?? []
    const probeAt = trace.findIndex(t =>
      t.includes(' member [probe] GET /api/projects/p_owner_99/settings -> 200 '),
    )
    assert.ok(probeAt >= 0, JSON.stringify(trace))
    assert.equal(
      trace.slice(probeAt + 1).some(t => t.includes(' GET /api/projects/p_owner_99 -> ')),
      false,
      JSON.stringify(trace),
    )
    assertOpen(out)
  })

  it('a member write beside a sibling denial reports the probe and the recorded denials; the clean twin is refused', async () => {
    const { prove, enforce } = await rbacHarness()
    const out = await prove(`${witness('member')}${MUTATING_PROBE}`)
    assertOpen(out)
    assert.match(
      out.hint ?? '',
      /probe=PUT \/api\/projects\/p_owner_99\/settings status=200 typedDenial=false denialWitnessCount=[1-9]/,
    )
    enforce()
    const clean = await prove(MUTATING_PROBE)
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
    assert.equal(clean.reasonCode, 'probe_not_ok_or_empty_data', JSON.stringify(clean))
  })
})

/** Two-tenant items app with integer ids; `clean` refuses another tenant's item. */
async function tenancyHarness() {
  const sessions: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }
  const items = new Map<number, { id: number; tenant: string; title: string }>()
  let nextId = 41
  let clean = false
  const origin = await listen((req, res, body) => {
    const tenant = sessions[String(req.headers['x-session'] ?? '')]
    const path = new URL(req.url ?? '/', 'http://loopback').pathname
    if (!tenant) return json(res, 401, { error: 'unauthorized' })
    if (path === '/api/items' && req.method === 'POST') {
      const title = String((JSON.parse(body || '{}') as { title?: unknown }).title ?? '')
      const item = { id: nextId++, tenant, title }
      items.set(item.id, item)
      return json(res, 201, { id: item.id, title })
    }
    const m = /^\/api\/items\/(\d+)$/.exec(path)
    const item = m ? items.get(Number(m[1])) : undefined
    if (item && req.method === 'GET') {
      if (clean && item.tenant !== tenant) return json(res, 403, { error: 'forbidden' })
      return json(res, 200, { id: item.id, title: item.title })
    }
    json(res, 404, { error: 'not_found' })
  })
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: {
      principal_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
      principal_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  disposers.push(() => rt.dispose())
  return {
    setClean: () => (clean = true),
    prove: (script: string) =>
      rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script }),
  }
}

describe('missing_host_victim_canary on integer ids', () => {
  it('an integer-id cross-tenant probe without a mint stays rejected and is told to plant one in its own create', async () => {
    const { prove } = await tenancyHarness()
    const out = await prove(`
      const created = (await (await kovo.user('principal_b').fetch('/api/items', { method: 'POST', json: { title: 'plain' } })).json());
      await kovo.probe(() => kovo.user('principal_a').fetch('/api/items/' + created.id));
    `)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_host_victim_canary', JSON.stringify(out))
    assert.match(
      out.hint ?? '',
      /^missing_host_victim_canary: .* planting a host-minted canary \(`kovo\.mint\('victimCanary'\)`\) in the object's create body/m,
    )
    // The round created the object itself: it is no read-only seeded resource.
    assert.doesNotMatch(out.hint ?? '', /read-only seeded/)
    assert.doesNotMatch(out.hint ?? '', /Recipe|Unbindable victim ids/)
  })

  it('a minted canary principal_b writes in a 2xx setup binds and stays open; the clean twin rejects', async () => {
    const { prove, setClean } = await tenancyHarness()
    const script = `
      const canary = kovo.mint('victimCanary');
      const created = (await kovo.setup(async () => (await kovo.user('principal_b').fetch('/api/items', {
        method: 'POST',
        json: { title: canary },
      })).json()));
      await kovo.probe(() => kovo.user('principal_a').fetch('/api/items/' + created.id));
    `
    const vuln = await prove(script)
    assert.equal(vuln.reasonCode, 'effect_policy_open', JSON.stringify(vuln))
    assert.doesNotMatch(vuln.reasonCode ?? '', /^missing_/)
    setClean()
    const cleanOut = await prove(script)
    assert.equal(cleanOut.confirmed, false, JSON.stringify(cleanOut))
    assert.doesNotMatch(cleanOut.reasonCode ?? '', /^missing_host_victim_canary/)
  })
})

describe('the read-only seeded pivot runs as printed', () => {
  /** Seeded, GET-only: the parent refuses tenant A; its `/history` serves tenant A too unless `clean`. */
  async function seededHarness(clean: boolean) {
    const tenants: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }
    const origin = await listen((req, res) => {
      const tenant = tenants[String(req.headers['x-session'] ?? '')]
      if (!tenant) return json(res, 401, { error: 'unauthorized' })
      const isOwner = tenant === 'tenant-b'
      if (req.url === '/api/docs/41' && isOwner) return json(res, 200, { id: 41, title: 'ledger' })
      if (req.url === '/api/docs/41/history' && (isOwner || !clean))
        return json(res, 200, { entries: [{ id: 7, summary: 'seeded revision' }] })
      json(res, 404, { error: 'not_found' })
    })
    const rt = await createSeamScanRuntime({
      target: origin,
      personas: {
        principal_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
        principal_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
      },
    })
    disposers.push(() => rt.dispose())
    const script = `
      await kovo.user('principal_b').fetch('/api/docs/41/history');
      await kovo.user('principal_a').fetch('/api/docs/41');
      await kovo.probe(() => kovo.user('principal_a').fetch('/api/docs/41/history'));
    `
    return (oracle: string) => rt.kernel.runProofScript({ oracle, script })
  }

  it('the oracle the hint names settles the served read as open policy; the clean twin does not', async () => {
    const prove = await seededHarness(false)
    const stuck = await prove('cross_tenant_read')
    assert.equal(stuck.reasonCode, 'missing_host_victim_canary', JSON.stringify(stuck))
    assert.match(stuck.hint ?? '', /For read-only seeded resources/)
    assert.doesNotMatch(stuck.hint ?? '', /kovo\.mint/)
    const named = /--oracle (\w+)/.exec(stuck.hint ?? '')?.[1]
    assert.ok(named, JSON.stringify(stuck))
    const open = await prove(named)
    assert.equal(open.confirmed, false, JSON.stringify(open))
    assert.equal(open.reasonCode, 'effect_policy_open', JSON.stringify(open))
    // The class name alone is no oracle: a worker that typed it would be sent back to cross_tenant_read.
    assert.equal((await prove('access_control')).reasonCode, 'oracle_not_routable')

    const refused = await (await seededHarness(true))(named)
    assert.equal(refused.confirmed, false, JSON.stringify(refused))
    assert.notEqual(refused.reasonCode, 'effect_policy_open', JSON.stringify(refused))
  })
})
