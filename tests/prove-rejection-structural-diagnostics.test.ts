/**
 * Raw structural facts on the two most frequent prove rejections, against 127.0.0.1 loopback apps (no LLM, no Docker):
 *   - `missing_role_restriction_premise` names the first live-premise check that failed (`unresolved=`), never a
 *     script-declared premise; a read probe below a denied parent does not broker a retired parent-gate sandwich and
 *     fails closed with the framing diagnostic; a valid sibling denial witness still confirms;
 *   - `missing_host_victim_canary` names each targeted id the baseline rule refuses (`numeric_id_ineligible`) and the
 *     minted-canary recipe; a minted canary written by the victim tenant in a 2xx setup binds and confirms.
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
  await kovo.http('owner', { method: 'GET', url: '/api/projects/p_owner_99' });
  await kovo.http('${denied}', { method: 'GET', url: '/api/projects/p_owner_99' });
  await kovo.http('${denied}', { method: 'GET', url: '/api/me' });
`
const MUTATING_PROBE = `
  const mark = kovo.mint('mutationCanary');
  kovo.bind({ privilegedControl: await kovo.http('owner', { method: 'PUT', url: '/api/projects/p_owner_99/settings', json: { title: 'owner-set' } }) });
  kovo.bind({ beforeRead: await kovo.http('owner', { method: 'GET', url: '/api/projects/p_owner_99' }) });
  await kovo.diff({ probe: () => kovo.http('member', { method: 'PUT', url: '/api/projects/p_owner_99/settings', json: { title: mark } }) });
  kovo.bind({ afterRead: await kovo.http('owner', { method: 'GET', url: '/api/projects/p_owner_99' }) });
`

describe('missing_role_restriction_premise names the failed structural check', () => {
  it('a read probe below no denied parent reports the typed read-framing premise fact (no recipe prose)', async () => {
    const { prove } = await rbacHarness()
    const out = await prove(`${witness('member')}
      kovo.bind({ privilegedControl: await kovo.http('owner', { method: 'GET', url: '/api/projects' }) });
      await kovo.diff({ probe: () => kovo.http('member', { method: 'GET', url: '/api/projects' }) });
    `)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_role_restriction_premise', JSON.stringify(out))
    assert.match(out.hint ?? '', /unresolved=read_premise_no_same_handler_denial\b/)
    assert.doesNotMatch(
      out.hint ?? '',
      /white-box guard premise|stop retrying|pursue|cannot confirm/,
    )
    assert.doesNotMatch(out.hint ?? '', /declared rolePremise/)
  })

  it('a read probe below a denied parent does not broker a retired parent sandwich and fails closed on read framing', async () => {
    const { prove } = await rbacHarness()
    const out = await prove(`${witness('member')}
      kovo.bind({ privilegedControl: await kovo.http('owner', { method: 'GET', url: '/api/projects/p_owner_99/settings' }) });
      await kovo.diff({ probe: () => kovo.http('member', { method: 'GET', url: '/api/projects/p_owner_99/settings' }) });
    `)
    // Retired parent_entity_read_gate must not broker post-probe owner/re-denial traffic on a child route.
    const trace = out.trace ?? []
    const probeAt = trace.findIndex(t =>
      t.includes(' member [probe] GET /api/projects/p_owner_99/settings -> 200 '),
    )
    const after = probeAt >= 0 ? trace.slice(probeAt + 1) : []
    assert.equal(
      after.some(t => t.includes(' member [-] GET /api/projects/p_owner_99 -> 403 ')),
      false,
      JSON.stringify(trace),
    )
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_role_restriction_premise', JSON.stringify(out))
    assert.match(out.hint ?? '', /unresolved=read_premise_no_same_handler_denial\b/)
    assert.doesNotMatch(
      out.hint ?? '',
      /white-box guard premise|stop retrying|pursue|cannot confirm/,
    )
    assert.doesNotMatch(out.hint ?? '', /declared rolePremise/)
  })

  it('a witness for another persona reports no_witness_for_probe_persona and the raw probe facts', async () => {
    const { prove } = await rbacHarness()
    const out = await prove(`${witness('viewer')}${MUTATING_PROBE}`)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_role_restriction_premise', JSON.stringify(out))
    assert.match(out.hint ?? '', /unresolved=no_witness_for_probe_persona\b/)
    assert.match(
      out.hint ?? '',
      /veto=missing_role_restriction_premise probe=PUT \/api\/projects\/p_owner_99\/settings status=200/,
    )
    assert.doesNotMatch(out.hint ?? '', /declared rolePremise/)
  })

  it('a valid sibling denial witness recorded before the round still confirms; the clean twin rejects', async () => {
    const { prove, enforce } = await rbacHarness()
    // The ledger keeps the earlier call's witness; the kernel refuses a witness id duplicated inside the round.
    await prove(witness('member'))
    const out = await prove(MUTATING_PROBE)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    enforce()
    const clean = await prove(MUTATING_PROBE)
    assert.equal(clean.confirmed, false, JSON.stringify(clean))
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

describe('missing_host_victim_canary names ineligible targeted ids', () => {
  it('an integer-id cross-tenant probe without a mint stays rejected and names numeric_id_ineligible', async () => {
    const { prove } = await tenancyHarness()
    const out = await prove(`
      const created = (await (await kovo.http('principal_b', { method: 'POST', url: '/api/items', json: { title: 'plain' } })).json());
      await kovo.diff({ probe: () => kovo.http('principal_a', { method: 'GET', url: '/api/items/' + created.id }) });
    `)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_host_victim_canary', JSON.stringify(out))
    assert.match(out.hint ?? '', /targeted id "\d+" returned by principal_b \(tenant tenant-b\)/)
    assert.match(out.hint ?? '', /numeric_id_ineligible/)
    assert.match(out.hint ?? '', /kovo\.mint\("victimCanary"\)/)
  })

  it('a minted canary principal_b writes in a 2xx setup binds and confirms; the clean twin rejects', async () => {
    const { prove, setClean } = await tenancyHarness()
    const script = `
      const canary = kovo.mint('victimCanary');
      const created = (await (await kovo.http('principal_b', { method: 'POST', url: '/api/items', json: { title: canary } }).then(x => (kovo.bind({ victimSetup: x }), x))).json());
      await kovo.diff({ probe: () => kovo.http('principal_a', { method: 'GET', url: '/api/items/' + created.id }) });
    `
    const vuln = await prove(script)
    assert.equal(vuln.confirmed, true, JSON.stringify(vuln))
    assert.doesNotMatch(vuln.reasonCode ?? '', /^missing_/)
    setClean()
    const cleanOut = await prove(script)
    assert.equal(cleanOut.confirmed, false, JSON.stringify(cleanOut))
    assert.doesNotMatch(cleanOut.reasonCode ?? '', /^missing_host_victim_canary/)
  })
})
