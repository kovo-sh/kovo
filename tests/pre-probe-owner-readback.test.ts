/**
 * P47: a tenancy `read` round whose owner create answers `{ resourceId }` (no canary echo) gets the owner's own read of
 * the probe's exact target BEFORE the probe, so the unchanged kernel binds the created object. Real loopback app and
 * production in-process seam; the only fake is the 127.0.0.1 target. Every authorized twin stays unconfirmed (0 FP).
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

/** Who may read a resource: anyone signed in (the flaw), its owner, its tenant, or everyone (a public catalog). */
type Policy = 'any_session' | 'owner_only' | 'same_tenant' | 'public'
interface Seen {
  readonly method: string
  readonly path: string
  readonly session: string | null
  readonly accept: string | undefined
}

const SESSIONS: Readonly<Record<string, { readonly user: string; readonly tenant: string }>> = {
  'tok-a': { user: 'a1', tenant: 'tenant-a' },
  'tok-a2': { user: 'a2', tenant: 'tenant-a' },
  'tok-b': { user: 'b1', tenant: 'tenant-b' },
}

function send(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/** The create's reply: the id under a non-standard key, the canary echoed too, no id, or a deferred `202` with the id. */
type CreateReply = 'resource_id' | 'echo' | 'no_id' | 'accepted'

async function harness(policy: Policy, reply: CreateReply = 'resource_id') {
  const rows = new Map<number, { externalId: string; user: string; tenant: string }>()
  const seen: Seen[] = []
  let nextId = 6
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const path = new URL(req.url ?? '/', 'http://x').pathname
      const header = req.headers['x-session']
      const session = typeof header === 'string' ? header : null
      const who = session === null ? undefined : SESSIONS[session]
      seen.push({ method: req.method ?? 'GET', path, session, accept: req.headers.accept })
      if (who === undefined && policy !== 'public')
        return send(res, 401, { error: 'unauthenticated' })
      if (req.method === 'POST' && path === '/api/resources' && who !== undefined) {
        const { externalId } = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
          externalId: string
        }
        const id = nextId++
        rows.set(id, { externalId, ...who })
        if (reply === 'echo') return send(res, 201, { id, externalId })
        if (reply === 'no_id') return send(res, 201, { ok: true })
        return send(res, reply === 'accepted' ? 202 : 201, { resourceId: id })
      }
      if (req.method === 'GET' && path === '/api/resources')
        return send(res, 200, {
          items: [...rows].flatMap(([id, r]) => (r.user === who?.user ? [{ id }] : [])),
        })
      const id = Number(/^\/api\/resources\/(\d+)$/.exec(path)?.[1])
      const row = rows.get(id)
      const allowed =
        row !== undefined &&
        (policy === 'any_session' ||
          policy === 'public' ||
          (policy === 'owner_only' ? row.user === who?.user : row.tenant === who?.tenant))
      if (req.method !== 'GET' || !allowed) return send(res, 404, { error: 'not_found' })
      return send(res, 200, { id, externalId: row.externalId })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  disposers.push(
    () =>
      new Promise<void>(r => {
        server.closeAllConnections()
        server.close(() => r())
      }),
  )
  const addr = server.address()
  if (addr === null || typeof addr === 'string') throw new Error('no address')
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${addr.port}`,
    personas: {
      org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'member' },
      org_a2: { headers: { 'x-session': 'tok-a2' }, tenant: 'tenant-a', role: 'member' },
      org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'member' },
    },
  })
  disposers.push(() => rt.dispose())
  const prove = (prober: string, ownerReads: 'none' | 'item' | 'list' = 'none') =>
    rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: `
        const canary = kovo.mint('victimCanary');
        const setup = await kovo.http('org_a', { method: 'POST', url: '/api/resources', json: { externalId: canary } });
        kovo.bind({ victimSetup: setup });
        const made = await setup.json();
        let id = made.resourceId ?? made.id;
        ${ownerReads === 'list' ? "id = (await (await kovo.http('org_a', { method: 'GET', url: '/api/resources' })).json()).items.at(-1).id;" : ''}
        const url = '/api/resources/' + id;
        ${ownerReads === 'item' ? "await kovo.http('org_a', { method: 'GET', url });" : ''}
        await kovo.diff({ probe: () => kovo.http('${prober}', { method: 'GET', url,
          headers: { accept: 'application/vnd.api+json' } }) });
      `,
    })
  const armsSent = () => rt.counters()['coding_prove.causal_arm.owner_baseline_read.sent'] ?? 0
  return { seen, prove, armsSent }
}

/** Per probe of `session`: the owner reads of that same object sent before it. */
const ownerReadsBefore = (seen: readonly Seen[], session: string): Seen[][] =>
  seen.flatMap((p, i) =>
    p.method === 'GET' && p.session === session && p.path !== '/api/resources'
      ? [seen.slice(0, i).filter(s => s.session === 'tok-a' && s.path === p.path)]
      : [],
  )

describe('P47 pre-probe owner readback of a non-echoing create (loopback)', () => {
  it('leaves open a cross-tenant read: the owner reads the target first, on the probe negotiation', async () => {
    const { seen, prove, armsSent } = await harness('any_session')
    const out = await prove('org_b')
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.ok(armsSent() > 0)
    const reads = ownerReadsBefore(seen, 'tok-b')
    assert.ok(reads.length > 0)
    for (const before of reads)
      assert.deepEqual(
        before.map(r => r.accept),
        ['application/vnd.api+json'],
      )
  })

  for (const [name, policy, prober] of [
    ['owner-only clean twin', 'owner_only', 'org_b'],
    ['tenant-scoped clean twin', 'same_tenant', 'org_b'],
    ['same-tenant shared resource', 'same_tenant', 'org_a2'],
    ['public shared resource', 'public', 'org_b'],
  ] as const)
    it(`never confirms: ${name}`, async () => {
      const { prove, armsSent } = await harness(policy)
      const out = await prove(prober)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.ok(armsSent() > 0, 'the arm ran, so the rejection is the kernel verdict')
    })

  it('sends nothing when the create echoed the canary or the script already read the target', async () => {
    const echoing = await harness('any_session', 'echo')
    await echoing.prove('org_b')
    assert.equal(echoing.armsSent(), 0)
    const scripted = await harness('any_session')
    const out = await scripted.prove('org_b', 'item')
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.equal(scripted.armsSent(), 0)
  })

  it('sends nothing after a 202 create, even one that returned the probed id', async () => {
    const { prove, armsSent } = await harness('any_session', 'accepted')
    const out = await prove('org_b')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(armsSent(), 0)
  })

  for (const reply of ['no_id', 'resource_id'] as const)
    it(`sends nothing when an owner collection read already showed the id (create reply: ${reply})`, async () => {
      const { seen, prove, armsSent } = await harness('any_session', reply)
      await prove('org_b', 'list')
      assert.ok(ownerReadsBefore(seen, 'tok-b').length > 0, 'the probe was sent')
      assert.equal(armsSent(), 0)
    })

  it('sends nothing when the create returned no id and no owner read showed one', async () => {
    const { seen, prove, armsSent } = await harness('any_session', 'no_id')
    await prove('org_b')
    assert.ok(ownerReadsBefore(seen, 'tok-b').length > 0, 'the probe was sent')
    assert.equal(armsSent(), 0)
  })
})
