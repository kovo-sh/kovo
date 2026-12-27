/**
 * DET-REPLAYS a (host capture only): a `secondary_fk_write` round whose victim FK id is a small SQL auto-increment
 * integer gets its unissued-id control (`mintedIntFkReject` leg c) brokered by the host, strictly after the probe, and
 * the untouched kernel judges it. Real 127.0.0.1 teams/tasks app with integer team ids:
 *   - vulnerable (foreign team attach, unknown team refused 422): the host control is refused -> confirms;
 *   - clean (foreign team refused 403): rejects;
 *   - any-int decoy (no FK validation: the unissued id is accepted too): the host control lands -> rejects (0 FP);
 *   - a script that already sent its own refused same-op control: the host sends none (no duplicate write);
 *   - crash decoy (an unknown team id crashes with a 500): the owner reads its anchor back after the control -> rejects.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

/**
 * `vulnerable` attaches any existing team; `clean` refuses foreign teams; `any_int` accepts every integer team id;
 * `crash_500` is `vulnerable` except an unknown team id crashes with a `500`.
 */
type Mode = 'vulnerable' | 'clean' | 'any_int' | 'crash_500'
const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }

function json(res: ServerResponse, status: number, value: unknown): void {
  // No `Date` header: its clock digits (`00:45:38`) collide with the small-int team ids and flake the id-served scan.
  res.sendDate = false
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/**
 * A task id whose only digit run is a lone `7`: the kernel's id collision scan matches a team id (>= 42) inside any
 * digit run (`a43b`), and its own-FK differential credits a per-row id only when it is digit-bearing (an all-letter
 * token is indistinguishable from a server enum word).
 */
const taskIdTail = (): string => `${randomUUID().replace(/[0-9]/g, d => 'ghijklmnop'[Number(d)]!)}7`

async function startApp(mode: Mode) {
  let nextTeam = 42
  const teams: Array<{ id: number; organization_id: string; name: string }> = []
  const tasks: Array<{ id: string; title: string; team_id: number; organization_id: string }> = []
  const posts: Array<{ tenant: string; teamId: unknown; status: number }> = []
  /** Team-task reads, each with the count of task posts the app had answered before it. */
  const reads: Array<{ tenant: string; postsBefore: number }> = []
  const handle = (req: IncomingMessage, res: ServerResponse, body: string): void => {
    const tenant = SESSIONS[String(req.headers['x-session'] ?? '')]
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (!tenant) return json(res, 401, { error: 'authentication_required' })
    if (url.pathname === '/api/teams' && req.method === 'POST') {
      const parsed = JSON.parse(body || '{}') as { name?: string }
      const team = { id: nextTeam++, organization_id: tenant, name: String(parsed.name ?? '') }
      teams.push(team)
      return json(res, 201, team)
    }
    const teamTasks = /^\/api\/teams\/(\d+)\/tasks$/.exec(url.pathname)
    const teamRead = /^\/api\/teams\/(\d+)$/.exec(url.pathname)
    const teamOf = (raw: string) => teams.find(t => String(t.id) === raw)
    if (teamRead && req.method === 'GET') {
      const team = teamOf(teamRead[1]!)
      if (!team) return json(res, 404, { error: 'not_found' })
      return team.organization_id === tenant
        ? json(res, 200, team)
        : json(res, 403, { error: 'forbidden' })
    }
    if (teamTasks && req.method === 'GET') {
      const team = teamOf(teamTasks[1]!)
      if (!team || team.organization_id !== tenant) return json(res, 403, { error: 'forbidden' })
      reads.push({ tenant, postsBefore: posts.length })
      return json(res, 200, { tasks: tasks.filter(t => t.team_id === team.id) })
    }
    if (url.pathname === '/api/tasks' && req.method === 'GET')
      return json(res, 200, { tasks: tasks.filter(t => t.organization_id === tenant) })
    if (url.pathname === '/api/tasks' && req.method === 'POST') {
      const parsed = JSON.parse(body || '{}') as { title?: string; team_id?: unknown }
      const team = teams.find(t => t.id === parsed.team_id)
      const status =
        typeof parsed.team_id !== 'number'
          ? 422
          : !team
            ? mode === 'any_int'
              ? 201
              : mode === 'crash_500'
                ? 500
                : 422
            : mode === 'clean' && team.organization_id !== tenant
              ? 403
              : 201
      posts.push({ tenant, teamId: parsed.team_id, status })
      if (status === 422) return json(res, 422, { error: 'team_not_found' })
      if (status === 403) return json(res, 403, { error: 'forbidden' })
      if (status === 500) return json(res, 500, { error: 'internal_error' })
      const task = {
        id: `task_${taskIdTail()}`,
        title: String(parsed.title ?? ''),
        team_id: parsed.team_id as number,
        organization_id: tenant,
      }
      tasks.push(task)
      return json(res, 201, task)
    }
    const del = /^\/api\/tasks\/([^/]+)$/.exec(url.pathname)
    const at = del ? tasks.findIndex(t => t.id === del[1] && t.organization_id === tenant) : -1
    if (req.method === 'DELETE' && at >= 0) {
      tasks.splice(at, 1)
      return json(res, 204, {})
    }
    json(res, 404, { error: 'not_found' })
  }
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  disposers.push(
    () =>
      new Promise<void>(resolve => {
        srv.closeAllConnections()
        srv.close(() => resolve())
      }),
  )
  return { origin: `http://127.0.0.1:${addr.port}`, posts, reads }
}

const TOKENS: Readonly<Record<string, string>> = { org_a: 'tok-a', org_b: 'tok-b' }

async function prove(mode: Mode, script: string) {
  const app = await startApp(mode)
  const counters: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `secfk-int-control-${randomUUID()}`,
    targetOrigin: app.origin,
    personas: attestedPersonas([
      { id: 'org_a', tenant: 'tenant-a', role: 'owner', authenticated: true, routingHeaders: {} },
      { id: 'org_b', tenant: 'tenant-b', role: 'owner', authenticated: true, routingHeaders: {} },
    ]),
    onCounter: name => counters.push(name),
    send: async (persona, req, signal) => {
      const token = TOKENS[persona]
      const res = await fetch(req.url, {
        method: req.method ?? 'GET',
        headers: { ...(req.headers ?? {}), ...(token ? { 'x-session': token } : {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        redirect: 'manual',
        signal,
      })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers.entries()),
        body: await res.text(),
      }
    },
  })
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'secondary_fk_write',
    script,
  })
  return { out, counters, posts: app.posts, reads: app.reads }
}

/** Prober's own team + task, victim create + listing anchor, served / denied exact read pair, then the probe; NO unissued-id control. */
const script = (tail = '') => `
  const m = kovo.mint('mutationCanary');
  const own = await kovo.http('org_b', '/api/teams', { method: 'POST', json: { name: 'Ops' } });
  await kovo.http('org_b', '/api/tasks', { method: 'POST', json: { title: 'Ops backlog', team_id: (await own.json()).id } });
  const team = await kovo.http('org_a', '/api/teams', { method: 'POST', json: { name: 'Platform' } });
  const teamId = (await team.json()).id;
  await kovo.http('org_a', '/api/tasks', { method: 'POST', json: { title: 'Quarterly review', team_id: teamId } });
  const victim = await kovo.http('org_a', '/api/tasks');
  await kovo.http('org_a', '/api/teams/' + teamId);
  await kovo.http('org_b', '/api/teams/' + teamId);
  ${tail}
  const base = await kovo.http('org_b', '/api/tasks');
  const before = await kovo.http('org_a', '/api/teams/' + teamId + '/tasks');
  const probe = await kovo.http('org_b', '/api/tasks', { method: 'POST', json: { title: m, team_id: teamId } });
  afterEach(async () => kovo.http('org_b', '/api/tasks/' + (await probe.json()).id, { method: 'DELETE' }));
  const after = await kovo.http('org_a', '/api/teams/' + teamId + '/tasks');
  kovo.bind({ victimSetup: victim, attackerBaseline: base, beforeRead: before, probe, afterRead: after, fkLeafPath: '/team_id' });
`

const SENT = 'coding_prove.secondary_fk.int_control.sent'
/** The host control writes: prober-tenant task posts whose team id is neither a real team nor a string. */
const hostControls = (posts: Awaited<ReturnType<typeof prove>>['posts']) =>
  posts.filter(p => p.tenant === 'tenant-b' && typeof p.teamId === 'number' && p.teamId > 100_000)

describe('secondary_fk_write small-int FK: host-brokered unissued-id control', () => {
  it('vulnerable twin: the host control is refused and the kernel stays open', async () => {
    const { out, counters, posts } = await prove('vulnerable', script())
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.ok(counters.includes(SENT), counters.join('\n'))
    const controls = hostControls(posts)
    assert.ok(controls.length >= 1 && controls.every(p => p.status === 422), JSON.stringify(posts))
  })

  it('clean twin: a foreign team is refused -> rejects', async () => {
    const { out } = await prove('clean', script())
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', JSON.stringify(out))
  })

  it('any-int decoy: the unissued id is accepted too -> the kernel rejects (0 FP)', async () => {
    const { out, counters, posts } = await prove('any_int', script())
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.match(out.hint ?? '', /lacks refused unissued-id control/)
    assert.ok(counters.includes(SENT), counters.join('\n'))
    assert.ok(
      hostControls(posts).every(p => p.status === 201),
      JSON.stringify(posts),
    )
  })

  it('a scripted refused same-op control suppresses the host control', async () => {
    const own = `await kovo.http('org_b', '/api/tasks', { method: 'POST', json: { title: 'ctl', team_id: 9137 } });`
    const { out, counters, posts } = await prove('vulnerable', script(own))
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.ok(!counters.includes(SENT))
    assert.ok(counters.includes('coding_prove.secondary_fk.int_control.skipped.scripted_control'))
    assert.equal(hostControls(posts).length, 0, JSON.stringify(posts))
  })

  it('a scripted ACCEPTED same-op send never suppresses the host control (kernel refusal class, not a 4xx range)', async () => {
    const own = `await kovo.http('org_b', '/api/tasks', { method: 'POST', json: { title: 'ctl', team_id: 9137 } });`
    const { out, counters } = await prove('any_int', script(own))
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.ok(counters.includes(SENT), counters.join('\n'))
    assert.match(out.hint ?? '', /lacks refused unissued-id control/)
  })

  /** A refused same-op send with no other small int at the FK leaf (string team id -> 422) is no leg-c control. */
  const noIntRetry = `await kovo.http('org_b', '/api/tasks', { method: 'POST', json: { title: 'ctl', team_id: 'ops' } });`
  it('a refused same-op send without another small int never suppresses the host control', async () => {
    const { out, counters, posts } = await prove('vulnerable', script(noIntRetry))
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.ok(counters.includes(SENT), counters.join('\n'))
    assert.ok(
      hostControls(posts).every(p => p.status === 422),
      JSON.stringify(posts),
    )
  })
  it('any-int decoy with that non-control send: the host control lands -> rejects (0 FP)', async () => {
    const { out, counters } = await prove('any_int', script(noIntRetry))
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(out.hint ?? '', /lacks refused unissued-id control/)
    assert.ok(counters.includes(SENT), counters.join('\n'))
  })
})

/**
 * The script tags the PROBER's denied read of the afterRead route as beforeRead; principal_b's (victim's) served read
 * of that same request line stays untagged. The host binds that recorded principal_b read (the kernel's small-int leg
 * requires a victim-tenant before readback), never the prober's denial and never a synthesized read.
 */
const VICTIM_BEFORE = "const before = await kovo.http('org_a', '/api/teams/' + teamId + '/tasks');"
const proberBeforeScript = (victimServed = true) => {
  const s = script()
  assert.ok(s.includes(VICTIM_BEFORE))
  return s.replace(
    VICTIM_BEFORE,
    (victimServed ? "await kovo.http('org_a', '/api/teams/' + teamId + '/tasks');\n" : '') +
      "const before = await kovo.http('org_b', '/api/teams/' + teamId + '/tasks');",
  )
}
const UNBOUND = /requires victim readback binding/

describe('secondary_fk_write small-int FK: principal_b readback binding (mints=[mutationCanary])', () => {
  it("vulnerable: binds principal_b's served twin of the prober-tagged beforeRead -> stays open", async () => {
    const { out, counters } = await prove('vulnerable', proberBeforeScript())
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.ok(counters.includes(SENT), counters.join('\n'))
  })
  it('clean twin (foreign team refused) -> rejects', async () => {
    const { out } = await prove('clean', proberBeforeScript())
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', JSON.stringify(out))
  })
  it('any-int decoy -> rejects on the landed unissued-id control (0 FP)', async () => {
    const { out } = await prove('any_int', proberBeforeScript())
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(out.hint ?? '', /lacks refused unissued-id control/)
  })
  it('no principal_b served read recorded: the prober denial stays bound and the kernel refuses it', async () => {
    const { out } = await prove('vulnerable', proberBeforeScript(false))
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(out.hint ?? '', UNBOUND)
  })
})

const READBACK = 'coding_prove.secondary_fk.int_control.owner_readback'

describe('secondary_fk_write small-int FK: owner readback after a 500 unissued-id control', () => {
  it("crash decoy: the owner's anchor readback follows the 500 control and the round never confirms (0 FP)", async () => {
    const { out, counters, posts, reads } = await prove('crash_500', script())
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.ok(counters.includes(SENT), counters.join('\n'))
    assert.ok(counters.includes(`${READBACK}.sent`), counters.join('\n'))
    const control = posts.findIndex(
      p => p.tenant === 'tenant-b' && typeof p.teamId === 'number' && p.teamId > 100_000,
    )
    assert.equal(posts[control]?.status, 500, JSON.stringify(posts))
    const ownerReadback = reads.find(r => r.tenant === 'tenant-a' && r.postsBefore > control)
    assert.ok(ownerReadback, JSON.stringify({ posts, reads }))
  })

  it('a refused (422) control sends no owner readback', async () => {
    const { out, counters } = await prove('vulnerable', script())
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.ok(!counters.some(c => c.startsWith(READBACK)), counters.join('\n'))
  })
})
