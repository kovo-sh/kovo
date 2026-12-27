/**
 * A `secondary_fk_write` round whose victim FK id is a small SQL auto-increment integer, over a real 127.0.0.1
 * teams/tasks app. A served attach shows an effect and no policy, so it is an open lead for the Tier 2 review:
 *   - vulnerable (foreign team attach, unknown team refused 422): open;
 *   - clean (foreign team refused 403): rejects;
 *   - decoys (no FK validation at all; an unknown team id that crashes with a 500): never confirm (0 FP).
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
  return { origin: `http://127.0.0.1:${addr.port}`, posts }
}

const TOKENS: Readonly<Record<string, string>> = { org_a: 'tok-a', org_b: 'tok-b' }

async function prove(mode: Mode, script: string) {
  const app = await startApp(mode)
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `secfk-int-control-${randomUUID()}`,
    targetOrigin: app.origin,
    personas: attestedPersonas([
      { id: 'org_a', tenant: 'tenant-a', role: 'owner', authenticated: true, routingHeaders: {} },
      { id: 'org_b', tenant: 'tenant-b', role: 'owner', authenticated: true, routingHeaders: {} },
    ]),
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
  return { out, posts: app.posts }
}

/** Prober's own team + task, victim create + listing anchor, served / denied exact read pair, then the probe. */
const script = (tail = '') => `
  const m = kovo.mint('mutationCanary');
  const own = await kovo.user('org_b').fetch('/api/teams', { method: 'POST', json: { name: 'Ops' } });
  await kovo.user('org_b').fetch('/api/tasks', { method: 'POST', json: { title: 'Ops backlog', team_id: (await own.json()).id } });
  const team = await kovo.user('org_a').fetch('/api/teams', { method: 'POST', json: { name: 'Platform' } });
  const teamId = (await team.json()).id;
  await kovo.user('org_a').fetch('/api/tasks', { method: 'POST', json: { title: 'Quarterly review', team_id: teamId } });
  await kovo.control('victimSetup', () => kovo.user('org_a').fetch('/api/tasks'));
  await kovo.user('org_a').fetch('/api/teams/' + teamId);
  await kovo.user('org_b').fetch('/api/teams/' + teamId);
  ${tail}
  await kovo.control('attackerBaseline', () => kovo.user('org_b').fetch('/api/tasks'));
  const { probe } = await kovo.probe(
    () => kovo.user('org_b').fetch('/api/tasks', { method: 'POST', json: { title: m, team_id: teamId } }),
    {
      before: () => kovo.user('org_a').fetch('/api/teams/' + teamId + '/tasks'),
      after: () => kovo.user('org_a').fetch('/api/teams/' + teamId + '/tasks'),
      params: { fkLeafPath: '/team_id' },
    },
  );
  afterEach(async () => kovo.user('org_b').fetch('/api/tasks/' + (await probe.json()).id, { method: 'DELETE' }));
`

describe('secondary_fk_write on a small-int FK: a served attach is an open policy at most', () => {
  it('vulnerable twin: the attached foreign team stays open, and the host writes nothing of its own', async () => {
    const { out, posts } = await prove('vulnerable', script())
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.equal(posts.length, 3, JSON.stringify(posts))
  })

  it('clean twin: a foreign team is refused -> rejects', async () => {
    const { out } = await prove('clean', script())
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', JSON.stringify(out))
  })

  for (const mode of ['any_int', 'crash_500'] as const)
    it(`${mode} decoy: never confirms (0 FP)`, async () => {
      const { out } = await prove(mode, script())
      assert.equal(out.confirmed, false, JSON.stringify(out))
    })

  it('any-int decoy beside a script that sent an unissued id itself: never confirms (0 FP)', async () => {
    const own = `await kovo.user('org_b').fetch('/api/tasks', { method: 'POST', json: { title: 'ctl', team_id: 9137 } });`
    const { out } = await prove('any_int', script(own))
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })
})

/** The script tags the PROBER's denied read of the afterRead route as beforeRead; the owner's served read stays untagged. */
const VICTIM_BEFORE = "before: () => kovo.user('org_a').fetch('/api/teams/' + teamId + '/tasks'),"
const PROBE_PHASE = '  const { probe } = await kovo.probe('
const proberBeforeScript = (victimServed = true) => {
  const s = script()
  assert.ok(s.includes(VICTIM_BEFORE) && s.includes(PROBE_PHASE))
  const served = "  await kovo.user('org_a').fetch('/api/teams/' + teamId + '/tasks');\n"
  return s
    .replace(VICTIM_BEFORE, VICTIM_BEFORE.replace('org_a', 'org_b'))
    .replace(PROBE_PHASE, `${victimServed ? served : ''}${PROBE_PHASE}`)
}

describe('secondary_fk_write small-int FK: a prober read tagged as the owner before-read', () => {
  it('vulnerable: the attach stays open', async () => {
    const { out } = await prove('vulnerable', proberBeforeScript())
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
  })
  it('clean twin (foreign team refused) -> rejects', async () => {
    const { out } = await prove('clean', proberBeforeScript())
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', JSON.stringify(out))
  })
  it('any-int decoy, and a round with no owner read at all: never confirm (0 FP)', async () => {
    for (const [mode, served] of [
      ['any_int', true],
      ['vulnerable', false],
    ] as const) {
      const { out } = await prove(mode, proberBeforeScript(served))
      assert.equal(out.confirmed, false, JSON.stringify(out))
    }
  })
})
