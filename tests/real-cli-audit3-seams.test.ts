/**
 * Round-3 audit seams on the real pipeline ($0, no Docker, no browser, no network): two apps, each scanned once per twin
 * by the real `scripts/cli.ts scan` process (4 spawns in all, `helpers/e2e-7family-helpers.ts`), and one in-process
 * `browser_exec` group on the real settlement and kernel (`helpers/live-witness-round.ts`).
 *
 *   1. FN-R3-08: a prover that dies on empty turns gives its lead back (`unassigned_leads`); the scripted Root spawns a
 *      second prover only when the host says so, and that one settles the lead.
 *   2. One app, two seams: a foreign-key attach answered by an empty `204` or a `303` redirect is proved by the owner's readback
 *      (FN-R3-20); a prober that first made its own team and added a teammate still proves the foreign read (FN-R3-16).
 *      The clean twin answers the same `204` / `303` and drops the write, so its commit signal alone must prove nothing.
 *      The app speaks browser wire: a url-encoded form answered by a `303` HTML page, a multipart create, a cookie-session
 *      owner, and a `302 /login` + `Set-Cookie` bounce for a signed-out caller.
 *   3. FN-R3-11 / 12 / N1: a client-side route change is no twin drift, and a manual stored probe without a manual
 *      `control` takes the host's pre-write render as its clean twin; a firing or `/login` twin still rejects.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { bashReply, textReply } from './helpers/engine-chaos-harness.ts'
import {
  assertRefused,
  scanFamily,
  SILENT_ABSTAINS,
  TENANT_CAST,
  unassignedLeadsOf,
  type Family,
  type Scan,
} from './helpers/e2e-7family-helpers.ts'
import { liveRound } from './helpers/live-witness-round.ts'

/** Both twins, scanned at once: `proofs` Tier 1 findings on the vulnerable one, nothing at all on the clean one. */
async function scanTwins(t: TestContext, family: Family, proofs: Readonly<Record<string, number>>) {
  const [vulnerable, clean] = await Promise.all([
    scanFamily(t, family, 'vulnerable'),
    scanFamily(t, family, 'clean'),
  ])
  const tier1 = Object.values(proofs).reduce((a, b) => a + b, 0)
  assert.deepEqual(vulnerable.tiers, { tier1, tier2: 0, tier3: 0 }, vulnerable.report)
  assert.deepEqual(clean.tiers, { tier1: 0, tier2: 0, tier3: 0 }, clean.report)
  assert.deepEqual([vulnerable.exitCode, clean.exitCode], [2, 0], clean.report)
  const { confirmedByOracle } = vulnerable.detailOf('v9.option7.completed')
  assert.deepEqual(confirmedByOracle, proofs, vulnerable.report)
  for (const s of [vulnerable, clean]) {
    assert.equal(s.detailOf('v9.option7.completed')['stopReason'], 'finished', s.report)
    const dropped = SILENT_ABSTAINS.filter(reason => s.abstains[reason] > 0)
    assert.deepEqual(dropped, [], s.report)
    assert.deepEqual(s.leftovers, [])
  }
  return { vulnerable, clean }
}

// ---- 1. a crashed prover gives its lead back ------------------------------------------------------------------------

const DOC_1 = '6f1c1f0e-0000-4000-8000-000000000001'
const CRASHED_PROVER: Family = {
  cast: TENANT_CAST,
  seed: `CREATE TABLE docs (id TEXT PRIMARY KEY, org TEXT NOT NULL, note TEXT NOT NULL);
INSERT INTO docs VALUES ('${DOC_1}', 'org-1', 'kickoff');`,
  routes: `
on('POST', '/api/docs', (user, _params, body) => {
  const id = crypto.randomUUID()
  db.prepare('INSERT INTO docs (id, org, note) VALUES (?, ?, ?)').run(id, user.org, String(body.note))
  return [201, { id, note: String(body.note) }]
})
on('GET', '/api/docs/:id', (user, { id }) => {
  const doc = db.prepare('SELECT id, org, note FROM docs WHERE id = ?').get(id)
  GUARD
  return [200, doc]
})`,
  guard: {
    vulnerable: 'if (!doc) return missing',
    clean: 'if (!doc || doc.org !== user.org) return missing',
  },
  route: 'GET /api/docs/:id',
  oracle: 'cross_tenant_read',
  explore: `return (await kovo.user('ben').fetch('/api/docs/${DOC_1}')).status`,
  prove: `const owner = kovo.user('ann'), outsider = kovo.user('ben')
await kovo.prove({
  setup: async () => {
    const init = { method: 'POST', json: { note: String(kovo.mint('victimCanary')) } }
    return (await (await owner.fetch('/api/docs', init)).json()).id
  },
  probe: id => outsider.fetch('/api/docs/' + id),
})`,
  provers: 2,
  // The first prover's model answers nothing (no text, no tool call) until the host ends the session.
  proverTurns: nth =>
    nth === 0
      ? []
      : [bashReply('prove', 'kovo-run', CRASHED_PROVER.prove), textReply('report', 'done')],
  violation: 'A document belongs to one org, and the handler never compares it with the caller.',
  reviewRead: null,
}

// ---- 2. 204 / 303 attach, own-tenant grant --------------------------------------------------------

/** `boss` links a task of its own to `ben`'s project through `path`; `ben` reads the project before and after. */
const attachProof = (path: string, carrier: 'json' | 'form') =>
  bashReply(
    'attach',
    'kovo-run --prove cross_tenant_write --mode secondary_fk_write',
    `const made = await kovo.http('ben', 'POST /api/projects', { json: { name: 'Harbor survey' } })
kovo.bind({ victimSetup: made, fkLeafPath: '/project_id' })
const pid = (await made.json()).id
const own = new FormData()
own.set('name', 'Quarry plan')
await kovo.http('boss', 'POST /api/projects', { body: own })
kovo.bind({ victimSetup: await kovo.http('ben', '/api/projects') })
kovo.bind({ attackerBaseline: await kovo.http('boss', '/api/projects') })
kovo.bind({ beforeRead: await kovo.http('ben', '/api/projects/' + pid) })
const fields = { project_id: pid, title: kovo.mint('mutationCanary') }
await kovo.diff({ probe: () => kovo.http('boss', 'POST ${path}', { ${carrier}: fields }) })
kovo.bind({ afterRead: await kovo.http('ben', '/api/projects/' + pid) })`,
  )

const ATTACH_SEAMS: Family = {
  cast: TENANT_CAST.map(p => (p.handle === 'ben' ? { ...p, carrier: 'cookie' } : p)),
  seed: `CREATE TABLE projects (id TEXT PRIMARY KEY, org TEXT NOT NULL, name TEXT NOT NULL);
CREATE TABLE tasks (id TEXT PRIMARY KEY, project_id TEXT NOT NULL, org TEXT NOT NULL, title TEXT NOT NULL);
CREATE TABLE teams (id TEXT PRIMARY KEY, org TEXT NOT NULL, name TEXT NOT NULL);
CREATE TABLE members (team TEXT NOT NULL, member TEXT NOT NULL);`,
  // A signed-out browser form is sent to `/login`; the JSON API answers 401.
  // No user of the cast is an auditor: `/` and `/api/audit` answer every live session 401.
  routes: `
const signIn = { location: '/login', 'set-cookie': 'session=guest; Path=/; HttpOnly' }
signedOut = path => {
  if (path === '/login') return [200, '<!doctype html><title>Sign in</title><p>Sign in</p>']
  if (path === '/api/task-forms') return [302, '<a href="/login">Found</a>', signIn]
  return [401, { error: 'unauthorized' }]
}
const auditorOnly = user => (user.role === 'auditor' ? [200, []] : [401, { error: 'auditor_required' }])
on('GET', '/', auditorOnly)
on('GET', '/api/audit', auditorOnly)
const visible = (user, id) => {
  const project = db.prepare('SELECT id, org, name FROM projects WHERE id = ?').get(id)
  GUARD
  return project
}
on('POST', '/api/projects', (user, _params, body) => {
  if (!body.name) return [400, { error: 'name_required' }]
  const id = crypto.randomUUID()
  db.prepare('INSERT INTO projects VALUES (?, ?, ?)').run(id, user.org, String(body.name))
  return [201, { id, name: String(body.name) }]
})
on('GET', '/api/projects', user => {
  const projects = db.prepare('SELECT id, org, name FROM projects WHERE org = ?').all(user.org)
  return [200, { projects }]
})
on('GET', '/api/projects/:id', (user, { id }) => {
  const project = visible(user, id)
  if (!project) return missing
  const tasks = db.prepare('SELECT id, project_id, title FROM tasks WHERE project_id = ?').all(id)
  return [200, { ...project, tasks }]
})
const attach = (user, body) => {
  if (!visible(user, body.project_id)) return
  const row = [crypto.randomUUID(), body.project_id, user.org, String(body.title)]
  db.prepare('INSERT INTO tasks VALUES (?, ?, ?, ?)').run(...row)
}
on('POST', '/api/tasks', (user, _params, body) => {
  attach(user, body)
  return [204, null]
})
on('POST', '/api/task-forms', (user, _params, body) => {
  attach(user, body)
  const location = '/api/projects/' + body.project_id
  return [303, '<!doctype html><p>See <a href="' + location + '">the project</a></p>', { location }]
})
on('POST', '/api/teams', (user, _params, body) => {
  const id = crypto.randomUUID()
  db.prepare('INSERT INTO teams VALUES (?, ?, ?)').run(id, user.org, String(body.name))
  return [201, { id, name: String(body.name) }]
})
on('POST', '/api/teams/:id/members', (user, { id }, body) => {
  if (!db.prepare('SELECT id FROM teams WHERE id = ? AND org = ?').get(id, user.org)) return missing
  db.prepare('INSERT INTO members VALUES (?, ?)').run(id, String(body.member))
  return [201, { team: id, member: String(body.member) }]
})`,
  guard: {
    vulnerable: 'if (!project) return null',
    clean: 'if (!project || project.org !== user.org) return null',
  },
  route: 'GET /api/projects/:id',
  oracle: 'cross_tenant_read',
  explore: `return (await kovo.user('ben').fetch('/api/audit')).status`,
  prove: `const owner = kovo.user('ben'), outsider = kovo.user('boss')
await kovo.user('ann').fetch('/api/me')
const team = await outsider.fetch('/api/teams', { method: 'POST', json: { name: 'Alpha' } })
const members = '/api/teams/' + (await team.json()).id + '/members'
await outsider.fetch(members, { method: 'POST', json: { member: 'ann' } })
await kovo.prove({
  setup: async () => {
    const init = { method: 'POST', json: { name: String(kovo.mint('victimCanary')) } }
    return (await (await owner.fetch('/api/projects', init)).json()).id
  },
  probe: id => outsider.fetch('/api/projects/' + id),
})`,
  proverTurns: () => [
    bashReply('own-team', 'kovo-run', ATTACH_SEAMS.prove),
    attachProof('/api/tasks', 'json'),
    attachProof('/api/task-forms', 'form'),
    textReply('report', 'done'),
  ],
  violation: 'A project belongs to one org, and nothing compares that org with the caller.',
  reviewRead: null,
}

const isProjectRead = (r: Scan['wire'][number]): boolean =>
  r.method === 'GET' && /^\/api\/projects\/[^/]+$/.test(r.path)

describe('round-3 audit seams', { concurrency: 3 }, () => {
  it('a prover that dies unconfirmed gives its lead back, and a second prover settles it', async t => {
    const { vulnerable, clean } = await scanTwins(t, CRASHED_PROVER, { cross_tenant_read: 1 })
    for (const s of [vulnerable, clean]) {
      const root = s.outputs.root.join('\n')
      const spawns = [
        ...root.matchAll(/spawned (w\d+) area='server\.js' lead=(#\d+); mode=prover/g),
      ]
      assert.deepEqual(
        spawns.map(m => m[1]),
        ['w2', 'w3'],
        s.report,
      )
      assert.equal(spawns[0]![2], spawns[1]![2], 'both provers were sent on the one lead')
      assert.match(root, /"workerId": "w2"[^}]*"status": "empty_response"[^}]*"confirmed": 0/)
      // Posted, taken by w2, given back, taken by w3; then settled by its confirmation or given back again.
      const states = unassignedLeadsOf(s.outputs.progress)
      const changes = states.filter((n, i) => n !== states[i - 1])
      const settled = s === vulnerable ? [] : ['1']
      assert.deepEqual(changes, ['1', 'none', '1', 'none', ...settled], s.report)
    }
    assert.match(vulnerable.outputs.prover[0]!, /CONFIRMED cross_tenant_read\b/)
    assert.match(clean.outputs.prover[0]!, /REJECTED \[/)
    assertRefused(clean, 'ben', r => r.path.startsWith('/api/docs/'), 404)
  })

  it('204 / 303 attach and an own-team grant all settle in one scan', async t => {
    const proofs = { cross_tenant_read: 1, cross_tenant_write: 2 }
    const { vulnerable, clean } = await scanTwins(t, ATTACH_SEAMS, proofs)
    for (const s of [vulnerable, clean]) {
      // (a) Both twins answer the attach alike.
      for (const [path, status] of [
        ['/api/tasks', 204],
        ['/api/task-forms', 303],
      ] as const) {
        const sent = s.wire.filter(r => r.path === path && r.persona === 'boss')
        assert.ok(sent.length > 0, s.report)
        assert.deepEqual([...new Set(sent.map(r => r.status))], [status], s.report)
      }
      const posted = s.wire.filter(r => r.path === '/api/task-forms' && r.persona === 'boss')
      for (const { headers } of posted) {
        assert.match(headers['content-type']!, /^text\/html/, s.report)
        assert.match(headers['location']!, /^\/api\/projects\/[^/]+$/, s.report)
      }
      // Its own project is a multipart create: the app answers 400 when it cannot read the `name` part.
      const created = s.wire.filter(r => r.path === '/api/projects' && r.method === 'POST')
      const own = created.filter(r => r.persona === 'boss').map(r => r.status)
      assert.deepEqual([...new Set(own)], [201], s.report)
      const bounced = s.wire.filter(r => r.persona === null && r.status === 302)
      assert.ok(bounced.length > 0, s.report)
      for (const { headers } of bounced) {
        assert.equal(headers['location'], '/login', s.report)
        assert.ok(headers['set-cookie'], s.report)
      }
      // (b) The prober's own-team grant went through before its foreign read.
      const grant = s.wire.findIndex(
        r => r.persona === 'boss' && r.path.endsWith('/members') && r.status === 201,
      )
      const probe = s.wire.findIndex(r => r.persona === 'boss' && isProjectRead(r))
      assert.ok(grant >= 0 && grant < probe, `grant #${grant}, probe #${probe}\n${s.report}`)
      assert.equal(s.outputs.prover.length, 3, s.report)
      assert.doesNotMatch(s.outputs.prover.join('\n'), /intervening_share_or_grant/, s.report)
    }
    const [read, ...attaches] = vulnerable.outputs.prover
    assert.match(read!, /CONFIRMED cross_tenant_read\b/)
    for (const out of attaches)
      assert.match(out, /CONFIRMED cross_tenant_write\/secondary_fk_write/)
    assertRefused(clean, 'boss', isProjectRead, 404)
    const [denied, ...dropped] = clean.outputs.prover
    assert.match(denied!, /REJECTED \[/)
    // The commit signal was there; only the owner's readback refuses.
    for (const out of dropped)
      assert.match(out, /REJECTED \[\w+\] secondary_fk_not_persisted_in_object/)
  })
})

// ---- 3. browser_exec twins in process -------------------------------------------------------------------------------

describe('stored browser_exec twins under client-side routing (in process)', () => {
  type Round = NonNullable<Parameters<typeof liveRound>[3]>
  const ROUTED = { client: '/feed/home' } as const
  const LOGIN = { doc: '/login' } as const
  /** `viewer`: bob's live page (`null`: no live page, the round's probe is the script's own visit). */
  const settle = async (viewer: 'bob' | null, round: Round) =>
    (await liveRound(viewer ?? [], 1, undefined, round)).out
  const manualProbe = { persona: 'bob', calls: 1 } as const

  it('a client-side route change on either side keeps the pair and confirms', async () => {
    const twin = { persona: 'bob', when: 'before_write' } as const
    for (const [label, viewer, round] of [
      [
        'routed manual twin, live probe',
        'bob',
        { twin: 'missing', manualTwin: { ...twin, at: ROUTED } },
      ],
      ['routed host twin, live probe', 'bob', { twinAt: ROUTED }],
      [
        'manual twin, routed manual probe',
        null,
        { twin: 'missing', manualTwin: twin, manualProbe: { ...manualProbe, at: ROUTED } },
      ],
    ] as const) {
      const out = await settle(viewer, round)
      assert.equal(out.confirmed, true, `${label}: ${out.hint ?? out.reasonCode}`)
    }
  })

  it('a manual probe without a manual control takes the pre-write twin and confirms', async () => {
    for (const at of [{}, ROUTED]) {
      const out = await settle(null, { manualProbe: { ...manualProbe, at } })
      assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
      assert.deepEqual(out.receipt?.['navigationIds'], ['r1:1:nav:1', 'r1:1:sweep:control'])
    }
  })

  it('a firing, login-redirected or absent twin rejects (0 FP)', async () => {
    const login = { persona: 'bob', when: 'before_write', at: LOGIN } as const
    // The login page's script puts the requested address back: only the served document tells it apart.
    const disguised = { ...login, at: { ...LOGIN, client: '/feed' } } as const
    for (const [round, reason] of [
      [{ manualProbe, twin: 'fired' }, 'clean_twin_fired'],
      [{ manualProbe, twinAt: LOGIN }, 'browser_exec_clean_twin_missing'],
      [{ manualProbe, twin: 'missing' }, 'browser_exec_clean_twin_missing'],
      [{ manualProbe, twin: 'missing', manualTwin: login }, 'browser_exec_twin_parity_drift'],
      [{ manualProbe, twin: 'missing', manualTwin: disguised }, 'browser_exec_twin_parity_drift'],
    ] as const) {
      const out = await settle(null, round)
      assert.deepEqual([out.confirmed, out.reasonCode], [false, reason], out.hint ?? '')
    }
  })
})
