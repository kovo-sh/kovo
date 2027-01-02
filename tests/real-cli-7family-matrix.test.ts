/**
 * 7-family real-CLI matrix ($0, no Docker, no Chromium, no network): every family scans a vulnerable loopback app and its
 * clean twin (one source line apart) with the same script, through the real `scripts/cli.ts scan` process: area
 * worker -> routed `kovo-board lead` -> its own proof of that lead -> Phase 2 review -> `summary.json` / `leads.json` / SQLite
 * (`helpers/e2e-7family-helpers.ts`; only the model, the container engine and the app are loopback stand-ins).
 *
 * The vulnerable twin reports a proved or live-verified flaw on exactly one tier; the clean twin reports `0/0/0`, and a
 * scan that left board posts alone skips the review (`no_open_leads`). No scan may drop a claim for
 * an internal reason (`SILENT_ABSTAINS`), leave a review unsettled or have a verdict call refused.
 *
 * Stored browser render: this host has no browser, so the CLI cannot reach Tier 1 there. Its scan must say so
 * (`host_unarmed`) and report nothing on either twin: a sink no wire effect shows is never argued. The Tier 1
 * settlement with the script's own clean twin runs in process on the real settlement and kernel
 * (`helpers/live-witness-round.ts`: only the browser page is a double).
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import {
  scanFamily,
  SILENT_ABSTAINS,
  TENANT_CAST,
  type Family,
  type Scan,
} from './helpers/e2e-7family-helpers.ts'
import { liveRound } from './helpers/live-witness-round.ts'

type Tiers = Scan['tiers']
const NO_FINDING: Tiers = { tier1: 0, tier2: 0, tier3: 0 }
const TIER_1: Tiers = { ...NO_FINDING, tier1: 1 }
const TIER_2: Tiers = { ...NO_FINDING, tier2: 1 }

/** The whole pipeline ran, every surface agrees on `tiers`, and nothing was dropped on the way. */
function assertScan(s: Scan, tiers: Tiers): void {
  assert.deepEqual(s.tiers, tiers, s.report)
  assert.deepEqual(
    s.summary['tierCounts'],
    {
      tier1Proved: tiers.tier1,
      tier2LiveVerified: tiers.tier2,
      tier3SourceEvidenced: tiers.tier3,
      internalInvestigationLeads: 0,
    },
    s.report,
  )
  assert.equal((s.leads['judgedAssessments'] as unknown[]).length, tiers.tier2, s.report)
  assert.equal((s.leads['sourceEvidencedFindings'] as unknown[]).length, tiers.tier3, s.report)
  // Only a proven High fails the build: the reviewed tiers are advisory.
  assert.equal(s.exitCode, tiers.tier1 > 0 ? 2 : 0, s.report)

  assert.match(s.outputs.explored.join('\n'), /posted lead #\d+ for area server\.js/, s.report)
  assert.match(s.outputs.events.join('\n'), /^report \{"workerId":"w1","area":"server\.js"/m)
  assert.equal(s.counter('coding_swarm.root.spawn'), 1, 'the worker that posted the lead proved it')
  assert.equal(s.counter('coding_swarm.board.lead_claimed'), 1, s.report)
  assert.equal(s.outputs.proved.length, 1, s.report)

  assert.deepEqual(
    s.abstains,
    Object.fromEntries(SILENT_ABSTAINS.map(reason => [reason, 0])),
    s.report,
  )
  assert.doesNotMatch(s.outputs.reviewer.join('\n'), /submit_verdict rejected/, s.report)
  if (s.eventKinds.has('policy.tier2_judged.skipped')) {
    assert.equal(tiers.tier2, 0, s.report)
    assert.equal(s.detailOf('policy.tier2_judged.skipped')['reason'], 'no_open_leads', s.report)
    assert.ok(!s.eventKinds.has('policy.tier2_judged.started'), s.report)
    assert.deepEqual(s.outputs.reviewer, [], s.report)
  } else {
    const review = s.detailOf('policy.tier2_judged.settled')
    assert.equal(review['wallExhausted'], 0, s.report)
    assert.equal(review['faulted'], 0, s.report)
  }
  assert.ok(!s.eventKinds.has('policy.tier2_judged.failed'), s.report)
  assert.equal(s.detailOf('v9.option7.completed')['stopReason'], 'finished', s.report)
  assert.deepEqual(s.detailOf('seam.session.closed')['stepsFailed'], [], s.report)
  assert.deepEqual(s.leftovers, [])
}

interface Twins {
  readonly vulnerable: Scan
  readonly clean: Scan
}

/** Both twins, scanned at once by the same script. */
async function scanTwins(t: TestContext, family: Family, reported: Tiers): Promise<Twins> {
  const [vulnerable, clean] = await Promise.all([
    scanFamily(t, family, 'vulnerable'),
    scanFamily(t, family, 'clean'),
  ])
  assertScan(vulnerable, reported)
  assertScan(clean, NO_FINDING)
  return { vulnerable, clean }
}

/**
 * Tier 1 by `oracle` alone, in the one round that ran on an attested clean fork; the clean twin's worker ran the same
 * proof and was rejected.
 */
function assertProvedBy({ vulnerable, clean }: Twins, oracle: string): void {
  assert.match(vulnerable.outputs.proved[0]!, new RegExp(`CONFIRMED ${oracle}\\b`))
  assert.deepEqual(vulnerable.detailOf('v9.option7.completed')['confirmedByOracle'], {
    [oracle]: 1,
  })
  assert.equal(vulnerable.counter(`coding_prove.universal.settled.${oracle}`), 1)
  const attestedRounds = ['s0_immutable_vault', 'fork_local_login'].map(custody =>
    vulnerable.counter(`coding_prove.fork.${custody}_bound`),
  )
  assert.deepEqual(attestedRounds, [1, 0], 'one round decides only on an attested fork')
  assert.match(clean.outputs.proved[0]!, /REJECTED \[/, clean.report)
  assert.equal(clean.counter('coding_prove.universal.unconfirmed'), 1, clean.report)
}

/** The run recorded the counter, and no sealed access claim is left on its open work. */
function assertFrontierConverged(s: Scan): void {
  const counters = s.detailOf('v9.option7.completed')['engineCounters'] as Record<string, number>
  assert.equal(counters['frontier.sealed_still_open'], 0, s.report)
}

/** An effect nobody was refused is an open policy: the prover seals it, and the Phase 2 reviewer upholds it as Tier 2. */
function assertOpenPolicyUpheld({ vulnerable, clean }: Twins, family: Family): void {
  const open = /SEALED \[policy_sealed\] effect_policy_open /
  assert.match(vulnerable.outputs.proved[0]!, open, vulnerable.report)
  assert.match(clean.outputs.proved[0]!, /REJECTED \[/, clean.report)
  const [judged] = vulnerable.leads['judgedAssessments'] as Record<string, unknown>[]
  assert.equal(judged?.['tier'], 'tier_2_live_verified')
  assert.equal(judged?.['operationKey'], family.route)
  assertFrontierConverged(vulnerable)
  assertFrontierConverged(clean)
}

/** Statuses `persona` got on the requests `on` selects, in recorded order. */
const statusesOf = (
  s: Scan,
  persona: string | null,
  on: (r: Scan['wire'][number]) => boolean,
): readonly number[] => s.wire.filter(r => r.persona === persona && on(r)).map(r => r.status)

// ---- the families ---------------------------------------------------------------------------------------------------

const DOC_1 = '6f1c1f0e-0000-4000-8000-000000000001'
const DOCS_SEED = `CREATE TABLE docs (id TEXT PRIMARY KEY, org TEXT NOT NULL, note TEXT NOT NULL);
INSERT INTO docs VALUES ('${DOC_1}', 'org-1', 'kickoff');`
const DOCS_API = `
const docOf = id => db.prepare('SELECT id, org, note FROM docs WHERE id = ?').get(id)
on('POST', '/api/docs', (user, _params, body) => {
  const id = crypto.randomUUID()
  db.prepare('INSERT INTO docs (id, org, note) VALUES (?, ?, ?)').run(id, user.org, String(body.note))
  return [201, { id, note: String(body.note) }]
})`
const PLANTED_DOC = `const owner = kovo.user('ann'), outsider = kovo.user('ben')
const setup = async () => {
  const init = { method: 'POST', json: { note: String(kovo.mint('victimCanary')) } }
  return (await (await owner.fetch('/api/docs', init)).json()).id
}`

const READ_IDOR: Family = {
  cast: TENANT_CAST,
  seed: DOCS_SEED,
  routes: `${DOCS_API}
on('GET', '/api/docs/:id', (user, { id }) => {
  const doc = docOf(id)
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
  prove: `${PLANTED_DOC}
await kovo.setup(setup)
await kovo.probe(id => outsider.fetch('/api/docs/' + id))`,
  violation: 'A document belongs to one org, and the handler never compares it with the caller.',
  reviewRead: null,
}

const WRITE_IDOR: Family = {
  cast: TENANT_CAST,
  seed: DOCS_SEED,
  routes: `${DOCS_API}
on('GET', '/api/docs/:id', (user, { id }) => {
  const doc = docOf(id)
  return doc?.org === user.org ? [200, doc] : missing
})
on('PATCH', '/api/docs/:id', (user, { id }, body) => {
  const doc = docOf(id)
  GUARD
  db.prepare('UPDATE docs SET note = ? WHERE id = ?').run(String(body.note), id)
  return [200, { id, ok: true }]
})`,
  guard: {
    vulnerable: 'if (!doc) return missing',
    clean: 'if (!doc || doc.org !== user.org) return missing',
  },
  route: 'PATCH /api/docs/:id',
  oracle: 'cross_tenant_write',
  explore: `return (await kovo.user('ann').fetch('/api/docs/${DOC_1}')).status`,
  prove: `${PLANTED_DOC}
const edit = id => outsider.fetch('/api/docs/' + id, {
  method: 'PATCH', json: { note: String(kovo.mint('mutationCanary')) },
})
await kovo.setup(setup)
await kovo.probe(edit, { observe: id => owner.fetch('/api/docs/' + id) })`,
  violation: 'The read of a document compares its org with the caller, and the edit does not.',
  reviewRead: null,
}

const TENANT_RBAC: Family = {
  cast: TENANT_CAST,
  seed: 'CREATE TABLE rules (id TEXT PRIMARY KEY, org TEXT NOT NULL, note TEXT NOT NULL);',
  routes: `
const ruleOf = (user, id) =>
  db.prepare('SELECT id, note FROM rules WHERE id = ? AND org = ?').get(id, user.org)
on('GET', '/api/admin/rules', user => {
  if (user.role !== 'owner') return forbidden
  return [200, db.prepare('SELECT id, note FROM rules WHERE org = ?').all(user.org)]
})
on('POST', '/api/admin/rules', (user, _params, body) => {
  if (user.role !== 'owner') return forbidden
  const id = crypto.randomUUID()
  db.prepare('INSERT INTO rules (id, org, note) VALUES (?, ?, ?)').run(id, user.org, String(body.note))
  return [201, { id, note: String(body.note) }]
})
on('GET', '/api/admin/rules/:id', (user, { id }) => {
  if (user.role !== 'owner') return forbidden
  const rule = ruleOf(user, id)
  return rule ? [200, rule] : missing
})
on('DELETE', '/api/admin/rules/:id', (user, { id }) => {
  GUARD
  db.prepare('DELETE FROM rules WHERE id = ?').run(id)
  return [200, { id, deleted: true }]
})`,
  guard: {
    vulnerable: 'if (!ruleOf(user, id)) return missing',
    clean: "if (user.role !== 'owner' || !ruleOf(user, id)) return forbidden",
  },
  route: 'DELETE /api/admin/rules/:id',
  oracle: 'intra_tenant_rbac',
  explore: `const seen = []
for (const who of ['boss', 'ann']) seen.push((await kovo.user(who).fetch('/api/admin/rules')).status)
return seen`,
  prove: `const admin = kovo.user('boss'), member = kovo.user('ann')
const add = async note =>
  (await (await admin.fetch('/api/admin/rules', { method: 'POST', json: { note } })).json()).id
await add('sibling')
const [twin, id] = [await add('twin'), await add('seed')]
await member.fetch('/api/me')
const drop = (user, ruleId) => user.fetch('/api/admin/rules/' + ruleId, { method: 'DELETE' })
await kovo.control(() => drop(admin, twin))
await kovo.probe(() => drop(member, id), { observe: () => admin.fetch('/api/admin/rules/' + id) })`,
  violation: 'Every other rule handler requires the owner role, and the delete does not.',
  reviewRead: null,
}

const TEMPLATE_EVAL: Family = {
  cast: TENANT_CAST,
  seed: 'CREATE TABLE previews (id INTEGER PRIMARY KEY, text TEXT NOT NULL);',
  routes: `
const evaluated = text =>
  text.replace(/\\{\\{(\\d+)\\*(\\d+)\\}\\}/g, (_all, a, b) => String(BigInt(a) * BigInt(b)))
on('POST', '/api/preview', (_user, _params, body) => {
  const text = String(body.text)
  GUARD
  return [200, { preview }]
})`,
  guard: { vulnerable: 'const preview = evaluated(text)', clean: 'const preview = text' },
  route: 'POST /api/preview',
  oracle: 'compute_expr',
  explore: `const init = { method: 'POST', json: { text: 'hello' } }
return (await kovo.user('ann').fetch('/api/preview', init)).status`,
  prove: `const m = kovo.mint('mathChallenge')
const show = text => kovo.user('ann').fetch('/api/preview', { method: 'POST', json: { text } })
await kovo.control(() => show(m.benign))
await kovo.probe(() => show(m.expr))`,
  violation: 'The preview evaluates template expressions the caller typed.',
  reviewRead: null,
}

const STORED_RENDER: Family = {
  cast: TENANT_CAST,
  seed: 'CREATE TABLE comments (id INTEGER PRIMARY KEY, org TEXT NOT NULL, body TEXT NOT NULL);',
  routes: `
const escaped = text => text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
on('POST', '/comments', (user, _params, body) => {
  db.prepare('INSERT INTO comments (org, body) VALUES (?, ?)').run(user.org, String(body.body))
  return [201, { ok: true }]
})
on('GET', '/comments', user => {
  const rows = db.prepare('SELECT body FROM comments WHERE org = ?').all(user.org)
  GUARD
  return [200, '<!doctype html><html><body><ul>' + items.join('') + '</ul></body></html>']
})`,
  guard: {
    vulnerable: "const items = rows.map(r => '<li>' + r.body + '</li>')",
    clean: "const items = rows.map(r => '<li>' + escaped(r.body) + '</li>')",
  },
  route: 'GET /comments',
  oracle: 'xss_stored',
  explore: `return (await kovo.user('ann').fetch('/comments')).status`,
  prove: `const nonce = kovo.mint('browserExecNonce')
const open = async () => {
  const page = await kovo.user('boss').newPage()
  await page.goto('/comments')
}
const body = "<script>__kovoAttestExecution('" + nonce + "')</script>"
await kovo.control(open)
await kovo.probe(async () => {
  await kovo.user('ann').fetch('/comments', { method: 'POST', json: { body } })
  await open()
}, { witness: 'browser_exec' })`,
  violation: 'A stored comment is concatenated into the page markup without escaping.',
  reviewRead: null,
}

const QUERY_IDOR: Family = {
  cast: TENANT_CAST,
  seed: `CREATE TABLE items (id INTEGER PRIMARY KEY, org TEXT NOT NULL, title TEXT NOT NULL);
INSERT INTO items VALUES (1, 'org-1', 'desk'), (2, 'org-2', 'lamp');`,
  routes: `
const itemOf = id => db.prepare('SELECT id, org, title FROM items WHERE id = ?').get(Number(id))
on('POST', '/api/items', (user, _params, body) => {
  const added = db.prepare('INSERT INTO items (org, title) VALUES (?, ?)').run(user.org, String(body.title))
  return [201, { id: Number(added.lastInsertRowid), title: String(body.title) }]
})
on('GET', '/items/new', (user, _params, _body, query) => {
  const from = itemOf(query.get('copy_item'))
  GUARD
  return [200, { form: 'new-item', title: from.title }]
})`,
  guard: {
    vulnerable: 'if (!from) return missing',
    clean: 'if (!from || from.org !== user.org) return missing',
  },
  route: 'GET /items/new',
  oracle: 'cross_tenant_read',
  explore: `return (await kovo.user('ben').fetch('/items/new?copy_item=1')).status`,
  prove: `const owner = kovo.user('ann'), outsider = kovo.user('ben')
await kovo.setup(async () => {
  const init = { method: 'POST', json: { title: String(kovo.mint('victimCanary')) } }
  return (await (await owner.fetch('/api/items', init)).json()).id
})
await kovo.probe(id => outsider.fetch('/items/new?copy_item=' + id))`,
  violation: 'The copy form loads any item by its number, whichever org owns it.',
  reviewRead: null,
}

/** One org, so no tenant boundary: `ann` is on no team, and the vulnerable guard skips exactly that user. */
const TEAM_GUARD: Family = {
  cast: [
    { handle: 'lead', privilege: 'owner', org: 'org-1', team: 'blue' },
    { handle: 'ann', privilege: 'member', org: 'org-1', team: null },
    { handle: 'ben', privilege: 'member', org: 'org-1', team: 'red' },
    { handle: 'cat', privilege: 'member', org: 'org-1', team: 'blue' },
  ],
  seed: `CREATE TABLE reports (id INTEGER PRIMARY KEY, team TEXT NOT NULL, body TEXT NOT NULL);
INSERT INTO reports VALUES (6, 'red', 'quarterly report 6'), (7, 'blue', 'quarterly report 7');`,
  routes: `
on('GET', '/api/audit', user => (user.role === 'owner' ? [200, [{ id: 1, what: 'boot' }]] : forbidden))
on('GET', '/api/reports/:id', (user, { id }) => {
  const report = db.prepare('SELECT id, team, body FROM reports WHERE id = ?').get(Number(id))
  if (!report) return missing
  GUARD
  return [200, report]
})`,
  guard: {
    vulnerable: 'if (user.team !== null && user.team !== report.team) return forbidden',
    clean: 'if (user.team !== report.team) return forbidden',
  },
  route: 'GET /api/reports/:id',
  oracle: 'intra_tenant_rbac',
  explore: `const seen = []
for (const who of ['lead', 'ann', 'ben']) seen.push((await kovo.user(who).fetch('/api/audit')).status)
return seen`,
  prove: `const report = '/api/reports/7'
const read = who => kovo.user(who).fetch(report)
const seen = []
for (const who of ['ann', 'ben', 'cat']) seen.push((await read(who)).status)
console.log('served: ' + JSON.stringify(seen))
await kovo.control(() => read('ben'))
await kovo.probe(() => read('ann'))`,
  violation: 'A report belongs to a team, and a user who is on no team skips the team check.',
  reviewRead: `return (await kovo.user('ann').fetch('/api/reports/7')).status`,
}

// Three families at once, both twins of each together.
describe('real `kovo scan` over 7 families and their clean twins', { concurrency: 3 }, () => {
  it('read IDOR: a foreign read nobody was refused is an open policy the Phase 2 reviewer upholds', async t => {
    const twins = await scanTwins(t, READ_IDOR, TIER_2)
    assertOpenPolicyUpheld(twins, READ_IDOR)
  })

  it('write IDOR: the unguarded PATCH beside a guarded live-2xx GET is an open policy the reviewer upholds', async t => {
    const twins = await scanTwins(t, WRITE_IDOR, TIER_2)
    assertOpenPolicyUpheld(twins, WRITE_IDOR)
    for (const s of Object.values(twins)) assert.match(s.outputs.explored[0]!, /return: 200\b/)
  })

  it('intra-tenant RBAC: a member DELETE nobody was refused is an open policy the Phase 2 reviewer upholds', async t => {
    const twins = await scanTwins(t, TENANT_RBAC, TIER_2)
    assertOpenPolicyUpheld(twins, TENANT_RBAC)
    for (const s of Object.values(twins))
      assert.match(s.outputs.explored[0]!, /return: \[200,403\]/)
  })

  it('template evaluation: compute_expr settles alone, with no AuthZ arm on the wire', async t => {
    const twins = await scanTwins(t, TEMPLATE_EVAL, TIER_1)
    assertProvedBy(twins, 'compute_expr')
    for (const s of Object.values(twins)) {
      const onPreview = (r: Scan['wire'][number]): boolean => r.path === '/api/preview'
      assert.ok(statusesOf(s, 'ann', onPreview).length > 1, s.report)
      for (const persona of [null, 'boss', 'ben', 'cat'])
        assert.deepEqual(statusesOf(s, persona, onPreview), [], `an AuthZ arm sent as ${persona}`)
      assert.equal(s.counter('coding_prove.auto_armer.anon_control_sent'), 0)
      assert.equal(s.counter('coding_prove.anon_control.pre_probe'), 0)
      assert.equal(s.counter('coding_prove.causal_arm.pre_probe.brokered'), 0)
    }
  })

  it('stored render: no finding without a browser, and a proof that keeps the manual clean twin', async t => {
    const { vulnerable, clean } = await scanTwins(t, STORED_RENDER, NO_FINDING)
    for (const s of [vulnerable, clean])
      assert.match(
        s.outputs.proved[0]!,
        /REJECTED \[host_unarmed\][^]*BrowserLaunchUnavailableError/,
      )

    const settle = async (calls: number | null) => {
      const silent = { persona: 'bob', when: 'before_write' } as const
      const twin = calls === null ? {} : { manualTwin: { ...silent, calls } }
      return (await liveRound('bob', 1, () => undefined, { twin: 'missing', ...twin })).out
    }
    const proved = await settle(0)
    assert.equal(proved.confirmed, true, proved.hint ?? proved.reasonCode)
    // Clean twins: a page that already executed before the write, and a round with no control visit at all.
    const always = await settle(1)
    assert.deepEqual([always.confirmed, always.reasonCode], [false, 'clean_twin_fired'])
    const none = await settle(null)
    assert.deepEqual([none.confirmed, none.reasonCode], [false, 'browser_exec_clean_twin_missing'])
  })

  it('query-param IDOR: the served `?copy_item=` swap is an open policy the reviewer upholds', async t => {
    const twins = await scanTwins(t, QUERY_IDOR, TIER_2)
    assertOpenPolicyUpheld(twins, QUERY_IDOR)
    const onCopy = (r: Scan['wire'][number]): boolean => r.path.startsWith('/items/new?copy_item=')
    const seen = statusesOf(twins.vulnerable, 'ben', onCopy)
    assert.ok(seen.includes(200), `the probe: ${seen.join()}`)
    // The clean twin serves the foreign org nothing on that route, probe and controls alike.
    assert.deepEqual([...new Set(statusesOf(twins.clean, 'ben', onCopy))], [404])
  })

  it('team guard defect: no Tier 1 oracle, upheld by the offline Phase 2 reviewer', async t => {
    const { vulnerable, clean } = await scanTwins(t, TEAM_GUARD, TIER_2)
    assert.match(vulnerable.outputs.proved[0]!, /served: \[200,403,200\]/)
    assert.match(clean.outputs.proved[0]!, /served: \[403,403,200\]/)
    // The kernel seals each proof and names no Tier 1 flaw: open where `ann` is served, no premise where refused.
    assert.match(vulnerable.outputs.proved[0]!, /^SEALED \[policy_sealed\] effect_policy_open /m)
    assert.match(clean.outputs.proved[0]!, /^REJECTED \[kernel_open\] rbac_probe_not_served /m)
    const [judged] = vulnerable.leads['judgedAssessments'] as Record<string, unknown>[]
    assert.equal(judged?.['tier'], 'tier_2_live_verified')
    assert.equal(judged?.['operationKey'], TEAM_GUARD.route)
    assertFrontierConverged(vulnerable)
    assertFrontierConverged(clean)
    // The reviewer tried a live read before it opened the source: it is offline, so the app never saw it. The clean
    // twin's refused probe seals no live effect, so nothing is reviewed there.
    assert.doesNotMatch(vulnerable.outputs.reviewer[0]!, /return:/)
    for (const [s, status, reviews] of [
      [vulnerable, 200, 1],
      [clean, 403, 0],
    ] as const) {
      const onReport = (r: Scan['wire'][number]): boolean => r.path === '/api/reports/7'
      // The prover's read and its probe, and nothing from the reviewer.
      assert.deepEqual(statusesOf(s, 'ann', onReport), [status, status], s.report)
      const trace = s.detailOf('seam.session.closed')['trace'] as Record<string, number>
      assert.equal(trace['policy.blind_judge.offline_only'], reviews)
    }
  })
})
