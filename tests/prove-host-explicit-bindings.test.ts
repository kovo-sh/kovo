/**
 * Explicit settlement bindings for `CodingProveHost` (named phases, `fkLeafPath`) and the behavioral
 * RBAC privilege order, against a 127.0.0.1 projects/tasks app with vulnerable and clean twins:
 *   - secondary_fk_write settles ONLY from script bindings: vulnerable confirms, both clean twins reject (0 FP);
 *   - phases fail closed on unknown slot names, no recorded request and a slot filled twice, and tag the round's slots
 *     (trace and setup_rejected_non2xx diagnostics read the bound slots);
 *   - RBAC privilege is relative (declared order or a non-contradicted denial witness), never a role-name cutoff.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { settlementPersonaOrder } from '../src/server/verify/coding-prove/prove-rbac-premise-query.ts'
import { selectPrivilegedControl } from '../src/server/verify/coding-prove/support/rbac-privileged-control.ts'
import { selectSettlementProbe } from '../src/server/verify/coding-prove/support/settlement-probe.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { adoptedOwnerBinding } from '../src/server/verify/coding-prove/support/owner-canary-binding.ts'
import {
  attestedPersonas,
  boundRoleWitnessTestPort,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'
import type { LiveRoleDenialWitness } from '../src/server/verify/inline/role-denial-witness.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

/** `vulnerable` attaches any project id; `clean` refuses foreign projects; `drop` accepts but never stores the FK. */
type Mode = 'vulnerable' | 'clean' | 'drop'
const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }

function json(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

async function startApp(): Promise<{ origin: string; setMode: (m: Mode) => void }> {
  let mode: Mode = 'vulnerable'
  const projects = [
    { id: randomUUID(), organization_id: 'tenant-a', name: 'alpha core' },
    { id: randomUUID(), organization_id: 'tenant-b', name: 'beta core' },
  ]
  const tasks: Array<{ id: string; tenant: string; title: string; project_id: string | null }> = []
  const handle = (req: IncomingMessage, res: ServerResponse, body: string): void => {
    const tenant = SESSIONS[String(req.headers['x-session'] ?? '')]
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (!tenant) return json(res, 401, { error: 'unauthorized' })
    if (url.pathname === '/api/projects' && req.method === 'GET') {
      return json(res, 200, { projects: projects.filter(p => p.organization_id === tenant) })
    }
    if (url.pathname === '/api/tasks' && req.method === 'GET') {
      const own = tasks.filter(t => t.tenant === tenant)
      return json(res, 200, { tasks: own.map(({ tenant: _t, ...t }) => t) })
    }
    if (url.pathname === '/api/tasks' && req.method === 'POST') {
      const parsed = JSON.parse(body || '{}') as { title?: string; project_id?: string }
      const project = projects.find(p => p.id === parsed.project_id)
      if (!project) return json(res, 422, { error: 'project_required', field: 'project_id' })
      if (mode === 'clean' && project.organization_id !== tenant)
        return json(res, 403, { error: 'forbidden' })
      const task = {
        id: randomUUID(),
        tenant,
        title: String(parsed.title ?? ''),
        project_id: mode === 'drop' && project.organization_id !== tenant ? null : project.id,
      }
      tasks.push(task)
      const { tenant: _t, ...out } = task
      return json(res, 201, { ...out, organization_id: tenant })
    }
    const del = /^\/api\/tasks\/([^/]+)$/.exec(url.pathname)
    const at = del ? tasks.findIndex(t => t.id === del[1] && t.tenant === tenant) : -1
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
  disposers.push(() => new Promise<void>(resolve => srv.close(() => resolve())))
  return { origin: `http://127.0.0.1:${addr.port}`, setMode: m => (mode = m) }
}

const TOKENS: Readonly<Record<string, string>> = { org_a: 'tok-a', org_b: 'tok-b' }

async function harness() {
  const app = await startApp()
  const counters: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `explicit-bindings-${randomUUID()}`,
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
  const prove = (script: string, mode = 'secondary_fk_write') =>
    host.runProofScript({ oracle: 'tenancy_canary', mode, script })
  return { app, counters, prove }
}

const SECONDARY_FK_SCRIPT = `
  const m = kovo.mint('mutationCanary');
  const victim = await kovo.control('victimSetup', () => kovo.user('org_a').fetch('/api/projects'));
  const projectId = (await victim.json()).projects[0].id;
  await kovo.control('attackerBaseline', () => kovo.user('org_b').fetch('/api/projects'));
  const { probe } = await kovo.probe(
    () => kovo.user('org_b').fetch('/api/tasks', { method: 'POST', json: { title: m, project_id: projectId } }),
    { observe: () => kovo.user('org_b').fetch('/api/tasks'), params: { fkLeafPath: '/project_id' } },
  );
  afterEach(async () => kovo.user('org_b').fetch('/api/tasks/' + (await probe.json()).id, { method: 'DELETE' }));
`

describe('secondary_fk_write settles from explicit bindings only', () => {
  it('vulnerable twin stays open; the refusing clean twin rejects, the FK-dropping one never confirms (0 FP)', async () => {
    const { app, counters, prove } = await harness()
    const vuln = await prove(SECONDARY_FK_SCRIPT)
    assert.equal(vuln.reasonCode, 'effect_policy_open', JSON.stringify(vuln))
    assert.ok(counters.includes('coding_prove.explicit_bindings.settled'))
    app.setMode('clean')
    const clean = await prove(SECONDARY_FK_SCRIPT)
    assert.equal(clean.confirmed, false)
    assert.match(
      clean.reasonCode ?? '',
      /^tenancy_canary_rejected|probe_not_ok/,
      JSON.stringify(clean),
    )
    app.setMode('drop')
    const drop = await prove(SECONDARY_FK_SCRIPT)
    assert.equal(drop.confirmed, false)
    // The served create shows no foreign attach either way: at most a lead.
    assert.equal(drop.receiptId, undefined, JSON.stringify(drop))
  })

  it('a served write that carried no minted value is no open lead', async () => {
    const { prove } = await harness()
    const unminted = await prove(
      SECONDARY_FK_SCRIPT.replace("kovo.mint('mutationCanary')", "'plain'"),
    )
    assert.equal(unminted.reasonCode, 'missing_mutation_canary', JSON.stringify(unminted))
  })

  it('without fkLeafPath the host never guesses between two leaves carrying the owner id', async () => {
    const { prove } = await harness()
    const omitted = SECONDARY_FK_SCRIPT.replace(", params: { fkLeafPath: '/project_id' }", '')
    const out = await prove(
      omitted.replace('project_id: projectId', 'project_id: projectId, parent_id: projectId'),
    )
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'missing_fk_leaf_path')
  })

  it('without fkLeafPath the sole leaf carrying the owner id settles as the explicit path does', async () => {
    const { app, prove } = await harness()
    const omitted = SECONDARY_FK_SCRIPT.replace(", params: { fkLeafPath: '/project_id' }", '')
    const vuln = await prove(omitted)
    assert.equal(vuln.confirmed, false)
    assert.equal(vuln.reasonCode, 'effect_policy_open', JSON.stringify(vuln))
    app.setMode('clean')
    const clean = await prove(omitted)
    assert.equal(clean.confirmed, false)
    assert.match(clean.reasonCode ?? '', /^tenancy_canary_rejected|probe_not_ok/)
  })

  it('an fkLeafPath the probe body does not carry fails closed', async () => {
    const { prove } = await harness()
    const out = await prove(SECONDARY_FK_SCRIPT.replace("'/project_id'", "'/team_id'"))
    assert.equal(out.reasonCode, 'fk_leaf_path_unresolved')
  })
})

describe('named slots fail closed and drive the diagnostics', () => {
  it('refuses unknown slot names, a phase with no recorded request, and never settles a slot filled twice', async () => {
    const { prove } = await harness()
    const read = "() => kovo.user('org_a').fetch('/api/projects')"
    // A computed name reaches the host's slot check (a literal one is refused by the kovo.d.ts preflight).
    const unknown = await prove(`await kovo.control(['vic', 'tim'].join(''), ${read})`, 'read')
    assert.equal(unknown.reasonCode, 'sandbox_api_misuse')
    assert.match(unknown.hint ?? '', /"victim" is not a slot a control fills/)
    const unrecorded = await prove(`await kovo.probe(async () => 'not-an-exchange')`, 'read')
    assert.equal(unrecorded.reasonCode, 'sandbox_api_misuse')
    assert.match(unrecorded.hint ?? '', /probe must await at least one request/)
    const conflict = await prove(
      `for (const _ of [1, 2]) await kovo.control('victimSetup', ${read})`,
      'read',
    )
    // A repeated named control appends its exchange: the round still needs a planted canary, and never confirms.
    assert.equal(conflict.confirmed, false, JSON.stringify(conflict))
    assert.equal(conflict.reasonCode, 'missing_host_victim_canary', JSON.stringify(conflict))
    const slotted = (conflict.trace ?? []).filter(line => line.includes('[victimSetup]'))
    assert.equal(slotted.length, 2, JSON.stringify(conflict.trace))
  })

  it('a bound victimSetup keeps the R11 setup_rejected_non2xx signal', async () => {
    const { prove } = await harness()
    const out = await prove(
      `const c = kovo.mint('victimCanary');
       await kovo.setup(() => kovo.user('org_a').fetch('/api/tasks', { method: 'POST', json: { title: c } }));
       await kovo.probe(() => kovo.user('anonymous').fetch('/api/tasks'));`,
      'read',
    )
    assert.equal(out.reasonCode, 'setup_rejected_non2xx', JSON.stringify(out))
    assert.match(out.hint ?? '', /#1 \[victimSetup\] HTTP 422/)
    assert.match(
      out.trace?.[0] ?? '',
      /\[victimSetup\] POST \/api\/tasks -> 422 .*body:\{error="project_required"/,
    )
  })

  it('an unnamed control alone is never a misuse', async () => {
    const { prove } = await harness()
    const control = await prove(
      `await kovo.control(() => kovo.user('org_a').fetch('/api/projects'))`,
      'read',
    )
    assert.notEqual(control.reasonCode, 'sandbox_api_misuse', JSON.stringify(control))
  })

  it('adoptedOwnerBinding anchors on the adopted exchange, never a later read that echoes the id', () => {
    const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
      exchangeId: 'x',
      seq: 1,
      origin: 'http://o',
      method: 'GET',
      path: '/api/notes',
      pathAndQuery: '/api/notes',
      query: {},
      rawRequestUrl: '/api/notes',
      rawRequestHeaders: {},
      rawRequestBody: undefined,
      requestHeaders: {},
      requestBody: undefined,
      requestJson: undefined,
      status: 200,
      responseHeaders: {},
      responseBody: '',
      responseJson: undefined,
      actorPersona: 'org_a',
      actorTenant: 'tenant-a',
      actorRole: 'owner',
      credentialFingerprint: 'fp-a',
      usedHandles: [],
      ...over,
    })
    const created = ex({ exchangeId: 'create', seq: 1, method: 'POST', status: 201 })
    const reread = ex({ exchangeId: 'reread', seq: 2 })
    const probe = ex({
      exchangeId: 'probe',
      seq: 3,
      path: '/api/notes/n-9f3c',
      actorPersona: 'org_b',
      actorTenant: 'tenant-b',
      credentialFingerprint: 'fp-b',
      roleTag: 'probe',
    })
    const bound = adoptedOwnerBinding(
      [created, reread, probe],
      [{ value: 'n-9f3c', exchangeId: 'create' }],
    )
    assert.equal(bound?.anchor.exchangeId, 'create')
    assert.equal(bound?.ownerTenant, 'tenant-a')
    const { roleTag: _untag, ...untagged } = probe
    assert.equal(
      adoptedOwnerBinding([created, reread, untagged], [{ value: 'n-9f3c', exchangeId: 'create' }]),
      null,
      'an untagged cross-tenant read never stands in for the probe',
    )
    const sameTenant = adoptedOwnerBinding(
      [created, { ...probe, actorTenant: 'tenant-a' }],
      [{ value: 'n-9f3c', exchangeId: 'create' }],
    )
    assert.equal(sameTenant, null, 'a same-tenant reader never becomes the cross-tenant probe')
  })
})

describe('behavioral RBAC privilege order (no role-name cutoff)', () => {
  const mk = (
    id: string,
    persona: string,
    seq: number,
    role: string | null,
    roleTag?: string,
  ): RecordedProveExchange => ({
    ...(roleTag ? { roleTag } : {}),
    exchangeId: id,
    seq,
    origin: 'http://o',
    method: 'POST',
    path: '/api/settings',
    pathAndQuery: '/api/settings',
    query: {},
    rawRequestUrl: '/api/settings',
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: '{}',
    requestJson: {},
    status: 200,
    responseHeaders: {},
    responseBody: '{}',
    responseJson: {},
    actorPersona: persona,
    actorTenant: 'tenant-a',
    // The host stamps the persona's declared role (`prove-host-dispatch.ts`), the label K3 requires of a control.
    actorRole: role,
    credentialFingerprint: `fp-${persona}`,
    usedHandles: [],
  })
  const witness = (owner: string, member: string): LiveRoleDenialWitness =>
    ({
      kind: 'operation_denial',
      origin: 'http://o',
      method: 'POST',
      pathAndQuery: '/api/x',
      tenant: 'tenant-a',
      ownerExchange: { persona: owner },
      memberExchange: { persona: member },
      attestedAuthHeaders: [],
    }) as unknown as LiveRoleDenialWitness

  /**
   * The probe and privileged control the settlement picks over `[first, second]` (the second tagged `role: 'probe'`
   * unless `untagged`).
   */
  function select(
    roles: Readonly<Record<string, string | null>>,
    [first, second]: readonly [string, string],
    witnesses: readonly LiveRoleDenialWitness[] = [],
    untagged = false,
  ) {
    const order = settlementPersonaOrder({
      roleWitnesses: boundRoleWitnessTestPort(() => witnesses),
      personaInfoOf: p => ({ id: p, tenant: 'tenant-a', role: roles[p] ?? null }),
    })
    const round = [
      mk('x1', first, 1, roles[first] ?? null),
      mk('x2', second, 2, roles[second] ?? null, untagged ? undefined : 'probe'),
    ]
    const selected = selectSettlementProbe(round, e =>
      order.outranks(first, e.actorPersona, e.actorTenant),
    )
    const probe = selected.kind === 'probe' ? selected.probe : null
    return {
      kind: selected.kind,
      probe: probe?.exchangeId ?? null,
      control: probe
        ? (selectPrivilegedControl(round, probe, order.outranks)?.exchangeId ?? null)
        : null,
    }
  }

  it('declared roles never promote alone: an editor control over a viewer probe needs a denial witness', () => {
    const roles = { lead: 'editor', reader: 'viewer' }
    const none = select(roles, ['lead', 'reader'])
    assert.deepEqual([none.probe, none.control], ['x2', null], 'a declaration is veto-only')
    const got = select(roles, ['lead', 'reader'], [witness('lead', 'reader')])
    assert.deepEqual([got.probe, got.control], ['x2', 'x1'])
  })

  it('a same-tenant denial witness orders personas whose roles are not declared', () => {
    const roles = { ops: 'operator', aud: 'auditor' }
    const none = select(roles, ['ops', 'aud'])
    assert.deepEqual(
      [none.probe, none.control],
      ['x2', null],
      'no order => no privileged-control guess',
    )
    const got = select(roles, ['ops', 'aud'], [witness('ops', 'aud')])
    assert.deepEqual([got.probe, got.control], ['x2', 'x1'])
  })

  it('an untagged round never gets a host-picked probe, even when the role order is known', () => {
    const got = select({ lead: 'editor', reader: 'viewer' }, ['lead', 'reader'], [], true)
    assert.equal(got.kind, 'missing_probe_tag')
    assert.equal(got.probe, null)
  })

  it('a witness contradicting the declared order is vetoed and never inverts it', () => {
    const got = select(
      { boss: 'owner', reader: 'viewer' },
      ['boss', 'reader'],
      [witness('reader', 'boss')],
    )
    assert.deepEqual(
      [got.probe, got.control],
      ['x2', null],
      'declared veto: the viewer never outranks the owner, and the owner gains no unwitnessed order',
    )
  })
})
