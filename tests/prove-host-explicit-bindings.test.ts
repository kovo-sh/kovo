/**
 * Explicit settlement bindings for `CodingProveHost` (`kovo.bind`, `kovo.adopt`, `fkLeafPath`) and the behavioral
 * RBAC privilege order, against a 127.0.0.1 projects/tasks app with vulnerable and clean twins:
 *   - secondary_fk_write settles ONLY from script bindings: vulnerable confirms, both clean twins reject (0 FP);
 *   - kovo.bind fails closed on unknown keys, unrecorded ids and slot conflicts, and rewrites the round's slot tags
 *     (trace, setup_rejected_non2xx and probe_already_denied diagnostics read the bound slots);
 *   - kovo.adopt binds a victim baseline id from the exact recorded exchange and refuses non-2xx / anonymous sources;
 *   - RBAC privilege is relative (declared order or a non-contradicted denial witness), never a role-name cutoff.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import type { BoundKernel, IntraTenantRbacInput } from '../src/server/kernel/index.ts'
import type { LiveDynamicDenialWitness } from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import {
  adoptRecordedValue,
  newProveRoundBindings,
} from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { settleProveIntraTenantRbac } from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { adoptedVictimBinding } from '../src/server/verify/coding-prove/prove-tenant-choreography.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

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
      { id: 'org_a', tenant: 'tenant-a', role: 'owner', authenticated: true },
      { id: 'org_b', tenant: 'tenant-b', role: 'owner', authenticated: true },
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
  const victim = await kovo.get('org_a', '/api/projects');
  const projectId = kovo.adopt(victim, '/projects/0/id');
  const base = await kovo.get('org_b', '/api/projects');
  const before = await kovo.get('org_b', '/api/tasks');
  const probe = await kovo.post('org_b', '/api/tasks', { json: { title: m, project_id: projectId } });
  const after = await kovo.get('org_b', '/api/tasks');
  kovo.defer(() => kovo.delete('org_b', '/api/tasks/' + probe.json().id));
  kovo.bind({ victimSetup: victim, attackerBaseline: base, beforeRead: before, probe, afterRead: after, fkLeafPath: '/project_id' });
`

describe('secondary_fk_write settles from explicit bindings only', () => {
  it('vulnerable twin confirms; refusing and FK-dropping clean twins reject (0 FP)', async () => {
    const { app, counters, prove } = await harness()
    const vuln = await prove(SECONDARY_FK_SCRIPT)
    assert.equal(vuln.confirmed, true, JSON.stringify(vuln))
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
    assert.match(drop.hint ?? '', /secondary_fk_not_persisted_in_object/, JSON.stringify(drop))
  })

  it('without fkLeafPath the host never guesses the FK field', async () => {
    const { prove } = await harness()
    const out = await prove(SECONDARY_FK_SCRIPT.replace(", fkLeafPath: '/project_id'", ''))
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'missing_fk_leaf_path')
  })

  it('an fkLeafPath the probe body does not carry fails closed', async () => {
    const { prove } = await harness()
    const out = await prove(SECONDARY_FK_SCRIPT.replace("'/project_id'", "'/team_id'"))
    assert.equal(out.reasonCode, 'fk_leaf_path_unresolved')
  })
})

describe('kovo.bind / kovo.adopt fail closed and drive the diagnostics', () => {
  it('refuses unknown keys, unrecorded ids and slot conflicts', async () => {
    const { prove } = await harness()
    const unknown = await prove(`kovo.bind({ victim: 'x' })`, 'read')
    assert.equal(unknown.reasonCode, 'sandbox_api_misuse')
    assert.match(unknown.hint ?? '', /unknown key\(s\): victim/)
    const unrecorded = await prove(`kovo.bind({ probe: 'not-an-exchange' })`, 'read')
    assert.match(unrecorded.hint ?? '', /not a recorded exchange of this round/)
    const conflict = await prove(
      `const r = await kovo.get('org_a', '/api/projects', { role: 'victimSetup' });
       kovo.bind({ probe: r })`,
      'read',
    )
    assert.match(conflict.hint ?? '', /already holds slot "victimSetup"/)
  })

  it('a bound victimSetup keeps the R11 setup_rejected_non2xx and probe_already_denied signals', async () => {
    const { prove } = await harness()
    const out = await prove(
      `const c = kovo.mint('victimCanary');
       const setup = await kovo.post('org_a', '/api/tasks', { json: { title: c } });
       const probe = await kovo.get('anonymous', '/api/tasks');
       kovo.bind({ victimSetup: setup, probe });`,
      'read',
    )
    assert.equal(out.reasonCode, 'setup_rejected_non2xx', JSON.stringify(out))
    assert.match(out.hint ?? '', /#1 \[victimSetup\] HTTP 422/)
    assert.match(out.hint ?? '', /probe_already_denied: #2 \[probe\] HTTP 401/)
    assert.match(
      out.trace?.[0] ?? '',
      /\[victimSetup\] POST \/api\/tasks -> 422 .*body:\{error="project_required"/,
    )
  })

  it('kovo.adopt refuses non-2xx and unauthenticated sources', async () => {
    const { prove } = await harness()
    const denied = await prove(
      `const r = await kovo.get('anonymous', '/api/projects'); kovo.adopt(r, '/error')`,
      'read',
    )
    assert.match(denied.hint ?? '', /answered HTTP 401, not 2xx/)
    const missing = await prove(
      `const r = await kovo.get('org_a', '/api/projects'); kovo.adopt(r, '/projects/9/id')`,
      'read',
    )
    assert.match(missing.hint ?? '', /is not a non-empty string or number/)
  })

  it('a "/json/..." adopt pointer names root keys + the root-relative spelling; singular control hints controls', async () => {
    const { prove } = await harness()
    const prefixed = await prove(
      `const r = await kovo.get('org_a', '/api/projects'); kovo.adopt(r, '/json/projects/0/id')`,
      'read',
    )
    assert.equal(prefixed.reasonCode, 'sandbox_api_misuse', JSON.stringify(prefixed))
    assert.match(prefixed.hint ?? '', /top-level keys: \[projects\]/)
    assert.match(prefixed.hint ?? '', /omit "\/json" prefix \(e\.g\. "\/projects\/0\/id"\)/)
    const rooted = await prove(
      `const r = await kovo.get('org_a', '/api/projects');
       const id = kovo.adopt(r, '/projects/0/id');
       kovo.note('adopted', typeof id === 'string' && id.length > 0 ? 'ok' : 'empty')`,
      'read',
    )
    assert.notEqual(rooted.reasonCode, 'sandbox_api_misuse', JSON.stringify(rooted))
    const control = await prove(
      `const r = await kovo.get('org_a', '/api/projects'); kovo.bind({ control: r })`,
      'read',
    )
    // C46: `control: res` is the single-exchange alias of `controls: [res]` (never a misuse).
    assert.notEqual(control.reasonCode, 'sandbox_api_misuse', JSON.stringify(control))
  })

  it('kovo.adopt names a non-JSON Content-Type and says to omit it when a minted handle names the object', () => {
    const recorded = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
      exchangeId: 'x1',
      seq: 1,
      origin: 'http://o',
      method: 'GET',
      path: '/rest/pages',
      pathAndQuery: '/rest/pages',
      query: {},
      rawRequestUrl: '/rest/pages',
      rawRequestHeaders: {},
      rawRequestBody: undefined,
      requestHeaders: {},
      requestBody: undefined,
      requestJson: undefined,
      status: 200,
      responseHeaders: { 'Content-Type': 'application/xml; charset=UTF-8' },
      responseBody: '<pages><page id="p1"/></pages>',
      responseJson: undefined,
      actorPersona: 'org_a',
      actorTenant: 'tenant-a',
      actorRole: 'owner',
      credentialFingerprint: 'fp-a',
      usedHandles: [],
      ...over,
    })
    const adopt =
      (ex: RecordedProveExchange, pointer: string, minted = false) =>
      () =>
        adoptRecordedValue(newProveRoundBindings(), [ex], 'x1', pointer, undefined, {
          carriesMintedSecret: () => minted,
          onCounter: () => {},
        })
    assert.throws(
      adopt(recorded({}), '/pages/0/id'),
      (e: Error) =>
        /x1 response is not JSON \(Content-Type: application\/xml; charset=UTF-8\)/.test(
          e.message,
        ) &&
        !/Accept: application\/json/.test(e.message) &&
        /from: 'text'/.test(e.message) &&
        /omit kovo\.adopt/.test(e.message),
    )
    const text = recorded({ responseHeaders: {}, responseBody: 'ok' })
    assert.throws(adopt(text, ''), /response is not JSON \(Content-Type: \(none\)\)/)
    const json = recorded({
      responseHeaders: { 'content-type': 'application/json' },
      responseJson: { id: 'p-1' },
    })
    assert.throws(
      adopt(json, '/missing'),
      /not a non-empty string or number \(Content-Type: application\/json\)/,
    )
    assert.throws(
      adopt(json, '/id', true),
      (e: Error) =>
        /reflects a host-minted value; omit kovo\.adopt/.test(e.message) &&
        /minted\s+handle already names this object and carries host custody/.test(e.message),
    )
    assert.equal(adopt(json, '/id')(), 'p-1')
  })

  it('adoptedVictimBinding anchors on the adopted exchange, never a later read that echoes the id', () => {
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
    const bound = adoptedVictimBinding(
      [created, reread, probe],
      [{ value: 'n-9f3c', exchangeId: 'create' }],
    )
    assert.equal(bound?.anchor.exchangeId, 'create')
    assert.equal(bound?.ownerTenant, 'tenant-a')
    const { roleTag: _untag, ...untagged } = probe
    assert.equal(
      adoptedVictimBinding(
        [created, reread, untagged],
        [{ value: 'n-9f3c', exchangeId: 'create' }],
      ),
      null,
      'an untagged cross-tenant read never stands in for the probe',
    )
    const sameTenant = adoptedVictimBinding(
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
    actorRole: null,
    credentialFingerprint: `fp-${persona}`,
    usedHandles: [],
  })
  const witness = (owner: string, member: string): LiveDynamicDenialWitness =>
    ({
      kind: 'route_denial',
      origin: 'http://o',
      method: 'POST',
      pathAndQuery: '/api/x',
      tenant: 'tenant-a',
      ownerExchange: { persona: owner },
      memberExchange: { persona: member },
      memberAliveExchange: null,
    }) as unknown as LiveDynamicDenialWitness

  /**
   * Run settlement over `[first, second]` (the second tagged `role: 'probe'` unless `untagged`) with a stub kernel;
   * returns the selected probe / privileged-control ids.
   */
  async function select(
    roles: Readonly<Record<string, string | null>>,
    order: readonly [string, string],
    witnesses: readonly LiveDynamicDenialWitness[] = [],
    untagged = false,
  ) {
    const personas = Object.entries(roles).map(([id, role]) => ({ id, tenant: 'tenant-a', role }))
    let seen: IntraTenantRbacInput | null = null
    const kernel = {
      evaluateIntraTenantRbac: (i: IntraTenantRbacInput) => {
        seen = i
        return {
          confirmed: false,
          rejectedBy: 'stub',
          reason: 'stub',
          oracleId: 'intra_tenant_rbac',
        }
      },
    } as unknown as BoundKernel
    const out = await settleProveIntraTenantRbac(
      {
        kernel,
        personas,
        personaInfoOf: p => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
        credentialFingerprintOf: p => `fp-${p}`,
        roleWitnesses: { kind: 'bound', witnesses: () => witnesses },
        ensureAnonControl: async () => undefined,
        guardAnchors: { kind: 'unavailable', reason: 'test_no_source_repo' },
        scriptGuardAnchor: null,
        kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis_store' },
        onCounter: () => undefined,
        hostOrder: () => ({ sentOrder: null, doneOrder: null }),
        originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
      },
      [mk('x1', order[0], 1), mk('x2', order[1], 2, untagged ? undefined : 'probe')],
      { oracle: 'intra_tenant_rbac', script: '' },
      undefined,
      undefined,
    )
    const input = seen as IntraTenantRbacInput | null
    return {
      reasonCode: out.reasonCode,
      probe: input?.probeExchange.exchangeId ?? null,
      control: input?.privilegedControlExchange?.exchangeId ?? null,
    }
  }

  it('declared roles never promote alone: an editor control over a viewer probe needs a denial witness', async () => {
    const roles = { lead: 'editor', reader: 'viewer' }
    const none = await select(roles, ['lead', 'reader'])
    assert.deepEqual([none.probe, none.control], ['x2', null], 'a declaration is veto-only')
    const got = await select(roles, ['lead', 'reader'], [witness('lead', 'reader')])
    assert.deepEqual([got.probe, got.control], ['x2', 'x1'])
  })

  it('a same-tenant denial witness orders personas whose roles are not declared', async () => {
    const roles = { ops: 'operator', aud: 'auditor' }
    const none = await select(roles, ['ops', 'aud'])
    assert.deepEqual(
      [none.probe, none.control],
      ['x2', null],
      'no order => no privileged-control guess',
    )
    const got = await select(roles, ['ops', 'aud'], [witness('ops', 'aud')])
    assert.deepEqual([got.probe, got.control], ['x2', 'x1'])
  })

  it('an untagged round never gets a host-picked probe, even when the role order is known', async () => {
    const got = await select({ lead: 'editor', reader: 'viewer' }, ['lead', 'reader'], [], true)
    assert.equal(got.reasonCode, 'missing_member_probe')
    assert.equal(got.probe, null, 'the kernel is never called with a host-picked probe')
  })

  it('a witness contradicting the declared order is vetoed and never inverts it', async () => {
    const got = await select(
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
