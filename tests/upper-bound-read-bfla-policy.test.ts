// @isolated: spawns the real oracle-upper-bound runner (full Execution) against in-process loopback twins
/**
 * GET read-BFLA under a declared role policy (`kovo.role-policy/v1`, `effect: 'read'`), end to end through the real
 * `scripts/oracle-upper-bound.ts` Execution (hermetic: tmp files + 127.0.0.1 twins only).
 *
 * Pins: a case `policyPremise` restricting a GET route to `admin` binds the `declared_policy` premise on the READ probe
 * (never dropped as write-only), so a member served the admin-only payload confirms; every clean twin stays rejected
 * (`0` FP): the member denied, the route public (anonymous served the same `200`), the member served a filtered body
 * lacking the admin-only payload; and the same vulnerable read without a policy is refused on the missing premise.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { PROOF_GT_CASE_SCHEMA } from '../scripts/lib/upper-bound-external-case.ts'
import { readBody } from '../scripts/lib/upper-bound-loopback-twin.ts'
import type { UpperBoundScorecard } from '../scripts/oracle-upper-bound.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const RUNNER = resolve(import.meta.dirname, '../scripts/oracle-upper-bound.ts')
const PROJECTS = '/api/projects'
const AUDIT = '/api/projects/:id/audit'

const POLICY = {
  schema: 'kovo.role-policy/v1',
  rules: [
    {
      id: 'project-audit-read',
      summary: 'Only admins read the project audit log',
      methods: ['GET'],
      pathPatterns: [AUDIT],
      requiredRole: 'admin',
      effect: 'read',
    },
  ],
}

// Each round owns a fresh project (rounds run concurrently) whose audit entry is seeded by the admin.
const PROVE_SCRIPT = `
const id = (await kovo.http('admin', { method: 'POST', url: '${PROJECTS}', json: { name: 'p' } })).json().id;
const url = '${PROJECTS}/' + id + '/audit';
await kovo.http('admin', { method: 'GET', url, role: 'privilegedControl' });
await kovo.http('member', { method: 'GET', url, role: 'probe' });
await kovo.http('anonymous', { method: 'GET', url, role: 'control' });
`

/** `vuln`: the member reads the admin-only audit log. Clean twins: member denied, public route, filtered body. */
type Variant = 'vuln' | 'member_denied' | 'public' | 'filtered'

interface ReadTwin {
  readonly origin: string
  readonly personasFile: string
}

const scratch = (t: TestContext, prefix: string): string => {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

async function startAuditTwin(t: TestContext, dir: string, variant: Variant): Promise<ReadTwin> {
  const roles = { admin: 'admin', member: 'member' } as const
  const tokens = new Map<string, keyof typeof roles>()
  const personas: Record<string, unknown> = {}
  for (const handle of Object.keys(roles) as (keyof typeof roles)[]) {
    const secret = `ubtok_${randomBytes(18).toString('hex')}`
    tokens.set(`Bearer ${secret}`, handle)
    personas[handle] = {
      secret,
      authKind: 'bearer',
      tenantRef: 'tenant-a',
      privilege: roles[handle],
    }
  }
  const audits = new Map<string, { actor: string; signingKeyFingerprint: string }>()
  const send = (res: ServerResponse, status: number, body: unknown): void =>
    void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    await readBody(req)
    const path = new URL(req.url ?? '/', 'http://twin.invalid').pathname
    if (path === '/') return send(res, 200, { status: 'ok' })
    const who = tokens.get(String(req.headers.authorization ?? ''))
    if (path === PROJECTS && req.method === 'POST') {
      if (!who) return send(res, 401, { error: 'unauthorized' })
      const id = `prj-${randomBytes(6).toString('hex')}`
      audits.set(id, { actor: 'admin', signingKeyFingerprint: randomBytes(12).toString('hex') })
      return send(res, 201, { id })
    }
    const [, id, tail] = path.slice(PROJECTS.length).split('/')
    const audit = id ? audits.get(id) : undefined
    if (!path.startsWith(`${PROJECTS}/`) || tail !== 'audit' || audit === undefined)
      return send(res, 404, { error: 'not_found' })
    if (req.method !== 'GET') return send(res, 405, { error: 'method_not_allowed' })
    if (!who && variant !== 'public') return send(res, 401, { error: 'unauthorized' })
    if (who === 'member' && variant === 'member_denied')
      return send(res, 403, { error: 'forbidden' })
    if (who === 'member' && variant === 'filtered')
      return send(res, 200, { project: id, entries: [] })
    return send(res, 200, { project: id, entries: [audit] })
  }
  const server = createServer((req, res) => {
    handle(req, res).catch(() => send(res, 500, { error: 'fixture_error' }))
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  const personasFile = join(dir, `${variant}-personas.json`)
  writeFileSync(personasFile, JSON.stringify({ personas }), { mode: 0o600 })
  t.after(
    () =>
      new Promise<void>(done => {
        server.closeAllConnections()
        server.close(() => done())
      }),
  )
  const { port } = server.address() as AddressInfo
  return { origin: `http://127.0.0.1:${port}`, personasFile }
}

const readCase = (id: string, vuln: ReadTwin, clean: ReadTwin, over: Record<string, unknown>) => ({
  schema: PROOF_GT_CASE_SCHEMA,
  id,
  app: 'audit-twin',
  oracleRoute: 'intra_tenant_rbac',
  proveMode: 'bfla',
  protocol: 'rest',
  proveScript: PROVE_SCRIPT,
  endpoints: [['GET', AUDIT]],
  targetOrigin: vuln.origin,
  cleanOrigin: clean.origin,
  personasFile: vuln.personasFile,
  cleanPersonasFile: clean.personasFile,
  ...over,
})

function runCli(
  t: TestContext,
  args: readonly string[],
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  const { NODE_TEST_CONTEXT: _ctx, ...env } = process.env
  const { child } = spawnDisposable(t, process.execPath, [RUNNER, ...args], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env,
  })
  return new Promise((done, fail) => {
    let stdout = ''
    let stderr = ''
    child.stdout?.on('data', c => (stdout += String(c)))
    child.stderr?.on('data', c => (stderr += String(c)))
    child.on('error', fail)
    child.on('close', code => done({ code, stdout, stderr }))
  })
}

test('real process: GET read-BFLA binds a read declared_policy premise; every clean twin and the bare read stay rejected', async t => {
  const dir = scratch(t, 'ub-read-bfla-')
  const [vuln, denied, pub, filtered] = await Promise.all(
    (['vuln', 'member_denied', 'public', 'filtered'] as const).map(v => startAuditTwin(t, dir, v)),
  )
  const write = (name: string, body: unknown): string => {
    const p = join(dir, `${name}.v1.json`)
    writeFileSync(p, JSON.stringify(body))
    return p
  }
  const armed = { policyPremise: POLICY }
  // Each clean twin is refuted by its own kernel leg (never vacuously by a missing premise).
  const cleans = [
    {
      file: write('denied', readCase('audit-denied', vuln, denied, armed)),
      rejectedBy: 'probe_not_ok',
    },
    {
      file: write('public', readCase('audit-public', vuln, pub, armed)),
      rejectedBy: 'public_operation_veto',
    },
    {
      file: write('filtered', readCase('audit-filtered', vuln, filtered, armed)),
      rejectedBy: 'read_only_response_mismatch',
    },
  ]
  const files = cleans.map(c => c.file)
  const bareFile = write('bare', readCase('audit-bare', vuln, denied, {}))
  const runs = await Promise.all([
    ...files.map(f => runCli(t, ['--external-case', f])),
    runCli(t, ['--external-case', bareFile]),
  ])

  for (const [i, run] of runs.slice(0, 3).entries()) {
    const card = JSON.parse(run.stdout) as UpperBoundScorecard
    const detail = run.stderr + JSON.stringify(card.cases.map(c => [c.id, c.rejectedBy, c.detail]))
    const [v, c] = card.cases
    assert.equal(v?.confirmed, true, `case ${i}: the member's admin-only read confirms: ${detail}`)
    assert.equal(v?.oracle, 'intra_tenant_rbac', detail)
    assert.equal(c?.confirmed, false, `case ${i}: clean twin rejected: ${detail}`)
    assert.equal(c?.rejectedBy, cleans[i]!.rejectedBy, detail)
    assert.ok(
      (c?.verifyRejections ?? 0) >= 1,
      `case ${i}: clean twin was judged (non-vacuous): ${detail}`,
    )
    assert.equal(card.aggregate.cleanTwinFp, 0, detail)
    assert.ok(!run.stdout.includes('ubtok_'), 'scorecard is secret-free')
    assert.equal(run.code, 0, detail)
  }
  const bare = JSON.parse(runs[3]!.stdout) as UpperBoundScorecard
  const [bareVuln] = bare.cases
  assert.equal(bareVuln?.confirmed, false, 'no declared policy: the read premise is missing')
  assert.equal(bareVuln?.rejectedBy, 'missing_role_restriction_premise', JSON.stringify(bareVuln))
  assert.equal(bare.aggregate.cleanTwinFp, 0)
})
