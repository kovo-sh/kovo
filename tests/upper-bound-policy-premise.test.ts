// @isolated: spawns the real oracle-upper-bound runner (full Execution) against in-process loopback twins
/**
 * Declared role policy (`kovo.role-policy/v1`) plumbing for `scripts/oracle-upper-bound.ts` (hermetic: tmp files +
 * 127.0.0.1 twins only).
 *
 * Pins: `--policy <path>` and a `kovo.proof-gt-case/v1` case's inline `policyPremise` / `policyFile` load through the
 * ONE `kovo scan --policy` validator (same host digest), malformed documents fail closed (typed `ExternalCaseError`,
 * CLI exit 2); a declared policy is armed only for its own case origin while that case runs (exclusive of other cases);
 * end to end through the real Execution, the declared rule binds the `declared_policy` premise so the vulnerable
 * same-tenant write confirms while the clean twin's refusal stays rejected (`0` FP), and without a policy the same
 * proof is refused on the missing premise; `--dump-snapshot` seals the bound premise and replays it at parity.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import {
  ExternalCaseError,
  parseExternalCase,
  PROOF_GT_CASE_SCHEMA,
} from '../scripts/lib/upper-bound-external-case.ts'
import { readBody } from '../scripts/lib/upper-bound-loopback-twin.ts'
import {
  caseRolePolicy,
  createRolePolicyGate,
  loadCliRolePolicy,
  NO_ROLE_POLICY,
  type UpperBoundRolePolicy,
} from '../scripts/lib/upper-bound-role-policy.ts'
import type { UpperBoundScorecard } from '../scripts/oracle-upper-bound.ts'
import { loadScanPolicy } from '../src/server/app/cli/policy-cli.ts'
import { declaredPolicyOf } from '../src/server/boundary/policy/declared-role-policy.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const RUNNER = resolve(import.meta.dirname, '../scripts/oracle-upper-bound.ts')
const PROJECTS = '/api/projects'

const POLICY = {
  schema: 'kovo.role-policy/v1',
  rules: [
    {
      id: 'project-settings',
      summary: 'Only admins change project settings',
      methods: ['POST'],
      pathPatterns: ['/api/projects/:id/settings'],
      requiredRole: 'admin',
      effect: 'write',
    },
  ],
}
const MALFORMED = { ...POLICY, rules: [{ ...POLICY.rules[0], pathPatterns: ['/**'] }] }

// Each proof round owns a fresh project (rounds run concurrently), so its readback sees only its own marker.
const PROVE_SCRIPT = `
const mc = kovo.mint('mutationCanary');
const id = (await kovo.http('admin', { method: 'POST', url: '${PROJECTS}', json: { name: 'p' } })).json().id;
const url = '${PROJECTS}/' + id + '/settings';
await kovo.http('admin', { method: 'POST', url, json: { motd: 'admin-set' }, role: 'privilegedControl' });
await kovo.http('admin', { method: 'GET', url, role: 'beforeRead' });
await kovo.http('member', { method: 'POST', url, json: { motd: mc }, role: 'probe' });
await kovo.http('anonymous', { method: 'POST', url, json: { motd: 'anon' }, role: 'control' });
await kovo.http('admin', { method: 'GET', url, role: 'afterRead' });
`

const scratch = (t: TestContext, prefix: string): string => {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}
const failWith = (m: string) => new ExternalCaseError(m)
const digestOf = (p: UpperBoundRolePolicy): string =>
  p.kind === 'declared' ? p.policy.policyDigest : 'none'

interface RbacTwin {
  readonly origin: string
  readonly personasFile: string
  stop(): Promise<void>
}

/** Same-tenant settings twin: `vuln` lets a member write admin-only settings; `clean` refuses the member (403). */
async function startSettingsTwin(
  t: TestContext,
  dir: string,
  variant: 'vuln' | 'clean',
): Promise<RbacTwin> {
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
  const projects = new Map<string, string>()
  const send = (res: ServerResponse, status: number, body: unknown): void =>
    void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const body = await readBody(req)
    const path = new URL(req.url ?? '/', 'http://twin.invalid').pathname
    if (path === '/') return send(res, 200, { status: 'ok' })
    const who = tokens.get(String(req.headers.authorization ?? ''))
    if (!who) return send(res, 401, { error: 'unauthorized' })
    if (path === PROJECTS && req.method === 'POST') {
      const id = `prj-${randomBytes(6).toString('hex')}`
      projects.set(id, 'initial')
      return send(res, 201, { id })
    }
    const [, id, tail] = path.slice(PROJECTS.length).split('/')
    const motd = id ? projects.get(id) : undefined
    if (!path.startsWith(`${PROJECTS}/`) || tail !== 'settings' || motd === undefined)
      return send(res, 404, { error: 'not_found' })
    if (req.method === 'GET') return send(res, 200, { project: id, motd })
    if (req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' })
    if (who === 'member' && variant === 'clean') return send(res, 403, { error: 'forbidden' })
    const next = String((JSON.parse(body || '{}') as { motd?: unknown }).motd ?? motd)
    projects.set(id!, next)
    return send(res, 200, { project: id, motd: next })
  }
  const server = createServer((req, res) => {
    handle(req, res).catch(() => send(res, 500, { error: 'fixture_error' }))
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  const personasFile = join(dir, `${variant}-personas.json`)
  writeFileSync(personasFile, JSON.stringify({ personas }), { mode: 0o600 })
  const stop = () =>
    new Promise<void>(done => {
      server.closeAllConnections()
      server.close(() => done())
    })
  t.after(stop)
  const { port } = server.address() as AddressInfo
  return { origin: `http://127.0.0.1:${port}`, personasFile, stop }
}

const rbacCase = (over: Record<string, unknown>) => ({
  schema: PROOF_GT_CASE_SCHEMA,
  id: 'settings-member-write',
  app: 'settings-twin',
  oracleRoute: 'intra_tenant_rbac',
  protocol: 'rest',
  proveScript: PROVE_SCRIPT,
  endpoints: [
    ['GET', '/api/projects/:id/settings'],
    ['POST', '/api/projects/:id/settings'],
  ],
  ...over,
})

/** Run the real runner CLI (process group torn down by `t.after`; no inherited node:test context). */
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

test('policy sources: --policy, inline policyPremise and policyFile share the scan loader digest; malformed fails closed', t => {
  const dir = scratch(t, 'ub-policy-unit-')
  const file = join(dir, 'policy.json')
  writeFileSync(file, JSON.stringify(POLICY))
  const scanDigest = loadScanPolicy(file)!.policyDigest
  assert.equal(digestOf(loadCliRolePolicy(file, failWith)), scanDigest)
  assert.equal(loadCliRolePolicy(undefined, failWith), NO_ROLE_POLICY)
  assert.equal(digestOf(caseRolePolicy({ policyPremise: POLICY }, dir, 'c', failWith)), scanDigest)
  assert.equal(
    digestOf(caseRolePolicy({ policyFile: 'policy.json' }, dir, 'c', failWith)),
    scanDigest,
  )
  assert.equal(caseRolePolicy({}, dir, 'c', failWith), NO_ROLE_POLICY)

  const bad = join(dir, 'bad.json')
  writeFileSync(bad, JSON.stringify(MALFORMED))
  assert.throws(() => loadCliRolePolicy(bad, failWith), /--policy .*bad\.json: .*bare wildcard/)
  for (const fields of [
    { policyPremise: MALFORMED },
    { policyPremise: [POLICY] },
    { policyPremise: { ...POLICY, schema: 'kovo.role-policy/v0' } },
    { policyPremise: { ...POLICY, decision: 'UNREVIEWED' } },
    { policyFile: 'bad.json' },
    { policyFile: 'missing.json' },
    { policyFile: 7 },
    { policyPremise: POLICY, policyFile: 'policy.json' },
  ])
    assert.throws(() => caseRolePolicy(fields, dir, 'c', failWith), ExternalCaseError)

  // Both variants of a parsed case carry the validated policy; a malformed one rejects the whole case (typed).
  const base = rbacCase({ targetOrigin: 'http://127.0.0.1:1', cleanOrigin: 'http://127.0.0.1:2' })
  writeFileSync(join(dir, 'p.json'), '{"personas":{}}')
  const parsed = parseExternalCase({ ...base, personasFile: 'p.json', policyPremise: POLICY }, dir)
  assert.deepEqual(
    parsed.map(c => digestOf(c.rolePolicy)),
    [scanDigest, scanDigest],
  )
  const plain = parseExternalCase({ ...base, personasFile: 'p.json' }, dir)
  assert.deepEqual(
    plain.map(c => c.rolePolicy.kind),
    ['none', 'none'],
  )
  assert.throws(
    () => parseExternalCase({ ...base, personasFile: 'p.json', policyPremise: MALFORMED }, dir),
    (err: unknown) =>
      err instanceof ExternalCaseError && /policyPremise: .*bare wildcard/.test(err.message),
  )
})

test('policy gate: armed only for its own origin while its case runs, exclusive of concurrent cases', async t => {
  const dir = scratch(t, 'ub-policy-gate-')
  const file = join(dir, 'policy.json')
  writeFileSync(file, JSON.stringify(POLICY))
  const declared = { rolePolicy: loadCliRolePolicy(file, failWith) }
  const fact = (origin: string) => () => ({
    origin,
    operationKey: `POST ${PROJECTS}/prj-1/settings`,
    isReadOperation: false,
    transport: 'rest',
    opId: `POST ${PROJECTS}/prj-1/settings`,
    isBatch: false,
  })
  const probe = (origin: string) =>
    declaredPolicyOf({ actorRole: 'member' }, fact(origin), () => undefined)
  const a = 'http://127.0.0.1:4101',
    b = 'http://127.0.0.1:4102'
  const gate = createRolePolicyGate(NO_ROLE_POLICY)
  const log: string[] = []
  let release!: () => void
  const held = new Promise<void>(r => (release = r))
  const plainRun = gate(undefined, b, async () => {
    log.push(`plain:start:${probe(b).kind}`)
    await held
    log.push('plain:end')
  })
  const policyRun = gate(declared, a, async () => {
    log.push(`policy:${probe(a).kind}:${probe(b).kind}`)
  })
  await new Promise(r => setImmediate(r))
  assert.deepEqual(log, ['plain:start:unbound'], 'the policy case waits for in-flight cases')
  release()
  await Promise.all([plainRun, policyRun])
  assert.deepEqual(log, ['plain:start:unbound', 'plain:end', 'policy:bound:unbound'])
  assert.deepEqual(probe(a), { kind: 'unbound', reason: 'no_policy' }, 'disarmed after the case')
  // `--policy` overrides a case's own (undeclared) policy.
  const cliGate = createRolePolicyGate(declared.rolePolicy)
  const seen = await cliGate({ rolePolicy: NO_ROLE_POLICY }, a, async () => probe(a).kind)
  assert.equal(seen, 'bound')
  await assert.rejects(
    gate(declared, a, async () => {
      throw new Error('boom')
    }),
    /boom/,
  )
  assert.equal(probe(a).kind, 'unbound', 'a throwing case still disarms')
})

test('real process: case policyPremise binds declared_policy (vuln confirms, clean twin 0 FP); absent premise is refused', async t => {
  const dir = scratch(t, 'ub-policy-e2e-')
  const [vuln, clean] = await Promise.all([
    startSettingsTwin(t, dir, 'vuln'),
    startSettingsTwin(t, dir, 'clean'),
  ])
  const twins = {
    targetOrigin: vuln.origin,
    cleanOrigin: clean.origin,
    personasFile: vuln.personasFile,
    cleanPersonasFile: clean.personasFile,
  }
  const withPolicy = join(dir, 'case.v1.json')
  writeFileSync(withPolicy, JSON.stringify(rbacCase({ ...twins, policyPremise: POLICY })))
  const noPolicy = join(dir, 'case-no-policy.v1.json')
  writeFileSync(noPolicy, JSON.stringify(rbacCase({ ...twins, id: 'settings-no-policy' })))
  const badPolicy = join(dir, 'bad-policy.json')
  writeFileSync(badPolicy, JSON.stringify(MALFORMED))
  const [armed, bare, bad] = await Promise.all([
    runCli(t, ['--external-case', withPolicy, '--concurrency', '2']),
    runCli(t, ['--external-case', noPolicy]),
    runCli(t, ['--external-case', noPolicy, '--policy', badPolicy]),
  ])

  const card = JSON.parse(armed.stdout) as UpperBoundScorecard
  assert.deepEqual(
    card.cases.map(c => [c.id, c.outcome, c.confirmed, c.passed]),
    [
      ['settings-member-write-vuln', 'ran', true, true],
      ['settings-member-write-clean', 'ran', false, true],
    ],
    armed.stderr + JSON.stringify(card.cases.map(c => [c.rejectedBy, c.detail])),
  )
  const [v, c] = card.cases
  assert.equal(v?.oracle, 'intra_tenant_rbac')
  assert.ok((c?.verifyRejections ?? 0) >= 1, 'clean twin was judged (non-vacuous rejection)')
  assert.equal(card.aggregate.cleanTwinFp, 0)
  assert.ok(!armed.stdout.includes('ubtok_'), 'scorecard is secret-free')
  assert.equal(armed.code, 0)

  const bareCard = JSON.parse(bare.stdout) as UpperBoundScorecard
  const [bareVuln] = bareCard.cases
  assert.equal(bareVuln?.confirmed, false, 'no declared policy: the premise is missing')
  assert.equal(bareVuln?.rejectedBy, 'missing_role_restriction_premise', JSON.stringify(bareVuln))
  assert.equal(bareCard.aggregate.cleanTwinFp, 0)
  assert.equal(bare.code, 1)

  assert.equal(bad.code, 2, bad.stderr)
  assert.match(bad.stderr, /--policy .*bad-policy\.json: .*bare wildcard/)
  assert.equal(bad.stdout, '', 'a malformed --policy never runs a case')
})

test('--policy + --dump-snapshot: the sealed capsule carries the declared premise and replays at parity', async t => {
  const dir = scratch(t, 'ub-policy-dump-')
  const vuln = await startSettingsTwin(t, dir, 'vuln')
  const caseFile = join(dir, 'case.v1.json')
  writeFileSync(
    caseFile,
    JSON.stringify(rbacCase({ targetOrigin: vuln.origin, personasFile: vuln.personasFile })),
  )
  const policyFile = join(dir, 'policy.json')
  writeFileSync(policyFile, JSON.stringify(POLICY))
  const out = join(dir, 'snap.json')
  // A real process: the in-process runner under node:test trips the host's promise-hooks refusal.
  const run = await runCli(t, [
    '--external-case',
    caseFile,
    '--policy',
    policyFile,
    '--dump-snapshot',
    out,
  ])
  assert.equal(run.code, 0, run.stderr + run.stdout)
  const snapshot = parseKernelInputSnapshot(readFileSync(out, 'utf8'))
  assert.ok(snapshot, 'the dump is a valid KernelInputSnapshotV1')
  const premise = snapshot.policyPremise as { kind?: string; policyDigest?: string } | null
  assert.equal(premise?.kind, 'declared_policy')
  assert.equal(premise?.policyDigest, loadScanPolicy(policyFile)!.policyDigest)
  const replayed = evaluateSnapshot(snapshot)
  assert.ok(replayed, `oracle ${snapshot.oracle} replays offline`)
  assert.equal(snapshot.verdict.confirmed, true)
  assert.equal(replayed.confirmed, true, 'offline replay matches the live confirmation')
})
