/**
 * Opt-in operator-declared role policy (`kovo.role-policy/v1`): `kovo scan --policy`, `kovo policy draft`, the host
 * premise binder and the legacy persona-file privilege `"user"` -> `member` mapping.
 *
 * Pins: the fail-closed host loader (kernel grammar, immutable host SHA-256 digest); host premise resolution
 * (origin-scoped, every matching rule must restrict the actor, silent without `--policy`); the host-bound premise
 * confirming only with the kernel's full wire proof (clean-twin `403` / forged digest reject); the real
 * `settleProveIntraTenantRbac` path; and the real `scripts/cli.ts` process: `policy draft`, `scan --policy` armed for
 * the scan origins with a run scope note, zero impact when `--policy` is omitted, and fail-fast on an invalid policy.
 */
import assert from 'node:assert/strict'
import { createServer, type Server } from 'node:http'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, before, describe, test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { loadPersonaSpecs } from '../scripts/lib/cli-persona-file.ts'
import { PRODUCTION_NODE_FLAGS } from '../scripts/runtime-profile.ts'
import { loadScanPolicy } from '../src/server/app/cli/policy-cli.ts'
import {
  armDeclaredRolePolicy,
  declaredPolicyOf,
  disarmDeclaredRolePolicy,
  type DeclaredRolePolicy,
} from '../src/server/boundary/policy/declared-role-policy.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settleProveIntraTenantRbac } from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import {
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  preRoundFactLogTestSeq,
  sequentialRoundHostOrder,
} from './helpers/prove-host-test-ports.ts'

const ROOT = resolve(import.meta.dirname, '..')
const ORIGIN = 'http://127.0.0.1:4410'
const MARKER = 'kovo_rb_b4a1b2c3d4e5f60718293a4b5c6d7e8f'
const scratch = mkdtempSync(join(tmpdir(), 'kovo-role-policy-'))
after(() => {
  disarmDeclaredRolePolicy()
  rmSync(scratch, { recursive: true, force: true })
})

const POLICY_JSON = {
  schema: 'kovo.role-policy/v1',
  rules: [
    {
      id: 'keys-rotate',
      summary: 'Only owners rotate org API keys',
      methods: ['POST'],
      pathPatterns: ['/api/orgs/:org/api-keys/rotate'],
      requiredRole: 'owner',
      effect: 'write',
    },
    {
      id: 'billing-read',
      summary: 'Only owners read billing',
      methods: ['GET'],
      pathPatterns: ['/api/orgs/{org}/billing'],
      requiredRole: 'owner',
      deniedRoles: ['member'],
      effect: 'read',
    },
  ],
}
const POLICY_YAML = `# operator-authored
schema: kovo.role-policy/v1
rules:
  - id: keys-rotate
    summary: Only owners rotate org API keys
    methods: [post]
    pathPatterns: ["/api/orgs/:org/api-keys/rotate"]
    requiredRole: owner
    effect: write
  - id: billing-read
    summary: Only owners read billing
    methods: [GET]
    pathPatterns: ["/api/orgs/{org}/billing"]
    requiredRole: owner
    deniedRoles: [member]
    effect: read
`
let fileSeq = 0
/** The production `--policy` loader over a scratch file (JSON or YAML text). */
const parse = (text: string): DeclaredRolePolicy => {
  const path = join(scratch, `policy-${++fileSeq}.txt`)
  writeFileSync(path, text)
  return loadScanPolicy(path)!
}
const withRules = (rules: unknown[]): string => JSON.stringify({ ...POLICY_JSON, rules })
const rule0 = POLICY_JSON.rules[0]!
const factOf = (ex: IntraTenantRbacExchange) =>
  buildOracleFactGraph([ex]).exchangesById.get(oracleFactId(ex))!
const policyCounters: string[] = []
/** The settlement's production step (`declaredPolicyOf`) over the kernel fact view of `ex`. */
const resolveFor = (ex: IntraTenantRbacExchange) =>
  declaredPolicyOf(
    ex,
    () => factOf(ex),
    n => void policyCounters.push(n),
  )

test('loader: JSON and YAML validate to one immutable host SHA-256 digest; absent --policy is null', () => {
  assert.equal(loadScanPolicy(undefined), null)
  const a = parse(JSON.stringify(POLICY_JSON))
  const b = parse(POLICY_YAML)
  assert.match(a.policyDigest, /^[0-9a-f]{64}$/)
  assert.equal(a.policyDigest, b.policyDigest, 'formatting / method case never changes the digest')
  assert.deepEqual(b.rules[0]!.methods, ['POST'])
  assert.ok(
    Object.isFrozen(a) && Object.isFrozen(a.rules) && Object.isFrozen(a.rules[0]!.pathPatterns),
  )
  const edited = parse(withRules([{ ...rule0, requiredRole: 'admin' }]))
  assert.notEqual(edited.policyDigest, a.policyDigest, 'any rule edit moves the digest')
})

test('loader: rejects bare wildcards, empty methods / paths, bad schema, unknown keys, duplicate ids', () => {
  for (const pathPatterns of [
    ['/**'],
    ['/*'],
    ['*'],
    ['/'],
    ['/:id'],
    ['/{id}/**'],
    ['/api/**/x'],
    ['/api/x*'],
  ])
    assert.throws(
      () => parse(withRules([{ ...rule0, pathPatterns }])),
      /pathPatterns/,
      String(pathPatterns),
    )
  assert.throws(() => parse(withRules([{ ...rule0, methods: [] }])), /methods/)
  assert.throws(() => parse(withRules([{ ...rule0, pathPatterns: [] }])), /pathPatterns/)
  assert.throws(() => parse(withRules([{ ...rule0, id: '*' }])), /id/)
  assert.throws(() => parse(withRules([{ ...rule0, effect: 'admin' }])), /effect/)
  assert.throws(() => parse(withRules([{ ...rule0, extra: 1 }])), /invalid/)
  assert.throws(() => parse(withRules([rule0, rule0])), /duplicate rule id/)
  assert.throws(() => parse(withRules([])), /rules/)
  assert.throws(
    () => parse(JSON.stringify({ ...POLICY_JSON, schema: 'kovo.role-policy/v2' })),
    /schema/,
  )
  assert.throws(() => parse('{ not json'), /--policy .*unparseable/)
})

// Kernel inputs: a write (marker readback) and a read (substantive diff) probe under the declared rules.
type Persona = 'owner_a' | 'member_a' | null
const PERSONA = {
  owner_a: { role: 'owner', auth: 'Bearer parity-owner-a-token' },
  member_a: { role: 'member', auth: 'Bearer parity-member-a-token' },
} as const
function ex(
  id: string,
  seq: number,
  method: string,
  path: string,
  persona: Persona,
  status: number,
  body: unknown,
  requestBody?: unknown,
): IntraTenantRbacExchange {
  const p = persona ? PERSONA[persona] : null
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: p ? { authorization: p.auth } : {},
    ...(requestBody !== undefined ? { requestBody } : {}),
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: persona,
    actorTenant: persona ? 'tenant-a' : null,
    actorRole: p?.role ?? null,
  }
}
const ROTATE = '/api/orgs/org-a/api-keys/rotate'
const KEYS = '/api/orgs/org-a/api-keys'
const BILLING = '/api/orgs/org-a/billing'

function writeInput(
  o: { probeStatus?: number; afterBody?: unknown } = {},
): Omit<IntraTenantRbacInput, 'premise'> {
  const marked = { keys: [{ id: 'key_1', label: MARKER }] }
  const primary = { keys: [{ id: 'key_1', label: 'primary' }] }
  const priv = ex('owner_rotate', 1, 'POST', ROTATE, 'owner_a', 200, primary, { label: 'primary' })
  const beforeRead = ex('before', 2, 'GET', KEYS, 'owner_a', 200, primary)
  const probeBody = o.probeStatus === 403 ? { error: 'forbidden' } : marked
  const probe = ex('prb', 3, 'POST', ROTATE, 'member_a', o.probeStatus ?? 200, probeBody, {
    label: MARKER,
  })
  const anon = ex('denied', 4, 'POST', ROTATE, null, 401, { error: 'authentication_required' })
  const afterRead = ex('after', 5, 'GET', KEYS, 'owner_a', 200, o.afterBody ?? marked)
  return {
    probeExchange: probe,
    privilegedControlExchange: priv,
    beforeReadExchange: beforeRead,
    afterReadExchange: afterRead,
    anonExchanges: [anon],
    transcript: [priv, beforeRead, anon, afterRead],
    targetTenant: 'tenant-a',
    readbackMarker: MARKER,
    readbackField: 'label',
  }
}
function readInput(
  o: { probeStatus?: number; probeBody?: unknown } = {},
): Omit<IntraTenantRbacInput, 'premise'> {
  const bill = { plan: 'enterprise', seats: 40, invoices: [{ id: 'inv_1', total: 4200 }] }
  const priv = ex('owner_read', 1, 'GET', BILLING, 'owner_a', 200, bill)
  const probe = ex('prb', 2, 'GET', BILLING, 'member_a', o.probeStatus ?? 200, o.probeBody ?? bill)
  const anon = ex('denied', 3, 'GET', BILLING, null, 401, { error: 'authentication_required' })
  return {
    probeExchange: probe,
    privilegedControlExchange: priv,
    anonExchanges: [anon],
    transcript: [priv, anon],
    targetTenant: 'tenant-a',
  }
}

/** The premise exactly as the host binds it for the input's probe under the armed policy. */
function hostPremise(input: Omit<IntraTenantRbacInput, 'premise'>): IntraTenantRolePremise {
  disarmDeclaredRolePolicy()
  armDeclaredRolePolicy(parse(JSON.stringify(POLICY_JSON)), [ORIGIN])
  try {
    const r = resolveFor(input.probeExchange)
    assert.equal(r.kind, 'bound', JSON.stringify(r))
    return (r as Extract<typeof r, { kind: 'bound' }>).premise
  } finally {
    disarmDeclaredRolePolicy()
  }
}
const verdict = (input: Omit<IntraTenantRbacInput, 'premise'>, premise: unknown) =>
  evaluateIntraTenantRbac({ ...input, premise: premise as IntraTenantRolePremise })

test('host resolution: no-op without --policy; origin-scoped; every matching rule must restrict the actor', () => {
  const probe = writeInput().probeExchange
  assert.deepEqual(resolveFor(probe), { kind: 'unbound', reason: 'no_policy' })
  const policy = parse(JSON.stringify(POLICY_JSON))
  armDeclaredRolePolicy(policy, ['http://127.0.0.1:9999'])
  try {
    assert.throws(() => armDeclaredRolePolicy(policy, [ORIGIN]), /already armed/)
    assert.deepEqual(resolveFor(probe), { kind: 'unbound', reason: 'origin_not_armed' })
  } finally {
    disarmDeclaredRolePolicy()
  }
  const permissive = parse(
    withRules([
      rule0,
      { ...rule0, id: 'members-rotate', summary: 'members may rotate', requiredRole: 'member' },
    ]),
  )
  armDeclaredRolePolicy(permissive, [ORIGIN])
  try {
    assert.deepEqual(resolveFor(probe), { kind: 'unbound', reason: 'actor_not_restricted' })
    const other = { ...probe, path: '/api/orgs/org-a/api-keys/list' }
    assert.deepEqual(resolveFor(other), { kind: 'unbound', reason: 'no_matching_rule' })
    const wrongMethod = { ...probe, method: 'PUT' }
    assert.deepEqual(resolveFor(wrongMethod), { kind: 'unbound', reason: 'no_matching_rule' })
  } finally {
    disarmDeclaredRolePolicy()
  }
  assert.deepEqual(
    policyCounters,
    [
      'coding_prove.rbac.declared_policy.origin_not_armed',
      'coding_prove.rbac.declared_policy.actor_not_restricted',
      'coding_prove.rbac.declared_policy.no_matching_rule',
      'coding_prove.rbac.declared_policy.no_matching_rule',
    ],
    'counted outcomes; silent without --policy',
  )
  const p = hostPremise(writeInput()) as Extract<
    IntraTenantRolePremise,
    { kind: 'declared_policy' }
  >
  assert.equal(p.policyDigest, policy.policyDigest)
  assert.deepEqual(
    [p.policyRuleId, p.operationKey, p.pathPattern, p.effect, p.requiredRole, p.hostVerified],
    ['keys-rotate', `POST ${ROTATE}`, '/api/orgs/:org/api-keys/rotate', 'write', 'owner', true],
  )
})

test('kernel: host-bound premise + full wire proof confirms; clean twin 403 / empty readback / forged digest reject', () => {
  const w = writeInput()
  const premise = hostPremise(w) as Extract<IntraTenantRolePremise, { kind: 'declared_policy' }>
  const vw = verdict(w, premise)
  assert.equal(vw.confirmed, true, vw.reason)
  assert.equal(vw.evidence.premiseKind, 'declared_policy')
  const r = readInput()
  const vr = verdict(r, hostPremise(r))
  assert.equal(vr.confirmed, true, vr.reason)
  const twin = verdict(
    writeInput({ probeStatus: 403, afterBody: { keys: [{ id: 'key_1', label: 'primary' }] } }),
    premise,
  )
  assert.deepEqual([twin.confirmed, twin.rejectedBy], [false, 'probe_not_ok'], twin.reason)
  const empty = verdict(writeInput({ afterBody: { keys: [] } }), premise)
  assert.deepEqual(
    [empty.confirmed, empty.rejectedBy],
    [false, 'readback_marker_not_observed'],
    empty.reason,
  )
  const forged = verdict(w, { ...premise, policyDigest: premise.policyDigest.toUpperCase() })
  assert.deepEqual(
    [forged.confirmed, forged.rejectedBy],
    [false, 'unverified_role_restriction_premise'],
  )
})

// End to end: armed `--policy` -> real `settleProveIntraTenantRbac` -> kernel (no ledger, no guard anchor).
const S_ORIGIN = 'http://127.0.0.1:9'
const S_MARK = 'kovo_rb_5e2a9c7b1d3f4a6c8e0b2d4f6a8c0e1d'
const S_PATH = '/api/projects/prj-owner-77/settings'
const sPersonas = [
  { id: 'admin', tenant: 'tenant-a', role: 'admin' },
  { id: 'member', tenant: 'tenant-a', role: 'member' },
]
function sEx(
  exchangeId: string,
  seq: number,
  who: string,
  method: string,
  status: number,
  responseJson: unknown,
  roleTag: string,
  body?: unknown,
): RecordedProveExchange {
  const anon = who === 'anonymous'
  const requestBody = body === undefined ? undefined : JSON.stringify(body)
  return {
    exchangeId,
    seq,
    origin: S_ORIGIN,
    method,
    path: S_PATH,
    pathAndQuery: S_PATH,
    query: {},
    rawRequestUrl: S_PATH,
    rawRequestHeaders: {},
    rawRequestBody: requestBody,
    requestHeaders: { accept: 'application/json' },
    requestBody,
    requestJson: body,
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(responseJson),
    responseJson,
    actorPersona: who,
    actorTenant: anon ? null : 'tenant-a',
    actorRole: anon ? null : (sPersonas.find(p => p.id === who)?.role ?? null),
    credentialFingerprint: anon ? null : `fp-${who}`,
    usedHandles: [],
    roleTag,
  } as RecordedProveExchange
}
function sRound(probeStatus = 200): RecordedProveExchange[] {
  const write = (id: string, seq: number, who: string, status: number, v: string, tag: string) =>
    sEx(id, seq, who, 'POST', status, status === 200 ? { motd: v } : { error: 'no' }, tag, {
      motd: v,
    })
  const after = { motd: probeStatus === 200 ? S_MARK : 'admin-set' }
  return [
    write('priv', 1, 'admin', 200, 'admin-set', 'privilegedControl'),
    sEx('before', 2, 'admin', 'GET', 200, { motd: 'admin-set' }, 'beforeRead'),
    write('probe', 3, 'member', probeStatus, S_MARK, 'probe'),
    write('anon', 4, 'anonymous', 401, 'anon', 'control'),
    sEx('after', 5, 'admin', 'GET', 200, after, 'afterRead'),
  ]
}
async function sSettle(exchanges: RecordedProveExchange[]) {
  const counters = new Map<string, number>()
  const out = await settleProveIntraTenantRbac(
    {
      kernel: createProveHostKernel(),
      personas: sPersonas,
      personaInfoOf: p => sPersonas.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
      credentialFingerprintOf: p => `fp-${p}`,
      roleWitnesses: { kind: 'unavailable', reason: 'test_no_ledger' },
      ensureAnonControl: async () => undefined,
      guardAnchors: { kind: 'unavailable', reason: 'test_no_repo' },
      scriptGuardAnchor: null,
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
      onCounter: n => void counters.set(n, (counters.get(n) ?? 0) + 1),
      hostOrder: sequentialRoundHostOrder(() => exchanges),
      factLogSeqOf: preRoundFactLogTestSeq(() => exchanges),
      memberAlive: { kind: 'unavailable', reason: 'test_no_alive_seam' },
      smallDomainK6: NO_SMALL_DOMAIN_K6,
      wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
      originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
    },
    exchanges,
    { oracle: 'intra_tenant_rbac', script: '' },
    undefined,
    S_MARK,
  )
  return { out, counters }
}
const S_POLICY = withRules([
  {
    ...rule0,
    id: 'project-settings',
    methods: ['POST'],
    pathPatterns: ['/api/projects/:id/settings'],
    requiredRole: 'admin',
  },
])

test('settlement e2e: no-op without --policy; armed rule binds declared_policy and the kernel confirms', async () => {
  disarmDeclaredRolePolicy()
  const none = await sSettle(sRound())
  assert.equal(none.out.confirmed, false)
  assert.equal(none.out.reasonCode, 'missing_role_restriction_premise', String(none.out.hint))
  assert.ok(
    ![...none.counters.keys()].some(k => k.includes('declared_policy')),
    'silent without --policy',
  )
  assert.doesNotMatch(String(none.out.hint), /declared_policy_unbound/)
  armDeclaredRolePolicy(parse(S_POLICY), [S_ORIGIN])
  try {
    const { out, counters } = await sSettle(sRound())
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
    assert.equal((out.receipt?.evidence as { premiseKind?: string }).premiseKind, 'declared_policy')
    assert.equal(counters.get('coding_prove.rbac.declared_policy.bound'), 1)
    const twin = await sSettle(sRound(403))
    assert.equal(twin.out.confirmed, false, 'clean-twin 403 never confirms under a declared rule')
  } finally {
    disarmDeclaredRolePolicy()
  }
  armDeclaredRolePolicy(parse(S_POLICY), ['http://127.0.0.1:10'])
  try {
    const off = await sSettle(sRound())
    assert.equal(off.out.confirmed, false)
    assert.match(String(off.out.hint), /declared_policy_unbound=origin_not_armed/)
  } finally {
    disarmDeclaredRolePolicy()
  }
})

const personaFile = (privilege: unknown): string => {
  const path = join(scratch, `persona-${++fileSeq}.json`)
  writeFileSync(
    path,
    JSON.stringify({
      authKind: 'bearer',
      secret: 'tok-legacy-user-0123456789',
      tenantRef: 'tenant-a',
      privilege,
    }),
    { mode: 0o600 },
  )
  return path
}

test('persona file: legacy privilege "user" (trimmed, any case) is the member tier; other aliases still fail', () => {
  for (const spelling of ['user', ' User ', 'USER'])
    assert.equal(
      loadPersonaSpecs(`m:${personaFile(spelling)}`, [ORIGIN], true)[0]?.privilege,
      'member',
      spelling,
    )
  assert.equal(
    loadPersonaSpecs(`m:${personaFile('member')}`, [ORIGIN], true)[0]?.privilege,
    'member',
  )
  assert.throws(
    () => loadPersonaSpecs(`m:${personaFile('users')}`, [ORIGIN], true),
    /"privilege" must be one of/,
  )
})

// ---------------------------------------------------------------------------------------------------------------
// Real `scripts/cli.ts` process against a 127.0.0.1 origin; the only stub is an `--import` preload replacing
// `Execution.start` with a dump of the production `declaredPolicyOf` step, the stored scope note and personas.
// ---------------------------------------------------------------------------------------------------------------
let server: Server
let liveOrigin = ''
before(async () => {
  server = createServer((_req, res) =>
    res.writeHead(200, { 'content-type': 'application/json' }).end('{}'),
  )
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const addr = server.address()
  liveOrigin = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
})
after(() => {
  server.closeAllConnections()
  return new Promise<void>(r => server.close(() => r()))
})

const src = (path: string): string => JSON.stringify(pathToFileURL(join(ROOT, path)).href)
const preload = join(scratch, 'policy-dump-preload.mjs')
writeFileSync(
  preload,
  `
import { appendFileSync } from 'node:fs'
import { Execution } from ${src('src/server/execution.ts')}
import { declaredPolicyOf } from ${src('src/server/boundary/policy/declared-role-policy.ts')}
const dump = process.env.KOVO_TEST_POLICY_DUMP
const probe = () => {
  const counters = []
  const fact = () => ({ origin: process.env.KOVO_TEST_POLICY_ORIGIN, operationKey: 'POST /api/orgs/org-a/api-keys/rotate',
    isReadOperation: false, transport: 'rest' })
  return { resolution: declaredPolicyOf({ actorRole: 'member' }, fact, n => counters.push(n)), counters }
}
Execution.prototype.start = async function () {
  const [run] = this.storage.runnable()
  const notes = this.storage.listProjectSpecsFull(run.projectId)
    .filter(s => s.name === 'declared-role-policy').map(s => s.content)
  const personas = this.storage.session.listProjectPersonas(run.projectId).map(p => [p.handle, p.privilege ?? null])
  appendFileSync(dump, JSON.stringify({ stage: 'run', ...probe(), notes, personas }) + '\\n')
  this.storage.event(run.id, 'v9.option7.completed', 'completed', { stopReason: 'finished' })
  this.storage.updateRun(run.id, { phase: 'complete', status: 'complete' })
}
process.on('exit', () => appendFileSync(dump, JSON.stringify({ stage: 'exit', ...probe() }) + '\\n'))
`,
)

interface CliRun {
  readonly code: number | null
  readonly stdout: string
  readonly stderr: string
}
function runCli(
  t: TestContext,
  args: readonly string[],
  env: Record<string, string> = {},
): Promise<CliRun> {
  return new Promise((resolvePromise, reject) => {
    const { child } = spawnDisposable(t, process.execPath, [...PRODUCTION_NODE_FLAGS, ...args], {
      cwd: ROOT,
      env: { ...process.env, NODE_TEST_CONTEXT: '', ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = '',
      stderr = ''
    child.stdout?.on('data', (c: Buffer) => (stdout += c.toString()))
    child.stderr?.on('data', (c: Buffer) => (stderr += c.toString()))
    child.on('error', reject)
    child.on('close', code => resolvePromise({ code, stdout, stderr }))
  })
}

type DumpLine = {
  stage: 'run' | 'exit'
  resolution: {
    kind: string
    reason?: string
    premise?: { policyDigest: string; policyRuleId: string }
  }
  counters: string[]
  notes?: string[]
  personas?: [string, string | null][]
}
async function runScan(
  t: TestContext,
  name: string,
  extra: readonly string[],
): Promise<CliRun & { dump: DumpLine[] }> {
  const dump = join(scratch, `${name}.ndjson`)
  writeFileSync(dump, '')
  const args = [
    '--import',
    preload,
    'scripts/cli.ts',
    '--local-lab',
    '--origin',
    liveOrigin,
    '--no-llm',
  ]
  const res = await runCli(
    t,
    [...args, '--timeout-sec', '5', '--output-dir', join(scratch, name), ...extra],
    {
      KOVO_ALLOW_LOCAL_LAB: '1',
      KOVO_TEST_POLICY_DUMP: dump,
      KOVO_TEST_POLICY_ORIGIN: liveOrigin,
    },
  )
  const lines = readFileSync(dump, 'utf8').split('\n').filter(Boolean)
  return { ...res, dump: lines.map(l => JSON.parse(l) as DumpLine) }
}

// The two real-CLI tests touch disjoint scratch paths and spawn their own processes: run them concurrently.
describe('real CLI', { concurrency: true }, () => {
  test(
    'real CLI: `scan --policy` arms the scan origins + scope note; omitted = zero impact; invalid fails fast',
    {
      timeout: 30_000,
    },
    async t => {
      const policyPath = join(scratch, 'scan-policy.yaml')
      writeFileSync(policyPath, POLICY_YAML)
      const digest = parse(POLICY_YAML).policyDigest
      const persona = `m:${personaFile('user')}`
      const bad = join(scratch, 'bad-policy.json')
      writeFileSync(bad, withRules([{ ...rule0, pathPatterns: ['/**'] }]))
      const outDir = join(scratch, 'bad-scan-out')
      // Four independent CLI processes (own dump files / output dirs): start them together.
      const [armed, plain, res, twice] = await Promise.all([
        runScan(t, 'armed', ['--policy', policyPath, '--persona', persona]),
        runScan(t, 'plain', ['--persona', persona]),
        runCli(t, [
          'scripts/cli.ts',
          'scan',
          '--origin',
          liveOrigin,
          '--policy',
          bad,
          '--output-dir',
          outDir,
        ]),
        runCli(t, ['scripts/cli.ts', '--origin', liveOrigin, '--policy', bad, '--policy', bad]),
      ])

      assert.equal(armed.code, 0, armed.stderr)
      const [run, exit] = armed.dump
      assert.equal(run?.stage, 'run', JSON.stringify(armed.dump))
      assert.equal(run.resolution.kind, 'bound', JSON.stringify(run.resolution))
      assert.deepEqual(
        [run.resolution.premise?.policyRuleId, run.resolution.premise?.policyDigest],
        ['keys-rotate', digest],
      )
      assert.deepEqual(run.counters, ['coding_prove.rbac.declared_policy.bound'])
      assert.equal(run.notes?.length, 1)
      assert.match(run.notes![0]!, new RegExp(`digest ${digest}, 2 rules`))
      assert.match(
        run.notes![0]!,
        /- keys-rotate \[write\] POST \/api\/orgs\/:org\/api-keys\/rotate requires owner/,
      )
      assert.deepEqual(
        run.personas,
        [['m', 'member']],
        'legacy "user" persona-file privilege stored as member',
      )
      assert.deepEqual(
        exit?.resolution,
        { kind: 'unbound', reason: 'no_policy' },
        'scan teardown disarms the policy',
      )

      assert.equal(plain.code, 0, plain.stderr)
      assert.equal(plain.dump[0]?.stage, 'run')
      assert.deepEqual(plain.dump[0]!.resolution, { kind: 'unbound', reason: 'no_policy' })
      assert.deepEqual(plain.dump[0]!.counters, [], 'no counters without --policy')
      assert.deepEqual(plain.dump[0]!.notes, [], 'no scope note without --policy')

      assert.equal(res.code, 1)
      assert.match(res.stderr, /--policy .*bad-policy\.json: .*bare wildcard/)
      assert.throws(() => readdirSync(outDir), 'no output dir / SQLite store is created')
      assert.equal(twice.code, 1)
      assert.match(twice.stderr, /--policy may be given only once/)
    },
  )

  test(
    'real CLI: `policy draft` writes a starter that loads through the same fail-closed loader',
    {
      timeout: 30_000,
    },
    async t => {
      const repo = join(scratch, 'repo')
      mkdirSync(join(repo, 'src', 'lib'), { recursive: true })
      mkdirSync(join(repo, 'src', 'teams'), { recursive: true })
      writeFileSync(
        join(repo, 'src', 'lib', 'team-access.ts'),
        "export function assertOwner(ctx: Ctx) {\n  if (ctx.membership.role !== 'OWNER') throw new ForbiddenException()\n}\n",
      )
      writeFileSync(
        join(repo, 'src', 'teams', 'teams.controller.ts'),
        [
          "import { Controller, Delete, Param, Req } from '@nestjs/common'",
          "import { assertOwner } from '../lib/team-access'",
          "@Controller('teams')",
          'export class RecordsController {',
          '  constructor(private readonly recordsService: RecordsService) {}',
          "  @Delete(':id')",
          "  async deleteTeam(@Req() req: Request, @Param('id') id: string) {",
          '    assertOwner(req.ctx)',
          '    return this.recordsService.remove(id)',
          '  }',
          '}',
        ].join('\n'),
      )
      const personas = join(scratch, 'personas.json')
      writeFileSync(
        personas,
        JSON.stringify([{ handle: 'm', role: 'member', headers: { cookie: 'sid=never-copied' } }]),
      )
      const out = join(scratch, 'drafted-policy.yaml')
      const [res, usage] = await Promise.all([
        runCli(t, [
          'scripts/cli.ts',
          'policy',
          'draft',
          '--repo',
          repo,
          '--personas',
          personas,
          '--out',
          out,
        ]),
        runCli(t, ['scripts/cli.ts', 'policy', 'draft', '--repo', repo]),
      ])
      assert.equal(res.code, 0, res.stderr)
      const text = readFileSync(out, 'utf8')
      assert.ok(!text.includes('never-copied'), 'persona credentials never reach the draft')
      assert.match(text, /# Persona roles: member/)
      const policy = parse(text)
      assert.equal(JSON.parse(res.stdout.trim()).policyDigest, policy.policyDigest)
      assert.deepEqual(
        policy.rules.map(r => [r.methods, r.pathPatterns, r.requiredRole, r.effect]),
        [[['DELETE'], ['/teams/:id'], 'owner', 'delete']],
      )
      assert.equal(usage.code, 8, 'missing --out is a usage error')
    },
  )
})
