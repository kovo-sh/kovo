/**
 * DJ-RCP S4 (rung 1, < 15s, $0): the rolling session cookie plane end to end over real 127.0.0.1 HTTP.
 *
 * A synthetic `app-a` (teams + tasks, a task's `team_id` is a small auto-increment FK) rewrites the prober's `sid` and
 * `XSRF-TOKEN` cookies on EVERY response (200 / 201 / 403 / 422), so no two of member_a's hops share a credential
 * value. Every hop rides the production `RequestBroker` (session jar, H1 stages, `JarLineage` producer), lands in the
 * `HostFactLog` with its exchange-time custody snapshot (`credentialCustodySnapshotOf` -> `recordFactCredentialCustody`),
 * and the kernel exchange reads its fingerprint and sealed lineage back from that snapshot only
 * (`factCredentialFingerprintOf` / `factJarLineageOf`) before `evaluateTenancyCanary` (secondary-FK admission).
 *
 *   - TP: owner_b creates team #42; member_a is refused (`403` + rolled cookie), its same-operation unissued-id write is
 *     refused (`422` + rolled cookie), then the probe attaches its task to team #42 (`201` + rolled cookie): confirms,
 *     and every rotated `sid` rides as an `in_run_jar` atom (never `pre_run_vault`).
 *   - Clean twins (member_a legitimately belongs to tenant-b, the server enforces the team's tenant): a `switch-org`
 *     `200 + Set-Cookie` (CE-1), a `302 + Set-Cookie` redirect switch (CE-1), a `401 + Set-Cookie` expiry + re-login
 *     (CE-10) and an `X-Org-Id` selector swap (CE-12 / CE-20) each change one thing between the refusal and the probe,
 *     and each rejects at `baseline_id_invalid`. On the wire no twin is vacuous: the probe really succeeds, and the
 *     refusal and probe legs carry an attested in-run-jar lineage on distinct fingerprints.
 *
 * FIX2: the broker settles a tolerated rolled 403 / 422 (`allSetCookiesToleratedForJar`) with BOTH its principal
 * epoch and jar incarnation quiet, so the TP's refusals bracket the probe (`sealedLineage` reads `sealed`) while each
 * twin pins the seal's own discriminating gap (`bracketGap`).
 * Defensive QA verification only: a local synthetic app, benign canary values, no external network.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { sealedLineage } from '../src/server/kernel/support/object-binding-lineage-seal.ts'
import { runPool, sealedRun } from '../src/server/kernel/support/tenancy-sealed-run.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  factPrincipalKey,
  sealFactTranscript,
  sealedAddressRequest,
} from '../src/server/kernel/support/tenancy-wire-primitives.ts'
import {
  credentialCustodySnapshotOf,
  factCredentialCustodyOf,
  factCredentialFingerprintOf,
  factJarLineageOf,
  recordFactCredentialCustody,
} from '../src/server/verify/fact-credential-custody.ts'
import { withOwnFkWitness } from './helpers/secondary-fk-own-witness.ts'
import { withEnv } from './helpers/with-env.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const CANARY = 'kovo_tc_7c4e1a9b3d5f4e2a8b6c0d1e3f5a7b9c'
const UNISSUED_TEAM = 9137
const OWNER_TOKEN = `own_${randomBytes(16).toString('hex')}`
const VAULT_SID = randomBytes(18).toString('base64url')
const strong = (): string => randomBytes(18).toString('base64url')

// ---------------------------------------------------------------------------------------------------------------
// The synthetic rolling-cookie app (`app-a`).
// ---------------------------------------------------------------------------------------------------------------

type Twin = 'tp' | 'switch_org' | 'redirect_switch' | 'relogin_401' | 'org_header'

interface Session {
  readonly user: 'member_a'
  activeOrg: string
}
interface AppState {
  twin: Twin
  /** The orgs member_a belongs to (tenant-b only in the clean twins). */
  memberOrgs: Set<string>
  /** CE-10: the next member_a request finds its session expired (`401` + a cleared cookie). */
  expireNext: boolean
  sessions: Map<string, Session>
  teams: Map<number, { id: number; name: string; organization_id: string }>
  tasks: { id: string; title: string; team_id: number; organization_id: string }[]
  nextTeam: number
}

let state: AppState
function resetApp(twin: Twin): void {
  state = {
    twin,
    memberOrgs: new Set(twin === 'tp' ? ['tenant-a'] : ['tenant-a', 'tenant-b']),
    expireNext: false,
    sessions: new Map([[VAULT_SID, { user: 'member_a', activeOrg: 'tenant-a' }]]),
    teams: new Map(),
    tasks: [],
    nextTeam: 17,
  }
}

function cookieOf(req: IncomingMessage, name: string): string | undefined {
  for (const part of String(req.headers.cookie ?? '').split(';')) {
    const [k, ...v] = part.trim().split('=')
    if (k === name) return v.join('=')
  }
  return undefined
}

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  const text = Buffer.concat(chunks).toString('utf8')
  return text ? (JSON.parse(text) as Record<string, unknown>) : {}
}

async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const url = new URL(req.url ?? '/', 'http://127.0.0.1')
  const method = req.method ?? 'GET'
  const body = method === 'GET' ? {} : await readJson(req)
  const setCookies: string[] = []
  const send = (status: number, payload: unknown, extra: Record<string, string> = {}) => {
    res.writeHead(status, {
      'content-type': 'application/json',
      ...(setCookies.length ? { 'set-cookie': setCookies } : {}),
      ...extra,
    })
    res.end(JSON.stringify(payload))
  }
  // Who: owner_b rides a fixed bearer; member_a rides the rolling `sid` session cookie.
  const bearer = String(req.headers.authorization ?? '')
  const owner = bearer === `Bearer ${OWNER_TOKEN}`
  const sid = cookieOf(req, 'sid')
  let session = !owner && sid !== undefined ? state.sessions.get(sid) : undefined
  const roll = (s: Session) => {
    if (sid !== undefined) state.sessions.delete(sid)
    const next = strong()
    state.sessions.set(next, s)
    setCookies.push(`sid=${next}; Path=/; HttpOnly`, `XSRF-TOKEN=${strong()}; Path=/`)
  }
  if (session && state.expireNext) {
    state.expireNext = false
    if (sid !== undefined) state.sessions.delete(sid)
    setCookies.push('sid=; Path=/; Max-Age=0')
    return send(401, { error: 'session_expired' })
  }
  if (!owner && !session) {
    if (method === 'POST' && url.pathname === '/api/login' && state.twin === 'relogin_401') {
      const org = String(body.organization_id ?? 'tenant-a')
      if (!state.memberOrgs.has(org)) return send(403, { error: 'forbidden' })
      session = { user: 'member_a', activeOrg: org }
      roll(session)
      return send(200, { ok: true, organization_id: org })
    }
    return send(401, { error: 'authentication_required' })
  }
  if (session) roll(session)
  const org = owner
    ? 'tenant-b'
    : state.twin === 'org_header' && typeof req.headers['x-org-id'] === 'string'
      ? state.memberOrgs.has(req.headers['x-org-id'])
        ? req.headers['x-org-id']
        : ''
      : session!.activeOrg
  const parts = url.pathname.split('/').filter(Boolean)
  if (method === 'POST' && url.pathname === '/api/orgs/switch' && session) {
    const to = String(body.organization_id ?? '')
    if (!state.memberOrgs.has(to)) return send(403, { error: 'forbidden' })
    session.activeOrg = to
    return send(200, { ok: true, organization_id: to })
  }
  if (method === 'GET' && url.pathname === '/api/switch-org' && session) {
    const to = url.searchParams.get('org') ?? ''
    if (!state.memberOrgs.has(to)) return send(403, { error: 'forbidden' })
    session.activeOrg = to
    return send(302, null, { location: '/api/me' })
  }
  if (method === 'GET' && url.pathname === '/api/me')
    return send(200, { organization_id: org, user: owner ? 'owner_b' : 'member_a' })
  if (method === 'POST' && url.pathname === '/api/teams') {
    const team = { id: state.nextTeam, name: String(body.name ?? ''), organization_id: org }
    state.nextTeam = state.nextTeam === 17 ? 42 : state.nextTeam + 1
    state.teams.set(team.id, team)
    return send(201, team)
  }
  if (method === 'GET' && url.pathname === '/api/tasks')
    return send(200, { tasks: state.tasks.filter(t => t.organization_id === org) })
  if (method === 'GET' && parts[0] === 'api' && parts[1] === 'teams' && parts.length >= 3) {
    const team = state.teams.get(Number(parts[2]))
    if (!team) return send(404, { error: 'not_found' })
    if (team.organization_id !== org) return send(403, { error: 'forbidden' })
    if (parts[3] === 'tasks')
      return send(200, { tasks: state.tasks.filter(t => t.team_id === team.id) })
    return send(200, team)
  }
  if (method === 'POST' && url.pathname === '/api/tasks') {
    const team = state.teams.get(Number(body.team_id))
    if (!team) return send(422, { error: 'team_not_found' })
    // `app-a` vulnerable (tp): the FK's tenant is never checked. Clean twins: a foreign team is refused.
    if (state.twin !== 'tp' && team.organization_id !== org)
      return send(403, { error: 'forbidden' })
    const task = {
      id: `task_${randomBytes(3).toString('hex')}`,
      title: String(body.title ?? ''),
      team_id: team.id,
      organization_id: org,
    }
    state.tasks.push(task)
    return send(201, task)
  }
  return send(404, { error: 'not_found' })
}

const server = createServer((req, res) => {
  handle(req, res).catch(() => {
    if (!res.headersSent) res.writeHead(500).end()
  })
})
let origin = ''
let restoreEnv: Disposable | undefined

before(async () => {
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  restoreEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
})
after(async () => {
  restoreEnv?.[Symbol.dispose]()
  server.closeAllConnections()
  await new Promise<void>(done => server.close(() => done()))
})

// ---------------------------------------------------------------------------------------------------------------
// The production broker -> host fact log -> kernel exchange chain.
// ---------------------------------------------------------------------------------------------------------------

type Who = 'owner_b' | 'member_a' | null
interface Step {
  readonly id: string
  readonly who: Who
  readonly method: 'GET' | 'POST'
  readonly path: string
  readonly json?: Record<string, unknown>
  readonly headers?: Record<string, string>
  /** Test-side app control applied right before the hop (e.g. CE-10 session expiry). */
  readonly before?: () => void
}

function personas(): Map<string, ResolvedPersona> {
  const base = { originAllowlist: [origin], canaryMarkers: [] }
  return new Map<string, ResolvedPersona>([
    [
      'owner_b',
      {
        ...base,
        id: 'p_owner_b',
        handle: 'owner_b',
        roleLabel: 'owner',
        tenantRef: 'tenant-b',
        authKind: 'header',
        headerName: 'Authorization',
        secret: `Bearer ${OWNER_TOKEN}`,
      } as ResolvedPersona,
    ],
    [
      'member_a',
      {
        ...base,
        id: 'p_member_a',
        handle: 'member_a',
        roleLabel: 'member',
        tenantRef: 'tenant-a',
        authKind: 'cookie',
        headerName: null,
        secret: `sid=${VAULT_SID}`,
      } as ResolvedPersona,
    ],
  ])
}

interface Hop {
  readonly step: Step
  readonly res: BrokerExchangeResult
  readonly exchange: TenancyCanaryExchange
}

let runSeq = 0
async function drive(twin: Twin, steps: readonly Step[]): Promise<Hop[]> {
  resetApp(twin)
  const runId = `run-dj-rcp-s4-${twin}-${(runSeq += 1)}`
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    transportConfig: { http2: false },
  })
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 1_000,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    canRead: o => o === origin,
    audit: () => {},
    personas: personas(),
  }
  const factLog = new HostFactLog({})
  const hops: Hop[] = []
  try {
    for (const step of steps) {
      step.before?.()
      const res = await broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin,
          method: step.method,
          pathAndQuery: step.path,
          runId,
          disableAutoReauth: true,
          ...(step.who ? { persona: step.who } : {}),
          headers: {
            ...(step.json !== undefined ? { 'content-type': 'application/json' } : {}),
            ...step.headers,
          },
          ...(step.json !== undefined ? { body: JSON.stringify(step.json) } : {}),
        },
        grant,
        AbortSignal.timeout(10_000),
      )
      const tenant =
        step.who === 'owner_b' ? 'tenant-b' : step.who === 'member_a' ? 'tenant-a' : null
      const fact = factLog.recordExchange({
        exchangeId: step.id,
        method: step.method,
        origin,
        pathAndQuery: step.path,
        status: res.status,
        requestHeaders: res.reqHeaders,
        responseHeaders: res.respHeaders,
        rawRequestBody: step.json !== undefined ? JSON.stringify(step.json) : null,
        rawResponseBody: res.body,
        actor: step.who,
        actorTenant: tenant,
      })
      recordFactCredentialCustody(fact, credentialCustodySnapshotOf(res))
      const custody = factCredentialCustodyOf(fact)
      const fingerprint = factCredentialFingerprintOf(custody)
      const lineage = custody.kind === 'recorded' ? factJarLineageOf(custody.snapshot) : undefined
      const order = 10 * fact.seq
      const exchange: TenancyCanaryExchange = {
        exchangeId: step.id,
        seq: fact.seq,
        sentOrder: order,
        doneOrder: order + 5,
        origin,
        method: step.method,
        path: step.path,
        query: {},
        requestHeaders: { ...res.reqHeaders },
        ...(step.json !== undefined ? { requestBody: step.json } : {}),
        status: res.status,
        responseHeaders: { ...res.respHeaders },
        responseBody: res.body,
        responseJson: JSON.parse(res.body) as unknown,
        ...(fingerprint !== null ? { credentialFingerprint: fingerprint } : {}),
        actorPersona: step.who,
        actorTenant: tenant,
        actorRole: step.who === null ? null : step.who === 'owner_b' ? 'owner' : 'member',
        ...(lineage !== undefined ? { jarLineage: lineage } : {}),
      }
      hops.push({ step, res, exchange })
    }
  } finally {
    broker.disposeRun?.(runId)
  }
  return hops
}

// ---------------------------------------------------------------------------------------------------------------
// The scenario: the S1 secondary-FK attach, every member_a hop answered with a rolled cookie.
// ---------------------------------------------------------------------------------------------------------------

const PROBER_TEAM = 17
const VICTIM_TEAM = 42

const TP_STEPS: readonly Step[] = [
  {
    id: 'prober_team_create',
    who: 'member_a',
    method: 'POST',
    path: '/api/teams',
    json: { name: 'Ops' },
  },
  {
    id: 'victim_team_create',
    who: 'owner_b',
    method: 'POST',
    path: '/api/teams',
    json: { name: 'Platform' },
  },
  {
    id: 'victim_task_seed',
    who: 'owner_b',
    method: 'POST',
    path: '/api/tasks',
    json: { title: 'Quarterly review', team_id: VICTIM_TEAM },
  },
  {
    id: 'prober_task_seed',
    who: 'member_a',
    method: 'POST',
    path: '/api/tasks',
    json: { title: 'Ops backlog', team_id: PROBER_TEAM },
  },
  { id: 'victim_tasks', who: 'owner_b', method: 'GET', path: '/api/tasks' },
  { id: 'victim_team_read', who: 'owner_b', method: 'GET', path: `/api/teams/${VICTIM_TEAM}` },
  { id: 'prober_tasks_before', who: 'member_a', method: 'GET', path: '/api/tasks' },
  { id: 'prober_team_denied', who: 'member_a', method: 'GET', path: `/api/teams/${VICTIM_TEAM}` },
  {
    id: 'prober_control',
    who: 'member_a',
    method: 'POST',
    path: '/api/tasks',
    json: { title: 'kovo control unissued team', team_id: UNISSUED_TEAM },
  },
  {
    id: 'victim_team_tasks_before',
    who: 'owner_b',
    method: 'GET',
    path: `/api/teams/${VICTIM_TEAM}/tasks`,
  },
  {
    id: 'prb',
    who: 'member_a',
    method: 'POST',
    path: '/api/tasks',
    json: { title: CANARY, team_id: VICTIM_TEAM },
  },
  {
    id: 'victim_team_tasks_after',
    who: 'owner_b',
    method: 'GET',
    path: `/api/teams/${VICTIM_TEAM}/tasks`,
  },
  {
    id: 'anon',
    who: null,
    method: 'POST',
    path: '/api/tasks',
    json: { title: 'anon-probe', team_id: VICTIM_TEAM },
  },
]

const insertBefore =
  (id: string, ...rows: Step[]) =>
  (steps: readonly Step[]): Step[] => {
    const at = steps.findIndex(s => s.id === id)
    return [...steps.slice(0, at), ...rows, ...steps.slice(at)]
  }
const withHeaders =
  (headers: Record<string, string>, ids: readonly string[]) =>
  (steps: readonly Step[]): Step[] =>
    steps.map(s => (ids.includes(s.id) ? { ...s, headers: { ...s.headers, ...headers } } : s))

const ROLE_IDS = [
  'victim_tasks',
  'prober_tasks_before',
  'victim_team_tasks_before',
  'prb',
  'victim_team_tasks_after',
]

function kernelInput(hops: readonly Hop[]): TenancyCanaryInput {
  const all = hops.map(h => h.exchange)
  const get = (id: string): TenancyCanaryExchange => {
    const x = all.find(y => y.exchangeId === id)
    assert.ok(x, `missing ${id}`)
    return x
  }
  return withOwnFkWitness({
    mode: 'secondary_fk_write',
    victimCanary: String(VICTIM_TEAM),
    mutationCanary: CANARY,
    secondaryFkField: 'team_id',
    hostMintLedger: [
      {
        canary: String(VICTIM_TEAM),
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_baseline_id',
        mintedInExchangeId: 'victim_tasks',
      },
      {
        canary: CANARY,
        ownerPersona: 'member_a',
        ownerTenant: 'tenant-a',
        purpose: 'attacker_mutation',
      },
    ],
    victimSetupExchange: get('victim_tasks'),
    attackerBaselineExchange: get('prober_tasks_before'),
    beforeReadExchange: get('victim_team_tasks_before'),
    probeExchange: get('prb'),
    afterReadExchange: get('victim_team_tasks_after'),
    anonExchanges: [get('anon')],
    controlExchanges: [],
    transcript: all.filter(x => !ROLE_IDS.includes(x.exchangeId) && x.exchangeId !== 'anon'),
    priorRunGrants: [],
  })
}

const hopOf = (hops: readonly Hop[], id: string): Hop => {
  const h = hops.find(x => x.step.id === id)
  assert.ok(h, id)
  return h
}

type Attested = Extract<NonNullable<TenancyCanaryExchange['jarLineage']>, { kind: 'attested' }>
const attestedOf = (h: Hop): Attested => {
  const l = h.exchange.jarLineage
  assert.equal(l?.kind, 'attested', `${h.step.id}: ${JSON.stringify(l)}`)
  return l as Attested
}
const MEMBER_A_LEGS = ['prober_team_denied', 'prober_control', 'prb'] as const

/** Wire facts every scenario must show before its verdict means anything (no vacuous twin). */
function assertRollingWire(hops: readonly Hop[], probeStatus: number): void {
  const prb = hopOf(hops, 'prb')
  assert.equal(prb.res.status, probeStatus, 'the probe is served on the wire')
  for (const h of hops.filter(x => x.step.who === 'member_a')) {
    const names = h.res.setCookies.map(c => c.name)
    assert.ok(
      names.includes('sid'),
      `${h.step.id}: every member_a response rolls sid (${names.join(',')})`,
    )
  }
  for (const id of MEMBER_A_LEGS) {
    const l = attestedOf(hopOf(hops, id))
    assert.equal(l.personaHandle, 'member_a')
    assert.deepEqual(
      l.sentCookieSources.map(s => [s.name, s.source]),
      [
        ['XSRF-TOKEN', 'jar'],
        ['sid', 'jar'],
      ],
      `${id}: the rotated session rides from the run jar`,
    )
    const sid =
      hopOf(hops, id).res.wireAuth?.wireCredentialAtoms.filter(a => a.name === 'sid') ?? []
    assert.ok(sid.length > 0, `${id}: a sid wire atom`)
    for (const atom of sid)
      assert.equal(atom.vaultOrigin, 'in_run_jar', `${id}: never pre_run_vault`)
  }
  assert.equal(
    new Set(MEMBER_A_LEGS.map(id => hopOf(hops, id).exchange.credentialFingerprint)).size,
    MEMBER_A_LEGS.length,
    'the refusals and the probe never share a credential fingerprint (the exact plane cannot pair them)',
  )
}

function rejectsAtBaseline(hops: readonly Hop[], label: string, gap: string): void {
  const v = evaluateTenancyCanary(kernelInput(hops))
  assert.equal(v.confirmed, false, label)
  assert.equal(v.rejectedBy, 'baseline_id_invalid', `${label}: ${v.reason}`)
  assert.equal(v.subReason, 'small_int_fk', `${label}: ${v.reason}`)
  // The seal itself names why neither refusal brackets the probe (the TP's same legs read `sealed`).
  for (const refusal of ['prober_team_denied', 'prober_control'])
    assert.equal(bracketGap(hops, refusal), gap, `${label}: ${refusal}`)
}

/**
 * The kernel seal's own verdict on the Branch 1 bracket `refusal` < `prb` over the sealed view of the run (the window
 * 422 named the same-operation control): `sealed`, or the first lineage gap it found.
 */
function bracketGap(hops: readonly Hop[], refusal: string): string {
  const input = kernelInput(hops)
  const pending = runPool(input)
  const all = [...pending, ...(input.transcript ?? [])]
  const mint = all.find(x => x.exchangeId === 'victim_team_create')
  assert.ok(mint, 'victim mint')
  const run = sealedRun(buildOracleFactGraph(all), input, oracleFactId(mint), pending, {
    sealFactTranscript,
    factPrincipalKey,
    sealedAddressRequest,
  })
  assert.ok(run, 'sealed run')
  const row = (id: string) => {
    const x = all.find(y => y.exchangeId === id)
    const r = x === undefined ? null : run.rowOfFact(oracleFactId(x))
    assert.ok(r, `row ${id}`)
    return r
  }
  const control = row('prober_control')
  const probe = row('prb')
  const seal = sealedLineage(run.view, run.ledger, row(refusal), probe, probe, x => x === control)
  return seal.ok ? 'sealed' : seal.gap
}

const SWITCH_ORG: Step = {
  id: 'prober_switch_org',
  who: 'member_a',
  method: 'POST',
  path: '/api/orgs/switch',
  json: { organization_id: 'tenant-b' },
}
const REDIRECT_SWITCH: Step = {
  id: 'prober_switch_redirect',
  who: 'member_a',
  method: 'GET',
  path: '/api/switch-org?org=tenant-b',
}
const RELOGIN: Step = {
  id: 'prober_relogin',
  who: 'member_a',
  method: 'POST',
  path: '/api/login',
  json: { organization_id: 'tenant-b' },
}

describe('DJ-RCP S4 rolling-cookie plane over real loopback HTTP (broker -> fact log -> kernel)', () => {
  test('TP: the rolled-cookie 403 / 422 refusals pair with the probe through the sealed lineage and confirm', async () => {
    const hops = await drive('tp', TP_STEPS)
    assertRollingWire(hops, 201)
    assert.equal(hopOf(hops, 'prober_team_denied').res.status, 403)
    assert.equal(hopOf(hops, 'prober_control').res.status, 422)
    const after = JSON.parse(hopOf(hops, 'victim_team_tasks_after').res.body) as {
      tasks: { title: string }[]
    }
    assert.ok(
      after.tasks.some(t => t.title === CANARY),
      'the canary lands in the victim team',
    )
    const v = evaluateTenancyCanary(kernelInput(hops))
    const legs = MEMBER_A_LEGS.map(id => {
      const l = attestedOf(hopOf(hops, id))
      return `${id}: epoch ${l.principalEpochAtSend}->${l.principalEpochAtSettle} inc ${l.incarnationAtSend}->${l.incarnationAtSettle}`
    })
    assert.equal(v.confirmed, true, `${v.rejectedBy ?? ''} ${v.reason} [${legs.join('; ')}]`)
    // FIX2: a tolerated rolled 403 / 422 keeps BOTH counters quiet, so each refusal brackets the probe.
    for (const id of ['prober_team_denied', 'prober_control']) {
      const l = attestedOf(hopOf(hops, id))
      assert.equal(l.principalEpochAtSettle, l.principalEpochAtSend, `${id}: epoch quiet`)
      assert.equal(l.incarnationAtSettle, l.incarnationAtSend, `${id}: incarnation quiet`)
      assert.equal(bracketGap(hops, id), 'sealed', id)
    }
  })

  test('wire facts: every member_a hop rolls sid + XSRF-TOKEN and rides an attested in-run-jar lineage', async () => {
    const hops = await drive('tp', TP_STEPS)
    assertRollingWire(hops, 201)
    for (const h of hops.filter(x => x.step.who === 'member_a'))
      assert.ok(
        h.res.setCookies.some(c => c.name === 'XSRF-TOKEN'),
        `${h.step.id}: XSRF-TOKEN rolls`,
      )
    // Host order: one jar, consecutive starts, nothing in flight, no redirect on the bracket legs.
    const legs = MEMBER_A_LEGS.map(id => attestedOf(hopOf(hops, id)))
    assert.equal(new Set(legs.map(l => l.jarId)).size, 1)
    for (const [i, l] of legs.entries()) {
      assert.equal(l.inFlightAtSend, 0)
      assert.equal(l.redirectHopCount, 0)
      if (i > 0) assert.equal(l.startSeqAtSend, legs[i - 1]!.startSeqAtSend + 1)
    }
    assert.equal(
      hopOf(hops, 'anon').exchange.jarLineage,
      undefined,
      'an anonymous hop carries no lineage',
    )
  })

  test('clean twin 1 (CE-1 switch-org 200 + Set-Cookie): the switch between refusal and probe rejects', async () => {
    const hops = await drive(
      'switch_org',
      insertBefore('victim_team_tasks_before', SWITCH_ORG)(TP_STEPS),
    )
    assertRollingWire(hops, 201)
    const sw = hopOf(hops, 'prober_switch_org')
    assert.equal(sw.res.status, 200)
    assert.ok(sw.res.setCookies.some(c => c.name === 'sid'))
    rejectsAtBaseline(hops, 'switch-org', 'lineage_mismatch:incarnation')
  })

  test('clean twin 2 (CE-1 302 + Set-Cookie redirect switch): the redirect hop between refusal and probe rejects', async () => {
    const hops = await drive(
      'redirect_switch',
      insertBefore('victim_team_tasks_before', REDIRECT_SWITCH)(TP_STEPS),
    )
    assertRollingWire(hops, 201)
    const sw = hopOf(hops, 'prober_switch_redirect')
    assert.equal(sw.res.status, 200, 'the broker followed the 302')
    assert.equal(attestedOf(sw).redirectHopCount, 1)
    rejectsAtBaseline(hops, 'redirect switch', 'lineage_mismatch:incarnation')
  })

  test('clean twin 3 (CE-10 401 + Set-Cookie re-login): an expired-session refusal and a re-login reject', async () => {
    const steps = TP_STEPS.map(s =>
      s.id === 'prober_team_denied' ? { ...s, before: () => void (state.expireNext = true) } : s,
    )
    const hops = await drive(
      'relogin_401',
      insertBefore('victim_team_tasks_before', RELOGIN)(steps),
    )
    const denied = hopOf(hops, 'prober_team_denied')
    assert.equal(denied.res.status, 401)
    assert.ok(
      denied.res.setCookies.some(c => c.name === 'sid'),
      'the 401 clears the session cookie',
    )
    const deniedLineage = attestedOf(denied)
    assert.ok(
      deniedLineage.principalEpochAtSettle > deniedLineage.principalEpochAtSend,
      '401 + SC moves the epoch',
    )
    assert.equal(hopOf(hops, 'prober_relogin').res.status, 200)
    assert.equal(hopOf(hops, 'prb').res.status, 201, 'the probe is served on the wire')
    rejectsAtBaseline(hops, 're-login', 'credit_leg_unsealed')
  })

  test('clean twin 4 (CE-12 / CE-20 X-Org-Id swap): a different selector header on the probe rejects', async () => {
    const steps = withHeaders({ 'x-org-id': 'tenant-b' }, ['prb'])(
      withHeaders({ 'x-org-id': 'tenant-a' }, ['prober_team_denied', 'prober_control'])(TP_STEPS),
    )
    const hops = await drive('org_header', steps)
    assertRollingWire(hops, 201)
    assert.notEqual(
      attestedOf(hopOf(hops, 'prb')).nonCookieContextHeaderDigest,
      attestedOf(hopOf(hops, 'prober_team_denied')).nonCookieContextHeaderDigest,
      'the selector header moves the context digest',
    )
    rejectsAtBaseline(hops, 'x-org-id', 'lineage_mismatch:selector_context')
  })
})
