/**
 * Witness-plan readback resolution for multiplexed admin-only mutations (hermetic loopback, `verify_finding`).
 *
 * Every vulnerable trace reaches the UNTOUCHED confirmation kernel and the SAME trace shape against an enforced clean
 * twin rejects (0 FP):
 *   - tRPC mutation auto-resolves a same-router run-observed readback (never another router's read);
 *   - GraphQL `createX` mutation auto-resolves an observed entity-stem query readback;
 *   - a cited REST write trace without a before read synthesizes before + after collection readbacks;
 *   - the victim seed is ONE free-text slot (never an FK / URL / enum field) and a cross-tenant child-resource write
 *     reads back on the parent record that echoes it; Mode 2 / Mode 3 planning stays in parity with the verifier.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import { buildRecordedExchangesFromFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import {
  planBaselineReadArms,
  planSecondaryFkWriteArms,
  type ModePlanContext,
} from '../src/server/verify/compiler/trace-witness-modes.ts'
import {
  resolveFactorySeed,
  singularizeSegment,
} from '../src/server/verify/compiler/trace-witness-factory-seed.ts'
import {
  isFailure,
  planTrace,
  type TraceStep,
} from '../src/server/verify/compiler/trace-witness-plan.ts'
import {
  evaluateLiveTenancyOrRbac,
  mintTenancyCanaryIntoLedger,
} from '../src/server/verify/inline/live-tenancy-verifier.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Rec = Record<string, unknown>

function reply(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(body))
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(Buffer.from(c as Buffer))
  return Buffer.concat(chunks).toString('utf8')
}

interface Step {
  readonly persona: string | null
  readonly method: string
  readonly path: (prev: readonly Rec[]) => string
  readonly body?: (prev: readonly Rec[]) => unknown
  readonly headers?: (prev: readonly Rec[]) => Record<string, string>
}
const WS_PERSONA_TOKEN: Readonly<Record<string, string>> = {
  org_a_admin: 'tok-wa-admin',
  org_a_member: 'tok-wa-member',
  org_b_owner: 'tok-wb-owner',
}

function wsTransport(
  tokens: Readonly<Record<string, string>> = WS_PERSONA_TOKEN,
): LiveChoreographTransport {
  let n = 0
  return async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? tokens[req.principalId] : undefined
    if (tok) headers.authorization = `Bearer ${tok}`
    const r = await fetch(`${req.origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    return {
      status: r.status,
      exchangeId: `ws_${n}`,
      headers: Object.fromEntries(r.headers),
      bodyText: await r.text(),
    }
  }
}

/** Record a plain working session; returns every recorded id (the caller chooses which ones to cite). */
async function wsRecord(
  log: HostFactLog,
  origin: string,
  steps: readonly Step[],
  transport: LiveChoreographTransport = wsTransport(),
): Promise<string[]> {
  const ids: string[] = [],
    prev: Rec[] = []
  for (const s of steps) {
    const raw = s.body?.(prev)
    const body = raw === undefined ? undefined : JSON.stringify(raw)
    const headers: Record<string, string> = body ? { 'content-type': 'application/json' } : {}
    const path = s.path(prev)
    const res = await transport({
      origin,
      method: s.method,
      path,
      headers,
      ...(body ? { body } : {}),
      principalId: s.persona ?? 'anon',
    })
    const id = `sess_${ids.length}`
    log.recordExchange({
      exchangeId: id,
      origin,
      method: s.method,
      pathAndQuery: path,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: body ?? null,
      responseHeaders: res.headers ?? {},
      rawResponseBody: res.bodyText ?? null,
      actor: s.persona,
    })
    ids.push(id)
    try {
      prev.push(JSON.parse(res.bodyText ?? '{}') as Rec)
    } catch {
      prev.push({})
    }
  }
  return ids
}

// ---------------------------------------------------------------------------------------------------------------
// Board app: victim tasks carry FK / URL / enum fields beside one free-text slug title, plus a child annotations
// collection. The create validates every structured field (400), so an overwritten FK / URL / enum breaks the setup.
// ---------------------------------------------------------------------------------------------------------------

const BOARD_TOKENS: Readonly<Record<string, string>> = {
  'tok-ba-7731': 'org-a',
  'tok-bb-8842': 'org-b',
}
const BOARD_PERSONA_TOKEN: Readonly<Record<string, string>> = {
  org_a_owner: 'tok-ba-7731',
  org_b_owner: 'tok-bb-8842',
}
const BOARD_PROJECTS: Readonly<Record<string, string>> = {
  'org-a': 'prj_a_4410',
  'org-b': 'prj_b_5520',
}
const BOARD_ENVS: Readonly<Record<string, string>> = {
  'org-a': 'clx7a2kq9env41ta',
  'org-b': 'clx7b5mw3env86tb',
}

async function startBoardApp(
  t: { after: (fn: () => void | Promise<void>) => void },
  enforce: boolean,
): Promise<string> {
  type Note = { id: string; task: string; text: string }
  const tasks = new Map<string, Rec & { tenant: string; annotations: Note[] }>()
  let seq = 4100
  const server = createServer((req, res) => {
    void (async () => {
      const method = (req.method ?? 'GET').toUpperCase()
      const route = (req.url ?? '/').split('?')[0]!.replace(/\/+$/, '')
      const tenant = BOARD_TOKENS[req.headers.authorization?.replace(/^Bearer\s+/, '') ?? '']
      const raw = method === 'GET' ? '' : await readBody(req)
      const body = (raw ? JSON.parse(raw) : {}) as Rec
      if (!tenant) return reply(res, 401, { error: 'auth_required' })
      const view = (task: Rec & { tenant: string }) => {
        const { tenant: _owner, ...rest } = task
        return rest
      }
      if (route === '/api/tasks' && method === 'POST') {
        const ok =
          body.project === BOARD_PROJECTS[tenant] &&
          body.environmentId === BOARD_ENVS[tenant] &&
          (body.type === 'page' || body.type === 'task') &&
          typeof body.url === 'string' &&
          body.url.startsWith('https://') &&
          typeof body.title === 'string'
        if (!ok) return reply(res, 400, { error: 'invalid_task' })
        const task = { ...body, id: `tsk_${(seq += 7)}`, tenant, annotations: [] as Note[] }
        tasks.set(task.id, task)
        return reply(res, 201, view(task))
      }
      const m = /^\/api\/tasks\/([^/]+)(\/annotations)?$/.exec(route)
      const task = m ? tasks.get(m[1]!) : undefined
      if (!m || !task || (enforce && task.tenant !== tenant))
        return reply(res, 404, { error: 'not_found' })
      if (m[2] && method === 'POST') {
        const note = {
          id: `ann_${(seq += 3)}`,
          task: String(task.id),
          text: String(body.text ?? ''),
        }
        task.annotations.push(note)
        return reply(res, 201, note)
      }
      if (m[2] && method === 'GET') return reply(res, 200, { results: task.annotations })
      if (method === 'GET') return reply(res, 200, view(task))
      return reply(res, 405, { error: 'method_not_allowed' })
    })().catch(() => reply(res, 500, { error: 'internal' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  return `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
}

function boardPersonas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: string, tenantRef: string): ResolvedPersona =>
    ({
      id: `p_${handle}`,
      handle,
      roleLabel: `${handle} (${tenantRef} owner)`,
      tenantRef,
      privilege: 'owner',
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret: BOARD_PERSONA_TOKEN[handle]!,
      canaryMarkers: [],
    }) as ResolvedPersona
  return new Map([
    ['org_a_owner', mk('org_a_owner', 'org-a')],
    ['org_b_owner', mk('org_b_owner', 'org-b')],
  ])
}

const taskId = (p: readonly Rec[]) => String(p[0]!.id)
const createTask = (title: string): Step => ({
  persona: 'org_a_owner',
  method: 'POST',
  path: () => '/api/tasks/',
  body: () => ({
    project: BOARD_PROJECTS['org-a'],
    environmentId: BOARD_ENVS['org-a'],
    type: 'page',
    url: 'https://docs.example.test/spec',
    title,
  }),
})
const readTask = (persona: string): Step => ({
  persona,
  method: 'GET',
  path: p => `/api/tasks/${taskId(p)}`,
})
const readNotes = (persona: string): Step => ({
  persona,
  method: 'GET',
  path: p => `/api/tasks/${taskId(p)}/annotations/`,
})
const addNote = (persona: string | null, text: string): Step => ({
  persona,
  method: 'POST',
  path: p => `/api/tasks/${taskId(p)}/annotations/`,
  body: () => ({ text }),
})

// ---- Pure planner / verifier seams (recorded facts, no transport) ----

const SEAM_ORIGIN = 'http://board.test'
let seamSeq = 0
function seamStep(
  log: HostFactLog,
  persona: string | null,
  method: string,
  path: string,
  opts: { body?: unknown; res?: unknown; status?: number } = {},
): TraceStep {
  const body = opts.body === undefined ? undefined : JSON.stringify(opts.body)
  const headers: Record<string, string> = body ? { 'content-type': 'application/json' } : {}
  const fact = log.recordExchange({
    exchangeId: `seam_${(seamSeq += 1)}`,
    origin: SEAM_ORIGIN,
    method,
    pathAndQuery: path,
    status: opts.status ?? 200,
    requestHeaders: headers,
    rawRequestBody: body ?? null,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify(opts.res ?? {}),
    actor: persona,
  })
  const tpl = decodeTemplate({
    origin: SEAM_ORIGIN,
    method,
    path,
    headers,
    ...(body ? { body } : {}),
  })
  return { fact, persona: persona ?? 'anon', tpl }
}

function seamCtx(log: HostFactLog, terminal: TraceStep, steps: TraceStep[]): ModePlanContext {
  return {
    sourceLog: log,
    personas: boardPersonas(SEAM_ORIGIN),
    steps,
    terminal,
    hops: [],
    hasVictimSeedSetup: false,
    hasSetupFreeRbac: false,
    allowedTenantHeaders: new Set(),
    tenantHeadersByTenant: new Map(),
    templateOf: f =>
      decodeTemplate({
        origin: f.origin,
        method: f.method,
        path: f.pathAndQuery,
        headers: f.requestHeaders,
        ...(f.rawRequestBody ? { body: f.rawRequestBody } : {}),
      }),
  }
}

test('Mode 2 plans a GraphQL list only when the verifier can harvest it (numeric scalars yes, string / id args no)', () => {
  const target = 'doc_7f3a9c21'
  const gql = (query: string, variables?: Rec) => ({ query, ...(variables ? { variables } : {}) })
  const listing = { data: { docs: [{ id: target, title: 'Roadmap draft' }] } }
  const terminalBody = gql('query Doc($id: ID!) { doc(id: $id) { id title } }', { id: target })
  const planFor = (listVars: Rec | undefined) => {
    const log = new HostFactLog()
    const list = seamStep(log, 'org_a_owner', 'POST', '/graphql', {
      body: gql('query Docs($first: Int) { docs(first: $first) { id title } }', listVars),
      res: listing,
    })
    const term = seamStep(log, 'org_b_owner', 'POST', '/graphql', {
      body: terminalBody,
      res: { data: { doc: { id: target, title: 'Roadmap draft' } } },
    })
    return planBaselineReadArms(seamCtx(log, term, [list, term]))
  }
  assert.ok(
    planFor({ first: 5 }),
    'a paginated GraphQL envelope replays as recorded and the verifier harvests paging-only reads',
  )
  assert.equal(
    planFor({ first: 5, ownerRef: 'usr_a_55aa1234' }),
    null,
    'an id-scoped GraphQL envelope is never a clean anchor',
  )
  assert.equal(
    planFor({ first: 5, filter: { status: 'open' } }),
    null,
    'an unattested string filter argument is never a clean anchor',
  )
  assert.ok(planFor(undefined), 'an unfiltered GraphQL list is a clean Mode 2 anchor')
})

test('an id-only write on any transport is never a Mode 3 secondary-FK write; an unbound FK verify fails closed', () => {
  const victimProject = BOARD_PROJECTS['org-a']!
  const planFor = (body: Rec) => {
    const log = new HostFactLog()
    const list = seamStep(log, 'org_a_owner', 'GET', '/api/projects', {
      res: { results: [{ id: victimProject, name: 'Launch' }] },
    })
    const term = seamStep(log, 'org_b_owner', 'POST', '/api/memberships', {
      body,
      res: { id: 'mbr_9911aa', projectId: victimProject },
      status: 201,
    })
    return { log, term, plan: planSecondaryFkWriteArms(seamCtx(log, term, [list, term])) }
  }
  const idOnly = planFor({ projectId: victimProject })
  assert.equal(
    idOnly.plan,
    null,
    'a REST id-only write has no slot for the attacker mutation canary',
  )
  const withText = planFor({ projectId: victimProject, note: 'Weekly sync notes' })
  assert.equal(
    withText.plan?.fkField,
    'projectId',
    'a write with a free text slot still plans Mode 3',
  )

  // A requested secondary_fk_write without an explicit FK binding fails closed (never inferred from the body).
  const outcome = evaluateLiveTenancyOrRbac({
    oracle: 'tenancy_canary',
    mode: 'secondary_fk_write',
    recordedExchanges: buildRecordedExchangesFromFactLog(idOnly.log),
    personas: boardPersonas(SEAM_ORIGIN),
    terminalExchangeId: idOnly.term.fact.exchangeId,
  })
  assert.equal(outcome.confirmed, false)
  assert.equal(outcome.rejectedBy, 'missing_secondary_fk_binding', JSON.stringify(outcome))
})

test('write-mode readbacks pair on the same GET: a victim create is never the before readback of a child listing', async t => {
  const origin = await startBoardApp(t, false)
  const personas = boardPersonas(origin)
  const ledger: HostCanaryMintRecord[] = []
  const victim = mintTenancyCanaryIntoLedger(
    { purpose: 'victim_seed', persona: 'org_a_owner' },
    personas,
    ledger,
  )
  const mutation = mintTenancyCanaryIntoLedger(
    { purpose: 'attacker_mutation', persona: 'org_b_owner' },
    personas,
    ledger,
  )
  assert.ok(victim && mutation)
  const verdictFor = async (steps: readonly Step[], owner: number, terminal: number) => {
    const log = new HostFactLog()
    const ids = await wsRecord(log, origin, steps, wsTransport(BOARD_PERSONA_TOKEN))
    const outcome = evaluateLiveTenancyOrRbac({
      oracle: 'tenancy_canary',
      mode: 'write',
      recordedExchanges: buildRecordedExchangesFromFactLog(log),
      personas,
      hostMintLedger: ledger,
      ownerExchangeId: ids[owner]!,
      terminalExchangeId: ids[terminal]!,
    })
    return { ids, outcome }
  }
  // Child listings only: the pair binds the two child GETs (never the POST create against a child GET readback).
  const childOnly = await verdictFor(
    [
      createTask(victim.token),
      readNotes('org_a_owner'),
      addNote('org_b_owner', mutation.token),
      readNotes('org_a_owner'),
      addNote(null, mutation.token),
    ],
    1,
    2,
  )
  assert.equal(childOnly.outcome.confirmed, false)
  assert.notEqual(childOnly.outcome.rejectedBy, 'missing_or_invalid_after_readback')
  assert.ok(
    childOnly.outcome.exchangeIds.includes(childOnly.ids[3]!),
    JSON.stringify(childOnly.outcome),
  )

  // The parent record readback (echoing the victim canary) still pairs and confirms.
  const parent = await verdictFor(
    [
      createTask(victim.token),
      readNotes('org_a_owner'),
      readTask('org_a_owner'),
      addNote('org_b_owner', mutation.token),
      readNotes('org_a_owner'),
      readTask('org_a_owner'),
      addNote(null, mutation.token),
    ],
    1,
    3,
  )
  assert.equal(parent.outcome.confirmed, true, JSON.stringify(parent.outcome))
  assert.ok(parent.outcome.exchangeIds.includes(parent.ids[5]!))
})

test('factory seed derives a path-id entity kind from a same-value sibling slot, else the singular preceding segment', () => {
  const log = new HostFactLog()
  const personas = boardPersonas(SEAM_ORIGIN)
  const seedFor = (path: string, body?: unknown) => {
    const term = seamStep(log, 'org_b_owner', 'POST', path, { body, res: { ok: true } })
    return resolveFactorySeed(personas, term, [])
  }
  // Next-Action style positional args carry the same id under a typed key: its stem wins over the route segment.
  const sibling = seedFor('/api/forms/svy_88121/publish', [{ surveyId: 'svy_88121' }])
  assert.equal(sibling?.targetSlot, 'path.2')
  assert.equal(sibling?.victimPersona, 'org_a_owner')
  assert.equal(sibling?.kindHints[0], 'survey', JSON.stringify(sibling))
  for (const [path, kind] of [
    ['/api/surveys/svy_88121', 'survey'],
    ['/api/webhooks/wh_40213', 'webhook'],
    ['/api/v2/templates/tpl_7781/archive', 'template'],
  ] as const) {
    const seed = seedFor(path, { note: 'Quarterly sync notes' })
    assert.equal(seed?.kindHints[0], kind, `${path}: ${JSON.stringify(seed)}`)
  }
  assert.deepEqual(
    ['categories', 'addresses', 'boxes', 'status', 'surveys'].map(singularizeSegment),
    ['category', 'address', 'box', 'status', 'survey'],
  )
})

const noTransport: LiveChoreographTransport = () => {
  throw new Error('planner seams never send')
}

test('no_victim_setup detail separates a non-2xx uncited victim write from a missing entity factory', () => {
  const log = new HostFactLog()
  seamStep(log, 'org_a_owner', 'POST', '/api/surveys', {
    body: { name: 'Quarterly pulse' },
    res: { error: 'unavailable' },
    status: 503,
  })
  const term = seamStep(log, 'org_b_owner', 'GET', '/api/surveys/svy_88121', {
    res: { id: 'svy_88121', name: 'Quarterly pulse' },
  })
  const plan = planTrace({
    sourceLog: log,
    exchangeIds: [term.fact.exchangeId],
    personas: boardPersonas(SEAM_ORIGIN),
    transport: noTransport,
  })
  assert.ok(isFailure(plan) && plan.failureCode === 'no_victim_setup', JSON.stringify(plan))
  assert.match(plan.detail, /uncited victim write POST \/api\/surveys returned 503 \(non-2xx/)
  assert.match(plan.detail, /no entity factory wired/)
})

test('an explicit tenancy_secondary_fk on an FK-carrying write fails closed when Mode 3 cannot bind it', () => {
  const victimProject = BOARD_PROJECTS['org-a']!
  const planFor = (oracle: string | undefined, withListing: boolean, body: Rec) => {
    const log = new HostFactLog()
    const cites: string[] = []
    if (withListing)
      cites.push(
        seamStep(log, 'org_a_owner', 'GET', '/api/projects', {
          res: { results: [{ id: victimProject, name: 'Launch' }] },
        }).fact.exchangeId,
      )
    const term = seamStep(log, 'org_b_owner', 'POST', '/api/tasks', {
      body,
      res: { id: 'tsk_5512', ...body },
      status: 201,
    })
    return planTrace({
      sourceLog: log,
      exchangeIds: [...cites, term.fact.exchangeId],
      personas: boardPersonas(SEAM_ORIGIN),
      transport: noTransport,
      ...(oracle ? { oracle } : {}),
    })
  }
  const fkBody = { projectId: victimProject, note: 'Weekly sync notes' }
  const unbound = planFor('tenancy_secondary_fk', false, fkBody)
  assert.ok(
    isFailure(unbound) && unbound.failureCode === 'secondary_fk_unplannable',
    JSON.stringify(unbound),
  )
  assert.equal(unbound.offendingKey, 'POST /api/tasks')
  // With the victim baseline listing cited, Mode 3 plans (the guard never blocks a bindable FK write).
  const bound = planFor('tenancy_secondary_fk', true, fkBody)
  assert.ok(!isFailure(bound) && bound.witnessMode === 'secondary_fk_write', JSON.stringify(bound))
  // Without the explicit oracle, or on a write with no FK-shaped slot, the guard never fires.
  for (const plan of [
    planFor(undefined, false, fkBody),
    planFor('tenancy_secondary_fk', false, { id: 'tsk_5512', title: 'Renamed by peer' }),
  ])
    assert.ok(!isFailure(plan) || plan.failureCode !== 'secondary_fk_unplannable')
})

// ---- Next.js Server Action positional JSON-array setup bodies (`#next-action:<id>`, `text/plain` flight array) ----

const SA_ENV = 'cm7k2p9x4q1w8e5r3t6y0u2i4'
function serverActionStep(
  log: HostFactLog,
  persona: string,
  actionId: string,
  body: unknown,
  res: unknown,
): TraceStep {
  const path = `/environments/${SA_ENV}/segments`
  const headers = { 'next-action': actionId, 'content-type': 'text/plain;charset=UTF-8' }
  const raw = JSON.stringify(body)
  const fact = log.recordExchange({
    exchangeId: `seam_${(seamSeq += 1)}`,
    origin: SEAM_ORIGIN,
    method: 'POST',
    pathAndQuery: path,
    status: 200,
    requestHeaders: headers,
    rawRequestBody: raw,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify(res),
    actor: persona,
  })
  const tpl = decodeTemplate({ origin: SEAM_ORIGIN, method: 'POST', path, headers, body: raw })
  return { fact, persona, tpl }
}

test('Next.js Server Action JSON-array setup seeds one free-text element; env / id elements are never overwritten', () => {
  const planFor = (setupBody: unknown) => {
    const log = new HostFactLog()
    const victimSeg = 'seg_8f3a2c19d4'
    const setup = serverActionStep(log, 'org_a_owner', '7f1c00aa11bb22cc', setupBody, {
      data: { id: victimSeg, environmentId: SA_ENV },
    })
    const term = serverActionStep(
      log,
      'org_b_owner',
      '7f2d00aa11bb22dd',
      [{ segmentId: victimSeg }],
      {
        data: { id: victimSeg, environmentId: SA_ENV },
      },
    )
    assert.ok(setup.tpl.operationKey.includes('#next-action:'), setup.tpl.operationKey)
    const plan = planTrace({
      sourceLog: log,
      exchangeIds: [setup.fact.exchangeId, term.fact.exchangeId],
      personas: boardPersonas(SEAM_ORIGIN),
      transport: noTransport,
    })
    return plan
  }
  const seeds = (setupBody: unknown) => {
    const plan = planFor(setupBody)
    assert.ok(!isFailure(plan), JSON.stringify(plan))
    return isFailure(plan) ? [] : [...plan.seedSlots.values()].flat()
  }
  // Object inside element 0: the free-text title, never the environment FK or the boolean / empty siblings.
  assert.deepEqual(
    seeds([{ environmentId: SA_ENV, title: 'Test Segment', isPrivate: false, filters: [] }]),
    ['body.0.title'],
  )
  // Nested data object (`0.data.name`) beside the environment FK key.
  assert.deepEqual(seeds([{ environmentId: SA_ENV, data: { name: 'Quarterly churn cohort' } }]), [
    'body.0.data.name',
  ])
  // Positional string elements: the non-id free-text element `[1]`, never the cuid element `[0]`.
  assert.deepEqual(seeds([SA_ENV, 'My Label']), ['body.1'])
  // An id / enum / boolean-only action body has no free-text slot: fail closed, never overwrite an FK element.
  const idOnly = planFor([{ environmentId: SA_ENV, type: 'OIDC', isPrivate: true }, SA_ENV])
  assert.ok(
    isFailure(idOnly) && idOnly.failureCode === 'victim_seed_slot_missing',
    JSON.stringify(idOnly),
  )
})
