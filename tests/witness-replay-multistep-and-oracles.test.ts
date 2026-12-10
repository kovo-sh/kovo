/**
 * Witness replay multi-step chains + full kernel oracle dispatch through `verify_finding` (hermetic loopback).
 *
 * Every vulnerable trace confirms through the UNTOUCHED confirmation kernel and the SAME trace shape against an
 * enforced clean twin rejects (0 FP):
 *   - 2-step delegated capability chain (`attackerSteps` + auto / declared `seals` -> `cap:hop_<k>` facts);
 *   - cross-path mutation + victim readback on a different path template (enum slot kept, free-text slot patched);
 *   - `allowHeaderNames` forwards an attested tenant-context header as a rebindable slot;
 *   - competing fresh setup slots fail `entity_slot_ambiguous` unless `entitySlot` pins one;
 *   - protocol-state `jwt_oauth` / `mass_assignment` arms reach `evaluateJwtOauthBypass` /
 *     `evaluateAuthorityTwinMassAssign`; `flow_canary`, `tenancy_secondary_fk`, `identity_binding` dispatch.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  MAX_ATTACKER_HOPS,
  MAX_TRACE_EXCHANGES,
  replayTraceWithHostCanaries,
} from '../src/server/verify/compiler/trace-witness-replayer.ts'
import { jsonLeaves, MAX_JSON_LEAVES } from '../src/server/verify/compiler/trace-witness-plan.ts'
import { VERIFY_PAYLOAD_MAX_LEAF_DEPTH } from '../src/server/run-safety-budgets.ts'
import { buildMinimalTenancyReplaySpec } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const PERSONA_TOKEN: Readonly<Record<string, string>> = {
  org_a_owner: 'tok-a-1111',
  org_b_owner: 'tok-b-2222',
}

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

function makePersonas(origin: string): Map<string, ResolvedPersona> {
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
      secret: PERSONA_TOKEN[handle]!,
      canaryMarkers: [],
    }) as ResolvedPersona
  return new Map([
    ['org_a_owner', mk('org_a_owner', 'org-a')],
    ['org_b_owner', mk('org_b_owner', 'org-b')],
  ])
}

/** Broker stand-in: injects the persona bearer; `retarget` replays the recorded frames against another twin. */
function makeTransport(retarget?: string): LiveChoreographTransport {
  let n = 0
  return async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? PERSONA_TOKEN[req.principalId] : undefined
    if (tok) headers.authorization = `Bearer ${tok}`
    const r = await fetch(`${retarget ?? req.origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    return {
      status: r.status,
      exchangeId: `hx_${retarget ? 'twin_' : ''}${n}`,
      headers: Object.fromEntries(r.headers),
      bodyText: await r.text(),
    }
  }
}

interface Step {
  readonly persona: string | null
  readonly method: string
  readonly path: (prev: readonly Rec[]) => string
  readonly body?: (prev: readonly Rec[]) => unknown
  readonly headers?: (prev: readonly Rec[]) => Record<string, string>
}

test('persisted witness replay specs record the exact confirming oracle id (no tenancy_canary relabel)', () => {
  const oracles = [
    'tenancy_canary',
    'intra_tenant_rbac_bfla',
    'tenancy_secondary_fk',
    'flow_canary',
    'identity_binding',
    'authority_twin_mass_assign',
    'jwt_oauth_bypass',
    'field_scope_rls',
  ]
  const cwes = new Map<string, string>()
  for (const oracle of oracles) {
    const spec = buildMinimalTenancyReplaySpec({
      origin: 'http://127.0.0.1:4000',
      method: 'GET',
      pathAndQuery: '/api/docs/1',
      persona: 'org_b_owner',
      oracle,
      reason: 'host kernel confirmed',
    })
    assert.match(spec.severityRationale, new RegExp(`oracle ${oracle}:`))
    assert.match(spec.recheckInstructions, new RegExp(`differential ${oracle} verification`))
    assert.match(spec.steps[1]!.description, new RegExp(`Authenticated ${oracle} probe`))
    if (oracle !== 'tenancy_canary')
      assert.doesNotMatch(
        `${spec.severityRationale} ${spec.recheckInstructions} ${spec.steps[1]!.description}`,
        /tenancy_canary/,
        oracle,
      )
    cwes.set(oracle, spec.cwe)
  }
  assert.equal(cwes.get('tenancy_canary'), 'CWE-639')
  assert.equal(cwes.get('intra_tenant_rbac_bfla'), 'CWE-862')
  assert.equal(cwes.get('authority_twin_mass_assign'), 'CWE-915')
  assert.equal(cwes.get('jwt_oauth_bypass'), 'CWE-287')
})

test('over-cap attackerSteps / cited exchanges fail explicitly instead of silently truncating the chain', async () => {
  const transport = makeTransport()
  const hops = Array.from({ length: MAX_ATTACKER_HOPS + 1 }, (_, i) => `ex-hop-${i}`)
  const tooManyHops = await replayTraceWithHostCanaries({
    sourceLog: new HostFactLog(),
    exchangeIds: ['ex-setup'],
    attackerSteps: hops,
    personas: new Map(),
    transport,
  })
  assert.ok(
    !tooManyHops.ok && tooManyHops.failureCode === 'attacker_steps_limit_exceeded',
    JSON.stringify(tooManyHops),
  )
  const cited = Array.from({ length: MAX_TRACE_EXCHANGES + 1 }, (_, i) => `ex-${i}`)
  const tooManyExchanges = await replayTraceWithHostCanaries({
    sourceLog: new HostFactLog(),
    exchangeIds: cited,
    attackerSteps: hops.slice(0, MAX_ATTACKER_HOPS),
    personas: new Map(),
    transport,
  })
  assert.ok(
    !tooManyExchanges.ok && tooManyExchanges.failureCode === 'trace_exchange_limit_exceeded',
    JSON.stringify(tooManyExchanges),
  )
  // Duplicated ids are de-duplicated before the cap: exactly MAX_TRACE_EXCHANGES unique ids is not over-cap.
  const atCap = await replayTraceWithHostCanaries({
    sourceLog: new HostFactLog(),
    exchangeIds: [...cited.slice(0, MAX_TRACE_EXCHANGES), cited[0]!],
    personas: new Map(),
    transport,
  })
  assert.ok(!atCap.ok && atCap.failureCode === 'trace_not_found', JSON.stringify(atCap))
})

test('JSON leaf walk reports truncation; an over-ceiling recorded setup fails closed (never drops ids silently)', async () => {
  const items = (n: number): string =>
    JSON.stringify({ items: Array.from({ length: n }, (_, i) => ({ id: `doc_${i}` })) })
  const atCap = jsonLeaves(items(MAX_JSON_LEAVES))
  assert.equal(atCap.truncated, false)
  assert.equal(atCap.leaves.get(`/items/${MAX_JSON_LEAVES - 1}/id`), `doc_${MAX_JSON_LEAVES - 1}`)
  const over = jsonLeaves(items(MAX_JSON_LEAVES + 1))
  assert.equal(over.truncated, true)
  assert.equal(over.leaves.size, MAX_JSON_LEAVES)
  let deep: unknown = { id: 'deep' }
  for (let i = 0; i < VERIFY_PAYLOAD_MAX_LEAF_DEPTH; i++) deep = { n: deep }
  assert.equal(jsonLeaves(JSON.stringify(deep)).truncated, true)
  assert.equal(jsonLeaves(JSON.stringify({ a: {}, b: [] })).truncated, false)

  const origin = 'http://127.0.0.1:1'
  const log = new HostFactLog()
  const record = (id: string, actor: string, method: string, path: string, res: string): void => {
    log.recordExchange({
      exchangeId: id,
      origin,
      method,
      pathAndQuery: path,
      status: 200,
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: method === 'GET' ? null : JSON.stringify({ title: 'Q3 board notes' }),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: res,
      actor,
    })
  }
  record('ex-setup', 'org_a_owner', 'POST', '/api/docs', items(MAX_JSON_LEAVES + 1))
  record('ex-probe', 'org_b_owner', 'GET', `/api/docs/doc_${MAX_JSON_LEAVES}`, '{"id":"x"}')
  const res = await replayTraceWithHostCanaries({
    sourceLog: log,
    exchangeIds: ['ex-setup', 'ex-probe'],
    personas: makePersonas(origin),
    transport: makeTransport(),
  })
  assert.ok(!res.ok && res.failureCode === 'response_leaf_limit_exceeded', JSON.stringify(res))
})

// ---------------------------------------------------------------------------------------------------------------
// Live Core-3 / Grafana reject classes: setup-free RBAC create, victim-setup back-resolution, GraphQL nested-variable
// seeding + cross-query readback, and never-empty `reason` + `nextHint` on every witness rejection.
// ---------------------------------------------------------------------------------------------------------------

const WS_TOKENS: Readonly<Record<string, { tenant: string; role: string }>> = {
  'tok-wa-admin': { tenant: 'org-a', role: 'admin' },
  'tok-wa-member': { tenant: 'org-a', role: 'member' },
  'tok-wb-owner': { tenant: 'org-b', role: 'owner' },
}
const WS_PERSONA_TOKEN: Readonly<Record<string, string>> = {
  org_a_admin: 'tok-wa-admin',
  org_a_member: 'tok-wa-member',
  org_b_owner: 'tok-wb-owner',
}

/** Workspace app: admin-only webhook creation, tenant notes, GraphQL `/metadata` views. `enforce` = clean twin. */
async function startWorkspaceApp(
  t: { after: (fn: () => void | Promise<void>) => void },
  enforce: boolean,
): Promise<string> {
  const hooks: Array<{ id: string; tenant: string; url: string; description: string }> = []
  const notes = new Map<string, { id: string; tenant: string; title: string; text: string }>()
  const views = new Map<string, { id: string; tenant: string; name: string; kind: string }>()
  let seq = 7000
  const server = createServer((req, res) => {
    void (async () => {
      const method = (req.method ?? 'GET').toUpperCase()
      const route = (req.url ?? '/').split('?')[0]!.replace(/\/+$/, '')
      const actor = WS_TOKENS[req.headers.authorization?.replace(/^Bearer\s+/, '') ?? ''] ?? null
      const raw = method === 'GET' ? '' : await readBody(req)
      const body = (raw ? JSON.parse(raw) : {}) as Rec
      if (!actor) return reply(res, 401, { error: 'auth_required' })
      if (route === '/api/webhooks' && method === 'POST') {
        if (enforce && actor.role === 'member') return reply(res, 403, { error: 'admin_only' })
        const hook = {
          id: `wh_${(seq += 3)}`,
          tenant: actor.tenant,
          url: String(body.url ?? ''),
          description: String(body.description ?? ''),
        }
        hooks.push(hook)
        return reply(res, 201, hook)
      }
      if (route === '/api/webhooks' && method === 'GET')
        return reply(res, 200, {
          webhooks: hooks.filter(h => h.tenant === actor.tenant).reverse(),
        })
      if (route === '/api/notes' && method === 'POST') {
        const note = {
          id: `nt_${(seq += 5)}`,
          tenant: actor.tenant,
          title: String(body.title ?? ''),
          text: String(body.text ?? ''),
        }
        notes.set(note.id, note)
        return reply(res, 201, note)
      }
      const noteId = /^\/api\/notes\/([^/]+)$/.exec(route)?.[1]
      if (noteId && method === 'GET') {
        const note = notes.get(noteId)
        if (!note || (enforce && note.tenant !== actor.tenant))
          return reply(res, 404, { error: 'not_found' })
        return reply(res, 200, note)
      }
      if (route === '/metadata' && method === 'POST') {
        const query = String(body.query ?? '')
        const vars = (body.variables ?? {}) as Rec
        const input = (vars.input ?? {}) as Rec
        if (query.includes('createView(')) {
          const view = {
            id: `vw_${(seq += 11)}`,
            tenant: actor.tenant,
            name: String(input.name ?? ''),
            kind: String(input.kind ?? 'TABLE'),
          }
          views.set(view.id, view)
          return reply(res, 200, { data: { createView: { id: view.id } } })
        }
        if (query.includes('updateView(')) {
          const view = views.get(String(input.id ?? ''))
          if (!view || (enforce && view.tenant !== actor.tenant))
            return reply(res, 200, {
              data: { updateView: null },
              errors: [{ message: 'forbidden' }],
            })
          if (typeof input.name === 'string') view.name = input.name
          return reply(res, 200, { data: { updateView: { id: view.id } } })
        }
        if (query.includes('view(')) {
          const view = views.get(String(vars.id ?? ''))
          if (!view || view.tenant !== actor.tenant)
            return reply(res, 200, { data: { view: null }, errors: [{ message: 'not_found' }] })
          return reply(res, 200, {
            data: { view: { id: view.id, name: view.name, kind: view.kind } },
          })
        }
      }
      return reply(res, 404, { error: 'no_route' })
    })().catch(() => reply(res, 500, { error: 'internal' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  return `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
}

function wsPersonas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: string, tenantRef: string, privilege: string): ResolvedPersona =>
    ({
      id: `p_${handle}`,
      handle,
      roleLabel: `${handle} (${tenantRef} ${privilege})`,
      tenantRef,
      privilege,
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret: WS_PERSONA_TOKEN[handle]!,
      canaryMarkers: [],
    }) as ResolvedPersona
  return new Map([
    ['org_a_admin', mk('org_a_admin', 'org-a', 'admin')],
    ['org_a_member', mk('org_a_member', 'org-a', 'member')],
    ['org_b_owner', mk('org_b_owner', 'org-b', 'owner')],
  ])
}

function wsTransport(): LiveChoreographTransport {
  let n = 0
  return async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? WS_PERSONA_TOKEN[req.principalId] : undefined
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
): Promise<string[]> {
  const transport = wsTransport()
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
const createHook = (persona: string, description: string): Step => ({
  persona,
  method: 'POST',
  path: () => '/api/webhooks',
  body: () => ({ url: 'https://hooks.example.test/in', description }),
})

test('setup-free planning is refused for a cross-tenant oracle and without a same-tenant privileged persona', async t => {
  const origin = await startWorkspaceApp(t, false)
  const log = new HostFactLog()
  const ids = await wsRecord(log, origin, [
    createHook('org_b_owner', 'Other tenant hook'),
    createHook('org_a_member', 'Forward events to my inbox'),
  ])
  const base = { sourceLog: log, personas: wsPersonas(origin), transport: wsTransport() }
  const tenancy = await replayTraceWithHostCanaries({
    ...base,
    exchangeIds: [ids[1]!],
    oracle: 'tenancy_canary',
  })
  assert.ok(!tenancy.ok && tenancy.failureCode === 'no_victim_setup', JSON.stringify(tenancy))
  assert.ok(!tenancy.ok && tenancy.detail.length > 0)
  // org_b_owner is another tenant: never a privileged control for an org-a member.
  const crossTenantPriv = await replayTraceWithHostCanaries({
    ...base,
    exchangeIds: [ids[1]!],
    privilegedPersona: 'org_b_owner',
  })
  assert.ok(
    !crossTenantPriv.ok && crossTenantPriv.failureCode === 'no_victim_setup',
    JSON.stringify(crossTenantPriv),
  )
})
