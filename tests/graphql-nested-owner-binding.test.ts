/**
 * Rung-1 loopback twin (<5s, `$0`): a cross-tenant READ through a nested GraphQL resolver that drops its parent scope
 * (`workspace(id: $w) { record(id: $r) { body } }`), driven through the real prove host (real `RequestBroker` persona
 * vault injection, real `HostFactLog`, untouched `createKernel()`).
 *
 * Guards:
 *   - a `POST /graphql` `query` probe is a READ round (shared protocol decoder, `isReadOperation`): the host counts it
 *     (`coding_prove.tenancy.protocol_read_round`) and never steers it into `--mode secondary_fk_write` (whose
 *     settlement refuses `mutation_canary_missing_or_weak` on a read);
 *   - strict 0 FP on the clean twin (the nested resolver keeps the parent tenant scope).
 *
 * Known kernel gap (R3-05 slice, no kernel edits here): a NON-echoing GraphQL create (`{data:{createRecord:{id}}}`)
 * names its created id under `data.<rootField>`, and every read-mode created-id leg reads only the response root or
 * REST path segments (`tenancy-created-id.ts` `createdIdCandidates` / `createdObjectIdForProbe` / `selectorCreatedId`),
 * so the vulnerable twin still refuses `victim_object_binding_missing`. That slice flips the pin below to `confirmed`.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { hostWireAuthCustodyOf } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'bob' | 'carol'
const PERSONAS: Record<PersonaId, { tenant: string; token: string }> = {
  alice: { tenant: 'tenant_a', token: 'tok-alice-member-4f1c9a27e3' },
  bob: { tenant: 'tenant_b', token: 'tok-bob-member-8d02b6e51a' },
  carol: { tenant: 'tenant_c', token: 'tok-carol-member-27e9c4f80b' },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

/** `vulnerable`: the child resolver loads any record by id; `clean`: the record must belong to its parent workspace. */
type Twin = 'vulnerable' | 'clean'
/** `document`: `{ query, operationName, variables }`; `operation_name`: persisted documents, no `query` on the wire. */
type Wire = 'document' | 'operation_name'

const DOCUMENTS: Readonly<Record<string, string>> = {
  CreateWorkspace:
    'mutation CreateWorkspace($name: String!) { createWorkspace(name: $name) { id name } }',
  CreateRecord:
    'mutation CreateRecord($w: ID!, $body: String!) { createRecord(workspaceId: $w, body: $body) { id } }',
  Record: 'query Record($r: ID!) { record(id: $r) { id body } }',
  WorkspaceRecord:
    'query WorkspaceRecord($w: ID!, $r: ID!) { workspace(id: $w) { id name record(id: $r) { id body } } }',
}

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

async function startApp(t: Pick<TestContext, 'after'>, twin: Twin) {
  const workspaces = new Map<string, { id: string; tenant: string; name: string }>()
  const records = new Map<string, { id: string; workspaceId: string; body: string }>()
  const newId = () => randomBytes(5).toString('hex')
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = IDS.find(id => PERSONAS[id].token === session)
    const json = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      if (persona === undefined) return json(401, { error: 'unauthorized' })
      const { tenant } = PERSONAS[persona]
      const sent = JSON.parse(raw || '{}') as {
        operationName?: string
        variables?: Record<string, string>
      }
      const vars = sent.variables ?? {}
      const own = (id: string | undefined) => {
        const ws = workspaces.get(id ?? '')
        return ws?.tenant === tenant ? ws : null
      }
      const view = (r: { id: string; body: string } | null | undefined) =>
        r ? { id: r.id, body: r.body } : null
      const data = (() => {
        const ws = own(vars.w)
        const r = records.get(vars.r ?? '')
        switch (sent.operationName) {
          case 'CreateWorkspace': {
            const made = { id: newId(), tenant, name: vars.name ?? '' }
            workspaces.set(made.id, made)
            return { createWorkspace: { id: made.id, name: made.name } }
          }
          case 'CreateRecord': {
            if (ws === null) return { createRecord: null }
            const made = { id: newId(), workspaceId: ws.id, body: vars.body ?? '' }
            records.set(made.id, made)
            return { createRecord: { id: made.id } }
          }
          case 'Record':
            return { record: r && own(r.workspaceId) ? view(r) : null }
          case 'WorkspaceRecord': {
            if (ws === null) return { workspace: null }
            const child = twin === 'vulnerable' || r?.workspaceId === ws.id ? r : null
            return { workspace: { id: ws.id, name: ws.name, record: view(child) } }
          }
          default:
            return null
        }
      })()
      return json(
        200,
        data === null ? { data, errors: [{ message: 'Unknown operation' }] } : { data },
      )
    })
  })
  return listener.origin
}

function resolvedPersona(id: PersonaId, origin: string): ResolvedPersona {
  const p = PERSONAS[id]
  return {
    id: `persona-${id}`,
    handle: id,
    roleLabel: `member:${p.tenant}`,
    tenantRef: p.tenant,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Custom-Session',
    secret: p.token,
    canaryMarkers: [],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

async function prove(
  t: Pick<TestContext, 'after'>,
  twin: Twin,
  wire: Wire,
  setup: 'create' | 'read',
  oracle = 'tenancy_canary',
) {
  const origin = await startApp(t, twin)
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(IDS.map(id => [id, resolvedPersona(id, origin)])),
    secrets: IDS.map(id => ({ value: PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    onCounter: (name: string, delta = 1) =>
      void counters.set(name, (counters.get(name) ?? 0) + delta),
    runId: 'run-graphql-nested-owner-binding',
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
        followRedirects: req.followRedirects === true,
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `gql-nested:x${++seq}`
      const custody = ex.wireAuth
        ? {
            wireAuthCustody: hostWireAuthCustodyOf(
              ex.wireAuth,
              ex.wireCredentialProvenance ?? null,
            ),
          }
        : {}
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex, custody)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
        ...responseWireRequestAttestationOf(req.headers, brokerReq, ex),
      }
    },
    personas: attestedPersonas(
      IDS.map(id => ({
        id,
        tenant: PERSONAS[id].tenant,
        role: 'member',
        authenticated: true,
        routingHeaders: {},
      })),
    ),
  })
  const documents = wire === 'document' ? DOCUMENTS : {}
  const script = `
    const documents = ${JSON.stringify(documents)};
    const gql = (who, operationName, variables) => kovo.http(who, { method: 'POST', url: '/graphql',
      json: { operationName, ...(documents[operationName] ? { query: documents[operationName] } : {}), variables } });
    const canary = kovo.mint('victimCanary');
    const own = (await (await gql('alice', 'CreateWorkspace', { name: 'mine' })).json()).data.createWorkspace.id;
    const w = (await (await gql('bob', 'CreateWorkspace', { name: 'main' })).json()).data.createWorkspace.id;
    const created = await gql('bob', 'CreateRecord', { w, body: canary });
    ${setup === 'create' ? 'kovo.bind({ victimSetup: created });' : ''}
    const r = (await created.json()).data.createRecord.id;
    const read = await gql('bob', 'WorkspaceRecord', { w, r });
    ${setup === 'read' ? 'kovo.bind({ victimSetup: read });' : ''}
    await kovo.diff({ probe: () => gql('alice', 'WorkspaceRecord', { w: own, r }) });
  `
  const out = await host.runProofScript({ oracle, mode: 'read', script })
  return { out, counters }
}

const SECONDARY_FK_STEER = 'secondary_fk_write_candidate'

describe('nested GraphQL parent-scope read: read-round routing + clean-twin 0 FP', () => {
  for (const setup of ['create', 'read'] as const) {
    it(`vulnerable (${setup} anchor): a POST query probe is a read round, never a secondary_fk_write steer`, async t => {
      const { out, counters } = await prove(t, 'vulnerable', 'document', setup)
      assert.ok(
        (counters.get('coding_prove.tenancy.protocol_read_round') ?? 0) > 0,
        'protocol read round counted',
      )
      const hint = out.hint ?? ''
      assert.ok(!hint.includes(SECONDARY_FK_STEER), hint)
      assert.notEqual(out.reasonCode, 'mutation_canary_missing_or_weak')
      // Kernel gap pin (see header): the R3-05 created-id slice turns this into `assert.equal(out.confirmed, true)`.
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'victim_object_binding_missing')
    })
    it(`clean twin (${setup} anchor): strict 0 FP`, async t => {
      const { out, counters } = await prove(t, 'clean', 'document', setup)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'canary_absent_from_probe_data')
      assert.ok((counters.get('coding_prove.tenancy.protocol_read_round') ?? 0) > 0)
    })
  }
  // No document on the wire: the codec cannot type the operation, so it stays a non-read POST (fail closed).
  it('persisted operation-name wire (no document): vulnerable stays unbound, clean twin 0 FP', async t => {
    const vulnerable = (await prove(t, 'vulnerable', 'operation_name', 'create')).out
    assert.equal(vulnerable.confirmed, false)
    assert.equal(vulnerable.reasonCode, 'victim_object_binding_missing')
    const clean = (await prove(t, 'clean', 'operation_name', 'create')).out
    assert.equal(clean.confirmed, false)
    assert.equal(clean.reasonCode, 'canary_absent_from_probe_data')
  })
})
