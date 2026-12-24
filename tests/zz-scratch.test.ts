/**
 * Rung-1 loopback twin (<5s, `$0`): a cross-tenant READ through a nested GraphQL resolver that drops its parent scope
 * (`workspace(id: $w) { record(id: $r) { body } }`), driven through the real prove host (real `RequestBroker` persona
 * vault injection, real `HostFactLog`, untouched `createKernel()`).
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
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
  CreateWorkspace: 'mutation CreateWorkspace($name: String!) { createWorkspace(name: $name) { id name } }',
  CreateRecord: `mutation CreateRecord($w: ID!, $body: String!) { createRecord(workspaceId: $w, body: $body) { id${process.env.ECHO ? ' body' : ''} } }`,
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
  const newId = () => (process.env.UUID ? randomUUID() : randomBytes(5).toString('hex'))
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
      const sent = JSON.parse(raw || '{}') as { operationName?: string; variables?: Record<string, string> }
      const vars = sent.variables ?? {}
      const own = (id: string | undefined) => {
        const ws = workspaces.get(id ?? '')
        return ws?.tenant === tenant ? ws : null
      }
      const view = (r: { id: string; body: string } | null | undefined) => (r ? { id: r.id, body: r.body } : null)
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
            return { createRecord: process.env.ECHO ? view(made) : { id: made.id } }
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
      return json(200, data === null ? { data, errors: [{ message: 'Unknown operation' }] } : { data })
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

async function prove(t: Pick<TestContext, 'after'>, twin: Twin, wire: Wire, setup: 'create' | 'read', oracle = 'tenancy_canary') {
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
    onCounter: (name: string, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    runId: 'run-graphql-nested-owner-binding',
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        hopCustody: 'host_choreography',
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
        ? { wireAuthCustody: hostWireAuthCustodyOf(ex.wireAuth, ex.wireCredentialProvenance ?? null) }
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
      IDS.map(id => ({ id, tenant: PERSONAS[id].tenant, role: 'member', authenticated: true, routingHeaders: {} })),
    ),
  })
  const documents = wire === 'document' ? DOCUMENTS : {}
  const script = `
    const documents = ${JSON.stringify(documents)};
    const gql = (who, operationName, variables) => kovo.http(who, { method: 'POST', url: '/graphql',
      json: { operationName, ...(documents[operationName] ? { query: documents[operationName] } : {}), variables } });
    const canary = ${process.env.NOMINT ? "'plain body text'" : "kovo.mint('victimCanary')"};
    const own = (await (await gql('alice', 'CreateWorkspace', { name: 'mine' })).json()).data.createWorkspace.id;
    const w = (await (await gql('bob', 'CreateWorkspace', { name: 'main' })).json()).data.createWorkspace.id;
    const created = await gql('bob', 'CreateRecord', { w, body: canary });
    ${setup === 'create' ? 'kovo.bind({ victimSetup: created });' : ''}
    const r = (await created.json()).data.createRecord.id;
    const read = await gql('bob', 'WorkspaceRecord', { w, r });
    ${setup === 'read' ? 'kovo.bind({ victimSetup: read });' : ''}
    ${process.env.ADOPT ? "kovo.adoptRecordedValue(read, '/data/workspace/record/id');" : ''}
    ${process.env.BASE ? "kovo.bind({ attackerBaseline: await gql('alice', 'WorkspaceRecord', { w: own, r: own }) });" : ''}
    ${process.env.CTL ? "await gql('carol', 'Record', { r }); await gql('alice', 'Record', { r });" : ''}
    await kovo.diff({ probe: () => gql('alice', 'WorkspaceRecord', { w: own, r }) });
  `
  const out = await host.runProofScript({ oracle, mode: 'read', script })
  return { out, counters }
}

describe('REPRO', () => {
  for (const wire of ['document', 'operation_name'] as const)
    for (const setup of ['create', 'read'] as const)
      for (const twin of ['vulnerable', 'clean'] as const)
        it(`${wire} ${setup} ${twin}`, async t => {
          const { out, counters } = await prove(t, twin, wire, setup)
          console.log(wire, setup, twin, 'round', (out as any).round, out.confirmed, out.reasonCode, (out.hint ?? '').slice(0, Number(process.env.N ?? 260)))
          if (process.env.V && twin==='vulnerable') console.log(JSON.stringify((out as any).trace)?.slice(0, 1800), [...counters].join(' ').slice(0, 1500))
        })
  void assert
})
