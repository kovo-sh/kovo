/**
 * FL-PERSISTED-GQL-CODEC Rung-1 loopback (<5s, `$0`): an app whose `POST /graphql` takes persisted named operations
 * `{ operationName, variables }` (no inline `query`, no `extensions.persistedQuery`) through the real prove host (real
 * `RequestBroker` persona vault injection, real `HostFactLog`, untouched `createKernel()`).
 *
 * Guards:
 *   - the strict persisted named-operation envelope decodes as `transport: 'graphql'`, so the non-echoing create's
 *     `data.createRecord.id` binds and a cross-tenant `GetRecord` read confirms on the vulnerable twin;
 *   - the clean twin's `200 {"data":null,"errors":[{"message":"Forbidden"}]}` refusal stays strict 0 FP;
 *   - a REST JSON body that merely carries `operationName` + `variables` beside any other key stays REST;
 *   - the opId never aliases another space (inline document root fields, persisted hashes, codec sentinels) and a
 *     document-less POST is never typed a read.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { randomBytes } from 'node:crypto'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { hostWireAuthCustodyOf } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  inspectGraphqlRequestSlots,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { kernelExchangeOf } from './helpers/kernel-exchange.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'bob' | 'carol'
const PERSONAS: Record<PersonaId, { tenant: string; token: string }> = {
  alice: { tenant: 'tenant_a', token: 'tok-alice-member-91c0d4e7b2' },
  bob: { tenant: 'tenant_b', token: 'tok-bob-member-5e3a8f1c60' },
  carol: { tenant: 'tenant_c', token: 'tok-carol-member-0b7d2e94a1' },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

/** `vulnerable`: `GetRecord` loads any record by id; `clean`: a foreign record is a `200 + errors[]` refusal. */
type Twin = 'vulnerable' | 'clean'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

async function startApp(t: Pick<TestContext, 'after'>, twin: Twin) {
  const records = new Map<string, { id: string; tenant: string; body: string }>()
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
      switch (sent.operationName) {
        case 'CreateRecord': {
          const made = { id: randomBytes(5).toString('hex'), tenant, body: vars.body ?? '' }
          records.set(made.id, made)
          return json(200, { data: { createRecord: { id: made.id } } })
        }
        case 'GetRecord': {
          const r = records.get(vars.id ?? '')
          if (r && (twin === 'vulnerable' || r.tenant === tenant))
            return json(200, { data: { record: { id: r.id, body: r.body } } })
          return json(200, { data: null, errors: [{ message: 'Forbidden' }] })
        }
        default:
          return json(200, { data: null, errors: [{ message: 'Unknown operation' }] })
      }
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

async function prove(t: Pick<TestContext, 'after'>, twin: Twin) {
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
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-fl-persisted-gql-codec',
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
      const exchangeId = `fl-persisted-gql:x${++seq}`
      const custody = ex.wireAuth
        ? {
            wireAuthCustody: hostWireAuthCustodyOf(
              ex.wireAuth,
              ex.wireCredentialProvenance ?? null,
            ),
          }
        : {}
      factLog.recordBrokerExchange(exchangeId, brokerReq, kernelExchangeOf(ex), custody)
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
  const script = `
    const gql = (who, operationName, variables) =>
      kovo.user(who).fetch('/graphql', { method: 'POST', json: { operationName, variables } });
    const canary = kovo.mint('victimCanary');
    const created = await kovo.setup(() => gql('bob', 'CreateRecord', { body: canary }));
    const id = (await created.json()).data.createRecord.id;
    await kovo.probe(() => gql('alice', 'GetRecord', { id }));
  `
  return host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
}

const gqlPost = (body: unknown): ProtocolRequestInput => ({
  origin: 'http://app.test',
  method: 'POST',
  path: '/graphql',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(body),
})

describe('FL-PERSISTED-GQL-CODEC: persisted named-operation GraphQL envelopes', () => {
  it('vulnerable twin: the persisted create id binds and the cross-tenant read stays open', async t => {
    const out = await prove(t, 'vulnerable')
    assert.equal(out.reasonCode, 'effect_policy_open', `${out.reasonCode}: ${out.hint ?? ''}`)
  })

  it('clean twin: a 200 {"data":null,"errors":[...]} refusal is strict 0 FP', async t => {
    const out = await prove(t, 'clean')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'canary_absent_from_probe_data')
    const refusal = decodeProtocolResponse(
      gqlPost({ operationName: 'GetRecord', variables: { id: 'r1' } }),
      { status: 200, json: { data: null, errors: [{ message: 'Forbidden' }] } },
    )
    assert.notEqual(refusal.outcome, 'ok')
    assert.equal(refusal.hasSubstantiveData, false)
  })

  it('the strict envelope decodes as GraphQL: non-read, injective opId, no persisted hash', () => {
    const get = decodeProtocolRequest(
      gqlPost({ operationName: 'GetRecord', variables: { id: 'r1' } }),
    )
    assert.equal(get.transport, 'graphql')
    assert.equal(get.isReadOperation, false)
    assert.deepEqual(get.args, { id: 'r1' })
    const create = decodeProtocolRequest(
      gqlPost({ operationName: 'CreateRecord', variables: { body: 'x' }, extensions: {} }),
    )
    assert.equal(create.transport, 'graphql')
    assert.notEqual(create.opId, get.opId)
    // Never aliases an inline document's root-field opId, a persisted id, or a codec sentinel.
    const inline = decodeProtocolRequest(
      gqlPost({ query: 'query GetRecord($id: ID!) { GetRecord(id: $id) { id } }', variables: {} }),
    )
    assert.notEqual(inline.opId, get.opId)
    const rawId = decodeProtocolRequest(
      gqlPost({ extensions: { persistedQuery: { version: 1, sha256Hash: 'GetRecord' } } }),
    )
    assert.notEqual(rawId.opId, get.opId)
    assert.equal(get.opId, 'gql:persisted:name:GetRecord')
    assert.ok(!['gql:persisted:unknown', 'gql:persisted:invalid'].includes(get.opId), get.opId)
    const [slot] = inspectGraphqlRequestSlots(
      gqlPost({ operationName: 'GetRecord', variables: {} }),
    )!
    assert.equal(slot!.persistedHash, null)
    assert.notEqual(
      slot!.canonicalSignature,
      inspectGraphqlRequestSlots(gqlPost({ operationName: 'CreateRecord', variables: {} }))![0]!
        .canonicalSignature,
    )
  })

  it('REST JSON carrying operationName + variables beside any other key (or a loose shape) stays REST', () => {
    const rest = [
      { operationName: 'foo', variables: { id: 'r1' }, extraField: 1 },
      { operationName: 'foo', variables: { id: 'r1' }, id: 'r1' },
      { operationName: 'foo', variables: { id: 'r1' }, data: {} },
      { operationName: 'foo' },
      { operationName: 'foo', variables: '{"id":"r1"}' },
      { operationName: 'foo', variables: ['r1'] },
      { operationName: 'foo', variables: {}, extensions: 'x' },
      { operationName: 'not a name', variables: {} },
      { operationName: ' foo', variables: {} },
      { operationName: '1foo', variables: {} },
      { operationName: '', variables: {} },
      { variables: { id: 'r1' } },
    ]
    for (const body of rest)
      assert.equal(decodeProtocolRequest(gqlPost(body)).transport, 'rest', JSON.stringify(body))
  })
})
