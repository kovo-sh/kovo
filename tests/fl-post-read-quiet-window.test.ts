/**
 * Rung-1 loopback (<5s, `$0`, no internal mocks): a cross-tenant READ over persisted `POST /graphql`
 * (`{ operationName, variables }`, no document on the wire) proved with `kovo.diff({ setup, observe, probe })` through
 * the real prove host, real `RequestBroker` egress and the untouched kernel.
 *
 * The kernel can never type such a POST a read, so the owner's own `observe` hops count as possible writes:
 *   - the post-probe `observe` must not lie between the probe and its anonymous control;
 *   - the pre-probe `observe` must not lie between the create the claim anchors on and the probe: the host replays the
 *     round once without it, on a fresh object, and runs round 2 the same way.
 * That replay is an ablation, not a waiver: two clean twins publish the workspace to every signed-in user, from the
 * `observe` itself or inside `setup`, and neither confirms.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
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
  alice: { tenant: 'tenant_a', token: 'tok-alice-member-91c4e7d20b' },
  bob: { tenant: 'tenant_b', token: 'tok-bob-member-3fa86c15e9' },
  carol: { tenant: 'tenant_c', token: 'tok-carol-member-c07d5b82f4' },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

/**
 * `vulnerable`: any signed-in user reads any workspace; `null_data` / `forbidden`: only its owner does; `public`: anyone,
 * signed in or not; `observe_publishes` / `setup_publishes`: only its owner, until the owner's read operation / a
 * `PinWorkspace` write opens it to every signed-in user (by design).
 */
type Twin =
  | 'vulnerable'
  | 'null_data'
  | 'forbidden'
  | 'public'
  | 'observe_publishes'
  | 'setup_publishes'

interface Workspace {
  readonly id: string
  readonly tenant: string
  readonly note: string
  published: boolean
}

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

async function startApp(t: Pick<TestContext, 'after'>, twin: Twin) {
  const workspaces = new Map<string, Workspace>()
  const wire: string[] = []
  const reply = (
    who: PersonaId | undefined,
    op: string | undefined,
    vars: Readonly<Record<string, string>>,
  ): readonly [number, unknown] => {
    const ws = workspaces.get(vars.id ?? '')
    const view = ws ? { id: ws.id, note: ws.note } : null
    if (who === undefined)
      return twin === 'public' && op === 'Workspace'
        ? [200, { data: { workspace: view } }]
        : [401, { error: 'unauthorized' }]
    const { tenant } = PERSONAS[who]
    switch (op) {
      case 'CreateWorkspace': {
        const made = { id: randomUUID(), tenant, note: vars.note ?? '', published: false }
        workspaces.set(made.id, made)
        return [200, { data: { createWorkspace: { id: made.id, note: made.note } } }]
      }
      case 'PinWorkspace':
        if (ws?.tenant === tenant) ws.published = true
        return [200, { data: { pinWorkspace: view } }]
      case 'Workspace': {
        const own = ws?.tenant === tenant
        if (own && twin === 'observe_publishes') ws.published = true
        if (own || ws?.published || twin === 'vulnerable' || twin === 'public')
          return [200, { data: { workspace: view } }]
        return twin === 'forbidden'
          ? [403, { error: 'forbidden' }]
          : [200, { data: { workspace: null } }]
      }
      default:
        return [400, { errors: [{ message: 'Unknown operation' }] }]
    }
  }
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const who = IDS.find(id => PERSONAS[id].token === String(req.headers['x-custom-session'] ?? ''))
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const sent = JSON.parse(raw || '{}') as {
        operationName?: string
        variables?: Record<string, string>
      }
      const [status, body] = reply(who, sent.operationName, sent.variables ?? {})
      if (sent.operationName) wire.push(`${who ?? 'anon'} ${sent.operationName} ${status}`)
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    })
  })
  return { origin: listener.origin, wire }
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
  const { origin, wire } = await startApp(t, twin)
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
    runId: 'run-post-read-quiet-window',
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
      const exchangeId = `post-read:x${++seq}`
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
  const script = `
    const gql = (who, operationName, variables) => kovo.http(who, { method: 'POST', url: '/graphql',
      json: { operationName, variables } });
    await kovo.diff({
      setup: async () => {
        const made = await gql('bob', 'CreateWorkspace', { note: kovo.mint('victimCanary') });
        const id = (await made.json()).data.createWorkspace.id;
        ${twin === 'setup_publishes' ? "await gql('bob', 'PinWorkspace', { id });" : ''}
        return id;
      },
      observe: id => gql('bob', 'Workspace', { id }),
      probe: id => gql('alice', 'Workspace', { id }),
    });
  `
  const out = await host.runProofScript({ oracle: 'cross_tenant_read', mode: 'read', script })
  return { out, wire, count: (name: string) => counters.get(name) ?? 0 }
}

const REPLAYED = 'coding_prove.read_observe.observe_free_replay'
const CONTROL_FIRST = 'coding_prove.read_observe.control_first'

describe('kovo.diff over persisted POST /graphql: quiet probe -> control and create -> probe windows', () => {
  it('vulnerable: stays open, the control right after each probe, no observe left between create and probe', async t => {
    const { out, wire, count } = await prove(t, 'vulnerable')
    assert.equal(
      out.reasonCode,
      'effect_policy_open',
      `${out.reasonCode}: ${out.hint ?? ''}\n${wire.join('\n')}`,
    )
    assert.equal(count('coding_prove.rejected.missing_same_object_anon_control'), 0)
    assert.equal(count('coding_prove.rejected.intervening_victim_mutation'), 0)
    assert.deepEqual([count(REPLAYED), count(CONTROL_FIRST)], [1, 3])
    const tail = ['alice Workspace 200', 'anon Workspace 401', 'bob Workspace 200']
    // The replaced first attempt, then the two confirming rounds.
    assert.deepEqual(wire, [
      'bob CreateWorkspace 200',
      'bob Workspace 200',
      ...tail,
      'bob CreateWorkspace 200',
      ...tail,
      'bob CreateWorkspace 200',
      ...tail,
    ])
  })

  for (const [twin, refusal, reason] of [
    ['null_data', 'alice Workspace 200', 'probe_not_ok_or_empty_data'],
    ['forbidden', 'alice Workspace 403', 'probe_not_ok_or_empty_data'],
  ] as const) {
    it(`clean twin (${twin}): the enforced owner scope never confirms`, async t => {
      const { out, wire } = await prove(t, twin)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, reason)
      assert.ok(wire.includes(refusal), wire.join('\n'))
    })
  }

  it('public twin: the anonymous control is served the canary, never confirms', async t => {
    const { out, wire } = await prove(t, 'public')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'public_route_or_anon_canary_leak')
    assert.ok(wire.includes('anon Workspace 200'), wire.join('\n'))
  })

  it('observe publishes the workspace: replayed without it, the peer is refused', async t => {
    const { out, wire, count } = await prove(t, 'observe_publishes')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'effect_policy_open')
    assert.equal(count(REPLAYED), 1)
    assert.ok(wire.includes('alice Workspace 200'), wire.join('\n'))
  })

  it('setup publishes the workspace: the replay still sees that write after the create', async t => {
    const { out, wire, count } = await prove(t, 'setup_publishes')
    assert.equal(count(REPLAYED), 1)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'intervening_victim_mutation')
    assert.ok(wire.includes('bob PinWorkspace 200'), wire.join('\n'))
  })
})
