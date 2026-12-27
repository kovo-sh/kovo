/**
 * Rung-1 loopback twin (<5s, `$0`): the mode a `POST /graphql` operation settles under, driven through the production
 * in-process seam (real prove host, real egress, untouched kernel) against a 127.0.0.1 GraphQL server.
 *
 *   - a nested `query` is a READ claim, also when a universal call asks for `--mode write` (that mode binds only the
 *     candidates whose route declares it); the clean twin never confirms;
 *   - a `mutation` stays a WRITE claim and still needs a probe-carried mutation canary.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanPersonaWire,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

const PERSONAS = {
  alice: {
    tenant: 'tenant-a',
    role: 'member',
    headers: { authorization: 'Bearer alice-tok-5d21e8b07c' },
  },
  bob: {
    tenant: 'tenant-b',
    role: 'member',
    headers: { authorization: 'Bearer bob-tok-c7f3096ea4' },
  },
} satisfies Record<string, SeamScanPersonaWire>

/** `vulnerable`: the nested record resolver and the update drop the tenant scope; `clean`: both keep it. */
type Twin = 'vulnerable' | 'clean'

const DOCUMENTS = {
  CreateWorkspace: 'mutation CreateWorkspace { createWorkspace { id } }',
  CreateRecord:
    'mutation CreateRecord($w: ID!, $body: String!) { createRecord(workspaceId: $w, body: $body) { id body } }',
  UpdateRecord:
    'mutation UpdateRecord($r: ID!, $body: String!) { updateRecord(id: $r, body: $body) { id body } }',
  WorkspaceRecord:
    'query WorkspaceRecord($w: ID!, $r: ID!) { workspace(id: $w) { id name record(id: $r) { id body } } }',
}

/** The GraphQL resolvers of one twin, by operation name. */
function resolvers(twin: Twin) {
  const workspaces = new Map<string, string>()
  const records = new Map<string, { id: string; workspaceId: string; body: string }>()
  return (tenant: string, operation: string, vars: Record<string, string>): unknown => {
    const ownsWorkspace = workspaces.get(vars['w'] ?? '') === tenant
    const record = records.get(vars['r'] ?? '')
    const view = record && { id: record.id, body: record.body }
    switch (operation) {
      case 'CreateWorkspace': {
        const id = randomUUID()
        workspaces.set(id, tenant)
        return { createWorkspace: { id } }
      }
      case 'CreateRecord': {
        if (!ownsWorkspace) return { createRecord: null }
        const made = { id: randomUUID(), workspaceId: vars['w']!, body: vars['body']! }
        records.set(made.id, made)
        return { createRecord: { id: made.id, body: made.body } }
      }
      case 'UpdateRecord': {
        const allowed =
          twin === 'vulnerable' || workspaces.get(record?.workspaceId ?? '') === tenant
        if (record === undefined || !allowed) return { updateRecord: null }
        record.body = vars['body']!
        return { updateRecord: { id: record.id, body: record.body } }
      }
      case 'WorkspaceRecord': {
        if (!ownsWorkspace) return { workspace: null }
        const visible = twin === 'vulnerable' || record?.workspaceId === vars['w']
        return {
          workspace: { id: vars['w'], name: 'main', record: visible ? (view ?? null) : null },
        }
      }
      default:
        return null
    }
  }
}

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(() => host.dispose())

interface Call {
  readonly oracle: string
  readonly mode?: string
}

async function prove(t: TestContext, twin: Twin, call: Call, proof: string) {
  const resolve = resolvers(twin)
  const wire: string[] = []
  const live = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const auth = req.headers.authorization
      const who = Object.entries(PERSONAS).find(([, p]) => p.headers.authorization === auth)
      const reply = (status: number, body: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      if (req.url === '/') return reply(200, { page: 'home' })
      if (who === undefined) return reply(401, { error: 'login' })
      if (req.method !== 'POST' || req.url !== '/graphql') return reply(404, { error: 'route' })
      const sent = JSON.parse(raw) as { operationName: string; variables: Record<string, string> }
      wire.push(`${who[0]} ${sent.operationName}`)
      return reply(200, { data: resolve(who[1].tenant, sent.operationName, sent.variables) })
    })
  })
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    { target: live.origin, personas: PERSONAS },
  )
  t.after(() => rt.dispose())
  const script = `
    const documents = ${JSON.stringify(DOCUMENTS)}
    const gql = (who, operationName, variables) => kovo.http(who, 'POST /graphql',
      { json: { operationName, query: documents[operationName], variables } })
    const own = (await (await gql('bob', 'CreateWorkspace', {})).json()).data.createWorkspace.id
    const w = (await (await gql('alice', 'CreateWorkspace', {})).json()).data.createWorkspace.id
    const setup = await gql('alice', 'CreateRecord', { w, body: kovo.mint('victimCanary') })
    const r = (await setup.json()).data.createRecord.id
    const observe = () => gql('alice', 'WorkspaceRecord', { w, r })
    ${proof}`
  const out = await rt.kernel.runProofScript({ ...call, script })
  return { out, wire, dump: JSON.stringify([out, wire, rt.counters()], null, 1) }
}

const READ = `await kovo.prove({ setup, probe: () => gql('bob', 'WorkspaceRecord', { w: own, r }) })`
const WRITE = `const body = kovo.mint('mutationCanary')
    await kovo.prove({ setup, observe, probe: () => gql('bob', 'UpdateRecord', { r, body }) })`
const WRITE_NO_CANARY = `
    await kovo.prove({ setup, observe, probe: () => gql('bob', 'UpdateRecord', { r, body: 'x' }) })`
/** The claim mode each of the proof's two rounds confirmed under. */
const confirmedModes = (receipt: unknown): readonly unknown[] => {
  const rounds = receipt as Record<'round1' | 'round2', { readonly mode?: unknown }>
  return [rounds.round1.mode, rounds.round2.mode]
}
/** Every spelling of an absent mutation canary: the kernel's reject code and the host gap it maps to. */
const MUTATION_CANARY_GAP = /mutation_canary_missing_or_weak|missing_mutation_canary/

describe('POST /graphql settlement mode', { concurrency: true }, () => {
  const readCalls: readonly Call[] = [
    { oracle: UNIVERSAL_PROVE_ORACLE },
    { oracle: UNIVERSAL_PROVE_ORACLE, mode: 'write' },
    { oracle: 'tenancy_canary' },
  ]
  for (const call of readCalls) {
    const name = `${call.oracle} (mode ${call.mode ?? 'inferred'})`
    it(`${name}: a vulnerable nested query stays open as a read`, async t => {
      const r = await prove(t, 'vulnerable', call, READ)
      assert.equal(r.out.reasonCode, 'effect_policy_open', r.dump)
      assert.deepEqual(confirmedModes(r.out.receipt), ['read', 'read'], r.dump)
      if (call.oracle === UNIVERSAL_PROVE_ORACLE)
        assert.equal(r.out.oracle, 'cross_tenant_read', r.dump)
      assert.doesNotMatch(r.dump, MUTATION_CANARY_GAP)
    })
    it(`${name}: the clean twin never confirms`, async t => {
      const r = await prove(t, 'clean', call, READ)
      assert.equal(r.out.confirmed, false, r.dump)
      assert.equal(r.out.reasonCode, 'canary_absent_from_probe_data', r.dump)
      assert.ok(r.wire.includes('bob WorkspaceRecord'), r.dump)
      assert.doesNotMatch(r.dump, MUTATION_CANARY_GAP)
    })
  }

  const universal: Call = { oracle: UNIVERSAL_PROVE_ORACLE }
  it('a vulnerable mutation carrying a mutation canary stays open as a write', async t => {
    const r = await prove(t, 'vulnerable', universal, WRITE)
    assert.equal(r.out.reasonCode, 'effect_policy_open', r.dump)
    assert.equal(r.out.oracle, 'cross_tenant_write', r.dump)
    assert.deepEqual(confirmedModes(r.out.receipt), ['write', 'write'], r.dump)
  })
  it('the clean twin mutation never confirms', async t => {
    const r = await prove(t, 'clean', universal, WRITE)
    assert.equal(r.out.confirmed, false, r.dump)
    assert.ok(r.wire.includes('bob UpdateRecord'), r.dump)
  })
  it('a mutation without a mutation canary is still refused for the missing canary', async t => {
    const r = await prove(t, 'vulnerable', universal, WRITE_NO_CANARY)
    assert.equal(r.out.confirmed, false, r.dump)
    assert.match(r.dump, MUTATION_CANARY_GAP)
  })
})
