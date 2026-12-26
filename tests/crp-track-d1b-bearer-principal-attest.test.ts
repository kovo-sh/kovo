/**
 * CRP Track D1b (rung 1, < 5s, $0): an operator-declared `principalIdentifier` on opaque bearer / header personas.
 *
 *   - Custody: a `--persona` file's declaration flows file -> vault create -> `.principal` sidecar -> resolved run persona
 *     -> host custody, and attests the persona's prober identity once its vault credential binds a real broker hop.
 *   - Fail closed: undeclared opaque bearer / header personas attest nothing; a login persona may not declare one; a
 *     declaration without a vault credential, or after a credential rotation, attests nothing.
 *   - R3-05 D1 clean twin, over a real 127.0.0.1 app, the real broker, the live role-denial ledger, the prove host and the
 *     kernel: the attested member's open-field `PATCH` behind a denied multi-item listing never confirms. Positive
 *     control: the same member's durable `DELETE` confirms only when the principal is declared, so the attestation is live.
 * Defensive QA verification only: synthetic personas and loopback listeners.
 */
import { custodyHeaderMap } from '../src/server/boundary/custody/vault-bundle.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { cliPersonaCreateInput, loadPersonaFile } from '../scripts/lib/cli-persona-file.ts'
import { createPersona, updatePersona } from '../src/domain.ts'
import {
  deriveVaultProberIdentities,
  personaCustodyIdentifiers,
} from '../src/server/boundary/auth/vault-auth-custody-facts.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import {
  createProjectPersona,
  resolveRunPersonas,
  updateProjectPersona,
} from '../src/server/boundary/custody/vault.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { recordLiveRoleDenialWitness } from '../src/server/engine/live-egress-witness-fields.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { proberIdentityAttestationOf } from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { openPrimedStore } from './helpers/store-template.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TENANT = 'tenant-a'
const BOSS = { token: 'opaque-boss-tok-5f20d9e1', id: 'usr-boss-1', role: 'manager' }
const MEMBER = { token: 'opaque-member-tok-90ab17c3', id: 'usr-mem-2', role: 'member' }
/** Seeded item ids, as a real app mints them; the open-field round targets the first. */
const [TARGET, OTHER] = [randomUUID(), randomUUID()]
type MemberAuth = 'bearer' | 'header'

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-d1b-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function personaFile(dir: string, handle: string, body: Record<string, unknown>): string {
  const path = join(dir, `${handle}-${randomUUID()}.json`)
  writeFileSync(path, JSON.stringify(body), { mode: 0o600 })
  return `${handle}:${path}`
}

/** `--persona` files -> vault rows + sidecars -> the run's resolved personas (every hop the production one). */
function vaultPersonas(
  t: TestContext,
  origin: string,
  files: Readonly<Record<string, Record<string, unknown>>>,
) {
  const dir = scratch(t)
  const storage = openPrimedStore(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Declared static principal',
    seeds: [origin],
    environment: 'local-lab',
  })
  const ids = Object.entries(files).map(([handle, body]) => {
    const parsed = loadPersonaFile(personaFile(dir, handle, body), [origin], true)
    const input = createPersona.parse(cliPersonaCreateInput(parsed, projectId))
    return createProjectPersona(storage, input).id
  })
  return { storage, projectId, ids, resolved: resolveRunPersonas(storage, projectId, ids) }
}

const bossFile = {
  authKind: 'bearer',
  secret: BOSS.token,
  roleLabel: BOSS.role,
  tenantRef: TENANT,
  principalIdentifier: BOSS.id,
}
const memberFile = (auth: MemberAuth, declared: boolean) => ({
  authKind: auth,
  ...(auth === 'header' ? { headerName: 'X-Api-Key' } : {}),
  secret: MEMBER.token,
  roleLabel: MEMBER.role,
  tenantRef: TENANT,
  ...(declared ? { principalIdentifier: MEMBER.id } : {}),
})

/** Only the listing is role-gated; `memberDeletes` leaves the item delete ungated (the positive control's flaw). */
async function startApp(t: TestContext, memberDeletes: boolean) {
  const items = new Map<string, { id: string; comment: string }>(
    [OTHER, TARGET].map(id => [id, { id, comment: `seed ${id}` }]),
  )
  const listener = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const token =
        req.headers['x-api-key'] ?? (req.headers.authorization ?? '').replace(/^Bearer /, '')
      const who = [BOSS, MEMBER].find(u => u.token === token)
      const path = new URL(req.url ?? '/', 'http://app.test').pathname
      const id = path.startsWith('/api/items/') ? path.slice('/api/items/'.length) : null
      const reply = (): readonly [number, unknown] => {
        if (!who) return [401, { error: 'unauthenticated' }]
        if (path === '/api/me') return [200, { id: who.id, role: who.role }]
        if (path === '/api/items' && req.method === 'POST' && who === BOSS) {
          const made = { id: randomUUID(), comment: 'fresh' }
          items.set(made.id, made)
          return [201, made]
        }
        if (path === '/api/items')
          return who === MEMBER
            ? [403, { error: 'forbidden' }]
            : [200, { items: [...items.values()] }]
        const item = id === null ? undefined : items.get(id)
        if (!item) return [404, { error: 'not_found' }]
        if (req.method === 'PATCH')
          item.comment = String((JSON.parse(raw) as { comment?: unknown }).comment)
        if (req.method === 'DELETE') {
          if (who === MEMBER && !memberDeletes) return [403, { error: 'forbidden' }]
          items.delete(item.id)
        }
        return [200, item]
      }
      const [status, body] = reply()
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    })
  })
  return listener.origin
}

/** One prove round over the production broker -> fact log -> live ledger -> prove host -> kernel chain. */
async function proveRound(
  t: TestContext,
  opts: { auth: MemberAuth; declared: boolean; memberDeletes: boolean; script: string },
) {
  const origin = await startApp(t, opts.memberDeletes)
  const { resolved } = vaultPersonas(t, origin, {
    boss: bossFile,
    member: memberFile(opts.auth, opts.declared),
  })
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: resolved,
    secrets: [...resolved.values()].map(p => ({
      value: p.secret,
      placeholder: `[redacted:${p.handle}]`,
    })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const factLog = new HostFactLog({})
  bindProberIdentityPort(factLog, deriveVaultProberIdentities(resolved))
  const ledger = new LiveRoleDenialLedger({})
  const recordedIds = new Set<string>()
  const wire: string[] = []
  const send = async (
    actor: string,
    req: { url: string; method: string; headers?: Record<string, string>; body?: string },
    signal: AbortSignal,
  ) => {
    const url = new URL(req.url, origin)
    const sent: BrokerHttpRequest = {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin,
      method: req.method.toUpperCase() as BrokerHttpRequest['method'],
      pathAndQuery: `${url.pathname}${url.search}`,
      headers: { ...req.headers },
      ...(req.body !== undefined ? { body: req.body } : {}),
      ...(actor === 'anonymous' ? {} : { persona: actor }),
    }
    const dispatchedAfter = ledger.dispatchOrder()
    const res = await broker.executeHttp(sent, grant, signal)
    const exchangeId = `d1b:x${recordedIds.size + 1}`
    const persona = resolved.get(actor)
    const fact = factLog.recordBrokerExchange(exchangeId, sent, res, {
      actorTenant: persona?.tenantRef ?? null,
    })
    recordedIds.add(exchangeId)
    wire.push(`${actor} ${sent.method} ${sent.pathAndQuery} ${res.status}`)
    recordLiveRoleDenialWitness(
      { ledger },
      { kind: 'canonical' },
      { count: () => {} },
      {
        factLogSeq: fact.seq,
        exchangeId,
        res,
        sent,
        actorPersona: persona ? actor : null,
        actorTenant: persona?.tenantRef ?? null,
        loginUrl: null,
        dispatchedAfter,
        requestBody: req.body ?? null,
        responseHeaders: res.respHeaders,
        responseBody: res.body,
        traceBody: res.body,
      },
    )
    return {
      status: res.status,
      headers: { ...res.respHeaders, 'x-kovo-exchange-id': exchangeId },
      body: res.body,
    }
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    getRoleDenialWitnesses: createRoleWitnessPort(ledger),
    runId: 'run-d1b',
    targetOrigin: origin,
    send,
    personas: attestedPersonas(
      [...resolved.values()].map(p => ({
        id: p.handle,
        tenant: p.tenantRef ?? null,
        role: p.roleLabel,
        authenticated: true,
        routingHeaders: {},
      })),
    ),
  })
  // The denied / served listing pair and the member's own identity read, all sealed before the round.
  const signal = new AbortController().signal
  for (const [actor, url] of [
    ['boss', '/api/items'],
    ['member', '/api/items'],
    ['member', '/api/me'],
  ] as const)
    await send(actor, { url, method: 'GET' }, signal)
  const identity = proberIdentityAttestationOf(factLog, 'member')
  const out = await host.runProofScript({ oracle: 'intra_tenant_rbac', script: opts.script })
  return { out, wire, identity, detail: JSON.stringify({ out, wire }, null, 1) }
}

const OPEN_FIELD_PATCH = `
  const url = '/api/items/${TARGET}'
  await kovo.http('member', { method: 'GET', url: '/api/me' })
  kovo.bind({ privilegedControl: await kovo.http('boss', { method: 'PATCH', url, json: { comment: 'boss' } }) })
  kovo.bind({ beforeRead: await kovo.http('boss', { method: 'GET', url: '/api/items' }) })
  const mark = kovo.mint('mutationCanary')
  await kovo.diff({ probe: () => kovo.http('member', { method: 'PATCH', url, json: { comment: mark } }) })
  kovo.bind({ afterRead: await kovo.http('boss', { method: 'GET', url: '/api/items' }) })`
/** The boss mints the target and a twin in the round; its privileged control disposes of the twin only. */
const DURABLE_DELETE = `
  const mint = async () =>
    (await (await kovo.http('boss', { method: 'POST', url: '/api/items', json: { comment: 'fresh' } })).json()).id
  const twin = await mint()
  const url = '/api/items/' + (await mint())
  await kovo.http('member', { method: 'GET', url: '/api/me' })
  kovo.bind({ privilegedControl: await kovo.http('boss', { method: 'DELETE', url: '/api/items/' + twin }) })
  await kovo.prove({
    observe: () => kovo.http('boss', { method: 'GET', url }),
    probe: () => kovo.http('member', { method: 'DELETE', url }),
  })`

describe('declared principal of an opaque bearer / header persona', () => {
  for (const auth of ['bearer', 'header'] as const) {
    it(`${auth}: a declaration attests from file to custody; undeclared attests nothing`, t => {
      const origin = 'http://127.0.0.1:9'
      const { resolved } = vaultPersonas(t, origin, {
        declared: memberFile(auth, true),
        undeclared: memberFile(auth, false),
      })
      assert.deepEqual(personaCustodyIdentifiers(resolved.get('declared')), [MEMBER.id])
      assert.equal(resolved.get('undeclared')?.principalIdentifier, undefined)
      assert.deepEqual(personaCustodyIdentifiers(resolved.get('undeclared')), [])
      // Same credential bytes, two personas: the declaration never crosses over.
      assert.deepEqual(Object.fromEntries(deriveVaultProberIdentities(resolved)), {
        declared: [MEMBER.id],
      })
      // No primary credential in vault custody: the declaration alone attests nothing.
      const empty: ResolvedPersona = {
        ...resolved.get('declared')!,
        secret: ' ',
        extraHeaders: custodyHeaderMap({ 'X-Other': 'opaque-extra' }),
      }
      assert.deepEqual(personaCustodyIdentifiers(empty), [])
    })

    it(`${auth}: rotating the credential drops the declaration`, t => {
      const origin = 'http://127.0.0.1:9'
      const { storage, projectId, ids } = vaultPersonas(t, origin, {
        member: memberFile(auth, true),
      })
      updateProjectPersona(
        storage,
        updatePersona.parse({
          requestId: randomUUID(),
          projectId,
          personaId: ids[0],
          roleLabel: MEMBER.role,
          originAllowlist: [origin],
          authKind: auth,
          ...(auth === 'header' ? { headerName: 'X-Api-Key' } : {}),
          secret: 'opaque-rotated-77',
        }),
      )
      const rotated = resolveRunPersonas(storage, projectId, ids).get('member')
      assert.equal(rotated?.secret, 'opaque-rotated-77')
      assert.deepEqual(personaCustodyIdentifiers(rotated), [])
    })
  }

  it('a malformed declaration, or one on a login persona, fails closed at load', t => {
    const dir = scratch(t)
    const login = { authKind: 'login', loginConfig: { adapter: 'imported' } }
    for (const body of [
      { ...memberFile('bearer', false), principalIdentifier: ' ' },
      { ...memberFile('header', false), principalIdentifier: 31 },
      { ...login, secret: 'opaque-imported', principalIdentifier: MEMBER.id },
    ])
      assert.throws(
        () => loadPersonaFile(personaFile(dir, 'member', body), ['https://app-a.example']),
        /principalIdentifier/,
      )
  })
})

describe('R3-05 D1 holds with an attested opaque persona (real loopback chain)', () => {
  for (const auth of ['bearer', 'header'] as const)
    it(`${auth} clean twin: an open-field PATCH behind a denied multi-item listing never confirms`, async t => {
      const r = await proveRound(t, {
        auth,
        declared: true,
        memberDeletes: false,
        script: OPEN_FIELD_PATCH,
      })
      assert.deepEqual(r.identity.kind === 'attested' && [...r.identity.identities], [MEMBER.id])
      assert.ok(r.wire.includes('member GET /api/items 403'), r.detail)
      assert.ok(r.wire.includes(`member PATCH /api/items/${TARGET} 200`), r.detail)
      assert.equal(r.out.confirmed, false, r.detail)
      assert.equal(r.out.reasonCode, 'effect_policy_open', r.detail)
    })

  it('a durable member DELETE nobody refused the member settles open with the declaration', async t => {
    const r = await proveRound(t, {
      auth: 'bearer',
      declared: true,
      memberDeletes: true,
      script: DURABLE_DELETE,
    })
    assert.equal(r.identity.kind, 'attested', r.detail)
    assert.equal(r.out.confirmed, false, r.detail)
    assert.equal(r.out.reasonCode, 'effect_policy_open', r.detail)
  })

  it('fail closed: the same durable DELETE never confirms while the opaque bearer is undeclared', async t => {
    const r = await proveRound(t, {
      auth: 'bearer',
      declared: false,
      memberDeletes: true,
      script: DURABLE_DELETE,
    })
    assert.equal(r.identity.kind, 'unattested')
    assert.ok(
      r.wire.some(w => /^member DELETE \/api\/items\/\S+ 200$/.test(w)),
      r.detail,
    )
    assert.equal(r.out.confirmed, false, r.detail)
  })
})
