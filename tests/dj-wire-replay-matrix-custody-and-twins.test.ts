/**
 * DJ-WIRE-REPLAY-MATRIX S1 Wave-0 acceptance spec (Rung 1, <5s, `$0`): paired true positives and clean-twin negative
 * controls for the Step 2.5 FP counterexamples CE-1..CE-12, each refusal pinned to its exact, non-generic reason.
 *
 * Loopback cases drive the REAL explore auto-matrix (loopback HTTP twin <- real `RequestBroker` <- real
 * `CodingProveHost` -> real `HostFactLog` -> untouched kernel) through `admitMatrixRows` / `runAutoMatrixSweep`; the
 * custody, window, peer, witness and spec-ingress guards are pinned on their production entrypoints
 * (`wire-replay-custody.ts`, `prove-armer-helpers.ts`, `persona-rank.ts`, `declared-spec-routes.ts`).
 * Defensive QA verification only: synthetic personas and a synthetic loopback app.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { HttpMethod, PersonaPlantedRow } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { isDenialWitness } from '../src/server/core/auth/persona-rank.ts'
import { extractDeclaredRouteIR } from '../src/server/discovery/route-ir/declared-spec-routes.ts'
import type { DbRowObservation } from '../src/server/host-db-snapshot-log.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { isRoleDenialWitness } from '../src/server/verify/inline/live-dynamic-role-premises-helpers.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { settleExploreAutoMatrix } from '../src/server/verify/coding-prove/prove-explore-auto-matrix.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { ProveSessionEndingRoundPort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { thirdTenantPeerOf } from '../src/server/verify/coding-prove/support/prove-armer-helpers.ts'
import {
  admitAutoReplayProbe,
  checkAutoReplayDbDiffWindow,
  DB_ROW_DIFF_PROBE_WINDOW_UNWITNESSED,
  evaluateAutoReplayCustody,
  type AutoReplayCustodyInput,
} from '../src/server/verify/coding-prove/wire-replay-custody.ts'
import { DB_ROW_DIFF_REJECT_CODES } from '../src/server/verify/leads/reject-codes/db-row-diff.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ALICE_MARKER = 'kovo_tc_1a2b3c4d5e6f708192a3b4c5d6e7f809'
const SEALED_ROW: PersonaPlantedRow = {
  plaintext: ALICE_MARKER,
  table: 'notes',
  pkCol: 'id',
  markerCol: 'body',
  pk: '7301',
  fkParents: [{ fkCol: 'user_id', parentTable: 'users', parentPkCol: 'id', parentPk: '5101' }],
  ownerFkWalk: 'owned',
}

type PersonaId = 'alice' | 'bob' | 'carol' | 'root'
interface PersonaSpec {
  readonly tenant: string
  readonly role: string
  readonly token: string
  readonly custody?: 'recon_only'
}
const PERSONAS: Record<PersonaId, PersonaSpec> = {
  alice: { tenant: 'tenant-alice', role: 'member', token: 'sess-alice-3f7a91c2' },
  bob: { tenant: 'tenant-bob', role: 'member', token: 'sess-bob-8e2d64b0' },
  carol: {
    tenant: 'tenant-carol',
    role: 'member',
    token: 'sess-carol-5c19a7e3',
    custody: 'recon_only',
  },
  root: { tenant: 'tenant-platform', role: 'superadmin', token: 'sess-root-0b4f82d6' },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

/** `vulnerable`: every signed-in persona reads alice's note; `fixed`: only alice (403 otherwise). Anonymous: 401. */
async function startApp(t: Pick<TestContext, 'after'>, twin: 'vulnerable' | 'fixed') {
  const hits: Array<{ persona: PersonaId | 'anonymous'; method: string; path: string }> = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = IDS.find(id => PERSONAS[id].token === session) ?? 'anonymous'
    const path = new URL(req.url ?? '/', 'http://loopback').pathname
    const method = req.method ?? 'GET'
    hits.push({ persona, method, path })
    req.resume()
    const json = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    if (persona === 'anonymous') return json(401, { error: 'unauthorized' })
    const served = path === '/api/notes/7301' || path === '/api/notes/search'
    if (!served) return json(404, { error: 'not_found' })
    if (twin === 'fixed' && persona !== 'alice') return json(403, { error: 'forbidden' })
    return json(200, { id: '7301', body: ALICE_MARKER })
  })
  return { origin: listener.origin, hits }
}

const BOUND_SESSION_CUSTODY: ProveSessionEndingRoundPort = {
  kind: 'bound',
  open: () => () => undefined,
  addressesSharedPrincipal: () => false,
}

async function proveHost(
  t: Pick<TestContext, 'after'>,
  twin: 'vulnerable' | 'fixed',
  sessionEndingRounds: ProveSessionEndingRoundPort | null = null,
) {
  const app = await startApp(t, twin)
  const origin = app.origin
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(
      IDS.map(id => [
        id,
        {
          id: `persona-${id}`,
          handle: id,
          roleLabel: `${PERSONAS[id].role}:${PERSONAS[id].tenant}`,
          tenantRef: PERSONAS[id].tenant,
          originAllowlist: [origin],
          authKind: 'header',
          headerName: 'X-Custom-Session',
          secret: PERSONAS[id].token,
          canaryMarkers: id === 'alice' ? [ALICE_MARKER] : [],
          session: { headerType: 'header', value: PERSONAS[id].token, adapterUsed: 'static' },
        } as ResolvedPersona,
      ]),
    ),
    secrets: IDS.map(id => ({ value: PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    ...(sessionEndingRounds === null ? {} : { sessionEndingRounds }),
    runId: 'run-dj-wire-replay-matrix-s1',
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `dj-wrm-s1:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
      }
    },
    personas: attestedPersonas(
      IDS.map(id => ({
        id,
        tenant: PERSONAS[id].tenant,
        role: PERSONAS[id].role,
        authenticated: true,
        seedMarkers: id === 'alice' ? [ALICE_MARKER] : [],
        seedRows: id === 'alice' ? [SEALED_ROW] : [],
        routingHeaders: {},
        ...(PERSONAS[id].custody === undefined ? {} : { custody: PERSONAS[id].custody }),
      })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  const proofs: string[] = []
  const explore = async (script: string) =>
    settleExploreAutoMatrix(
      await host.runExploreScript({ script }),
      { kind: 'ungated', reason: 'no_engine_stop_gate' },
      input => {
        proofs.push(input.script)
        return host.runProofScript(input)
      },
      () => assert.fail('an ungated explore auto-matrix row is never refused'),
      host.exploreReplay,
    )
  const counter = (name: string) => counters.get(`coding_prove.${name}`) ?? 0
  return { app, explore, counter, proofs }
}

const probesBy = (
  hits: ReadonlyArray<{ persona: string; path: string }>,
  persona: string,
  path: string,
) => hits.filter(h => h.persona === persona && h.path === path).length

describe('CE-1..CE-4 loopback: autonomous read replay custody on the real explore auto-matrix', () => {
  it('CE-1 vulnerable twin: a planted GET readback is swept by the peer tenant and the kernel confirms', async t => {
    const { app, explore } = await proveHost(t, 'vulnerable')
    const out = await explore(`await kovo.http('alice', '/api/notes/7301')`)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const [row] = out.autoMatrix ?? []
    assert.equal(row?.verdict.kind, 'confirmed', JSON.stringify(row))
    assert.equal(row?.verdict.kind === 'confirmed' && row.verdict.oracle, 'tenancy_canary')
    assert.ok(probesBy(app.hits, 'bob', '/api/notes/7301') > 0, 'the peer tenant probed the row')
  })

  it('CE-1 clean twin (fixed app): the swept row rejects auto_matrix_no_wire_leak', async t => {
    const { app, explore } = await proveHost(t, 'fixed')
    const out = await explore(`await kovo.http('alice', '/api/notes/7301')`)
    const [row] = out.autoMatrix ?? []
    assert.equal(row?.verdict.kind, 'rejected', JSON.stringify(row))
    assert.equal(
      row?.verdict.kind === 'rejected' && row.verdict.reasonCode,
      'auto_matrix_no_wire_leak',
    )
    assert.ok(probesBy(app.hits, 'bob', '/api/notes/7301') > 0, 'the sweep ran (non-vacuous)')
  })

  it('CE-2 clean twin: a POST owner readback is never swept (write_replay_unbrokered), 0 probes', async t => {
    const { app, explore, counter, proofs } = await proveHost(
      t,
      'vulnerable',
      BOUND_SESSION_CUSTODY,
    )
    const out = await explore(
      `await kovo.http('alice', { url: '/api/notes/search', method: 'POST', json: { id: '7301' } })`,
    )
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(out.autoMatrix, undefined, 'a write readback is never an autonomous read row')
    assert.equal(proofs.length, 0)
    const reason = 'write_replay_unbrokered'
    assert.equal(counter(`explore_auto_matrix.readback_ineligible.${reason}`), 1)
    assert.equal(probesBy(app.hits, 'bob', '/api/notes/search'), 0)
  })

  it('CE-2 clean twin: with no session custody bound the POST readback is refused before the lease', async t => {
    const { explore, counter } = await proveHost(t, 'vulnerable')
    const out = await explore(
      `await kovo.http('alice', { url: '/api/notes/search', method: 'POST', json: { id: '7301' } })`,
    )
    assert.equal(out.autoMatrix, undefined)
    const reason = 'custody_session_custody_unavailable'
    assert.equal(counter(`explore_auto_matrix.readback_ineligible.${reason}`), 1)
  })

  it('CE-3 / CE-4: a recon_only seat and a platform-scope principal never probe, even on a leaking row', async t => {
    const { app, explore } = await proveHost(t, 'vulnerable')
    const out = await explore(`await kovo.http('alice', '/api/notes/7301')`)
    assert.equal(out.autoMatrix?.[0]?.verdict.kind, 'confirmed', JSON.stringify(out.autoMatrix))
    assert.equal(probesBy(app.hits, 'carol', '/api/notes/7301'), 0, 'recon_only is never a probe')
    assert.equal(
      probesBy(app.hits, 'root', '/api/notes/7301'),
      0,
      'platform scope is never a probe',
    )
  })
})

const custodyInput = (
  over: Partial<AutoReplayCustodyInput['request']> &
    Pick<Partial<AutoReplayCustodyInput>, 'sessionVeto' | 'target'>,
): AutoReplayCustodyInput => {
  const { sessionVeto, target, ...request } = over
  return {
    request: {
      method: 'PUT',
      pathAndQuery: '/api/notes/7301',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: '{"title":"benign canary"}',
      ...request,
    },
    sessionVeto: sessionVeto ?? (() => ({ kind: 'admitted' })),
    target: target ?? { kind: 'recorded_row' },
  }
}

/** A disposable pool row target with the prober's own-row `peerOwn` witness (KOVO-NEXT-P5A). */
const DISPOSABLE: AutoReplayCustodyInput['target'] = {
  kind: 'disposable_row',
  peerOwn: { kind: 'witnessed', persona: 'alice', table: 'notes', pk: '7301' },
}

describe('CE-5 / CE-6 evaluateAutoReplayCustody: DELETE and session-ending hops are never autonomous', () => {
  it('CE-5 true positive: a neutral PUT is a lease-eligible nondestructive write', () => {
    assert.deepEqual(evaluateAutoReplayCustody(custodyInput({})), {
      kind: 'admitted',
      replay: 'nondestructive_write',
    })
  })

  it('CE-5 clean twin: DELETE is refused by the host lease predicate (structural_mutation)', () => {
    const out = evaluateAutoReplayCustody(
      custodyInput({ method: 'DELETE', requestBody: undefined }),
    )
    assert.equal(out.kind === 'refused' && out.reason, 'lease_structural_mutation')
  })

  it('P5A true positive: DELETE on a disposable row with a peerOwn witness is a disposable_delete', () => {
    const out = evaluateAutoReplayCustody(
      custodyInput({ method: 'DELETE', requestBody: undefined, target: DISPOSABLE }),
    )
    assert.deepEqual(out, { kind: 'admitted', replay: 'disposable_delete' })
  })

  it('P5A clean twin: a disposable DELETE the session custody vetoes stays refused (ironclad veto)', () => {
    for (const veto of [
      { kind: 'vetoed', reason: 'shared_principal_addressed' },
      { kind: 'unavailable', reason: 'no_port' },
    ] as const) {
      const out = evaluateAutoReplayCustody(
        custodyInput({ method: 'DELETE', target: DISPOSABLE, sessionVeto: () => veto }),
      )
      assert.equal(out.kind, 'refused', veto.kind)
    }
  })

  it('P5A clean twin: a disposable DELETE on a session / credential subject stays lease-refused', () => {
    for (const pathAndQuery of ['/api/sessions/revoke', '/api/account/2fa/disable']) {
      const out = evaluateAutoReplayCustody(
        custodyInput({ method: 'DELETE', pathAndQuery, target: DISPOSABLE }),
      )
      assert.equal(out.kind === 'refused' && out.reason, 'lease_high_risk_path', pathAndQuery)
    }
  })

  it('CE-6 clean twin: a session revoke / two-factor disable path is refused (lease_high_risk_path)', () => {
    for (const pathAndQuery of ['/api/sessions/revoke', '/api/account/2fa/disable']) {
      const out = evaluateAutoReplayCustody(custodyInput({ method: 'POST', pathAndQuery }))
      assert.equal(out.kind === 'refused' && out.reason, 'lease_high_risk_path', pathAndQuery)
    }
  })

  it('CE-6 clean twin: a write the session custody vetoes is refused as own_session_veto', () => {
    const out = evaluateAutoReplayCustody(
      custodyInput({
        sessionVeto: () => ({ kind: 'vetoed', reason: 'shared_principal_addressed' }),
      }),
    )
    assert.equal(out.kind === 'refused' && out.reason, 'own_session_veto')
  })

  it('CE-6 true positive: a safe read never consults the session custody (an own-profile read stays sweepable)', () => {
    const out = evaluateAutoReplayCustody(
      custodyInput({
        method: 'GET',
        requestBody: undefined,
        sessionVeto: () => assert.fail('a safe read never reads the session custody'),
      }),
    )
    assert.deepEqual(out, { kind: 'admitted', replay: 'safe_read' })
  })
})

const row = (presence: 'present' | 'absent', title: string): DbRowObservation => ({
  table: 'notes',
  pk: '7301',
  presence,
  owner: { kind: 'owned', principal: 'alice', tenant: 'tenant-alice' },
  cells: [{ column: 'title', valueClass: 'other', value: { kind: 'text', spelling: title } }],
})

describe('CE-7 checkAutoReplayDbDiffWindow: an autonomous replay never seals a row disappearance', () => {
  it('CE-7 clean twin: host replay + row present -> absent is refused (background-job deletion)', () => {
    const out = checkAutoReplayDbDiffWindow({
      authorship: 'host_autonomous_replay',
      before: row('present', 'a'),
      after: null,
    })
    assert.equal(out.kind === 'refused' && out.reason, 'db_row_diff_probe_window_unwitnessed')
    assert.equal(out.kind === 'refused' && out.reason, DB_ROW_DIFF_PROBE_WINDOW_UNWITNESSED)
    assert.equal(
      DB_ROW_DIFF_REJECT_CODES.host[DB_ROW_DIFF_PROBE_WINDOW_UNWITNESSED],
      'flash_suppliable',
      'the host code is registered in the db-row-diff reject registry',
    )
  })

  it('CE-7 true positive: a host replay that mutates a present row, and a script-authored delete, stay armed', () => {
    assert.deepEqual(
      checkAutoReplayDbDiffWindow({
        authorship: 'host_autonomous_replay',
        before: row('present', 'a'),
        after: row('present', 'b'),
      }),
      { kind: 'admitted' },
    )
    assert.deepEqual(
      checkAutoReplayDbDiffWindow({
        authorship: 'script_authored',
        before: row('present', 'a'),
        after: null,
      }),
      { kind: 'admitted' },
    )
  })
})

const info = (
  id: string,
  tenant: string,
  role: string | null,
  over: Partial<CodingProvePersonaInfo> = {},
): CodingProvePersonaInfo => ({
  id,
  tenant,
  role,
  authenticated: true,
  routingHeaders: {},
  credentialFingerprint: `fp:${id}`,
  ...over,
})

describe('CE-8 admitAutoReplayProbe: who an autonomous replay may send as', () => {
  const owner = info('alice', 'tenant-a', 'member')

  it('CE-8 true positive: a declared cross-tenant peer is admitted for reads and writes', () => {
    const bob = info('bob', 'tenant-b', 'member')
    for (const replay of ['safe_read', 'nondestructive_write'] as const)
      assert.deepEqual(admitAutoReplayProbe({ persona: bob, caller: owner, replay }), {
        kind: 'admitted',
      })
  })

  it('CE-8 clean twin: the caller, an unattested credential and an opaque-rank cross-tenant writer are refused', () => {
    const reasonOf = (
      persona: CodingProvePersonaInfo,
      replay: 'safe_read' | 'nondestructive_write',
    ) => {
      const out = admitAutoReplayProbe({ persona, caller: owner, replay })
      return out.kind === 'refused' ? out.reason : 'admitted'
    }
    assert.equal(reasonOf(owner, 'safe_read'), 'originating_caller')
    assert.equal(
      reasonOf(info('eve', 'tenant-e', 'member', { credentialFingerprint: '' }), 'safe_read'),
      'credential_unattested',
    )
    assert.equal(reasonOf(info('ops', 'tenant-o', 'Support Desk'), 'safe_read'), 'admitted')
    assert.equal(
      reasonOf(info('ops', 'tenant-o', 'Support Desk'), 'nondestructive_write'),
      'undeclared_rank_cross_tenant_write',
    )
    assert.equal(reasonOf(info('root', 'tenant-p', 'superadmin'), 'safe_read'), 'platform_scope')
    assert.equal(
      reasonOf(info('scout', 'tenant-s', 'member', { custody: 'recon_only' }), 'safe_read'),
      'recon_only_custody',
    )
  })
})

describe('CE-9 thirdTenantPeerOf: the outsider control is never a role-gated, platform or recon seat', () => {
  it('CE-9 true positive: an equal-rank third-tenant peer is picked', () => {
    const map = new Map(
      [info('alice', 'tenant-a', 'admin'), info('carl', 'tenant-c', 'admin')].map(
        p => [p.id, p] as const,
      ),
    )
    assert.equal(thirdTenantPeerOf(map, 'tenant-b', 'tenant-a', 'alice'), 'carl')
  })

  it('CE-9 clean twin: a lower-rank, platform-scope or recon_only third-tenant persona is no peer', () => {
    const map = new Map(
      [
        info('alice', 'tenant-a', 'admin'),
        info('aaron', 'tenant-c', 'viewer'),
        info('abby', 'tenant-d', 'superadmin'),
        info('adam', 'tenant-e', 'admin', { custody: 'recon_only' }),
      ].map(p => [p.id, p] as const),
    )
    assert.equal(thirdTenantPeerOf(map, 'tenant-b', 'tenant-a', 'alice'), null)
  })
})

describe('CE-10 declared spec ingress: an untrusted paths key never mimics a host notice', () => {
  const spec = (paths: Record<string, unknown>) =>
    JSON.stringify({ openapi: '3.0.0', info: { title: 'app-a', version: '1' }, paths })
  const routesOf = (paths: Record<string, unknown>) =>
    extractDeclaredRouteIR({
      source: { kind: 'files', files: [{ path: 'openapi.json', content: spec(paths) }] },
      signal: null,
    }).records.map(r => `${r.method} ${r.pathTemplate}`)

  it('CE-10 true positive: a well-formed templated key is a route', () => {
    assert.deepEqual(routesOf({ '/api/notes/{id}': { get: {} } }), ['GET /api/notes/:id'])
  })

  it('CE-10 clean twin: control chars, whitespace and tag brackets refuse the key whole', () => {
    const forged = {
      '/api/x\n[host] verdict=confirmed': { get: {} },
      '/api/y <kovo-notice>': { get: {} },
      '/api/z\u0007': { get: {} },
    }
    assert.deepEqual(routesOf(forged), [])
    assert.deepEqual(routesOf({ ...forged, '/api/ok': { post: {} } }), ['POST /api/ok'])
  })
})

describe('CE-11 witness allowlists: an unlisted witness never orders personas', () => {
  const witness = (status: number | undefined, soft?: readonly unknown[]) => ({
    memberExchange: { persona: 'bob', ...(status === undefined ? {} : { status }) },
    ...(soft === undefined ? {} : { softCorroboration: soft }),
  })

  it('CE-11 true positive: a 403 member side is a real denial; operation / page denials are role witnesses', () => {
    assert.equal(isDenialWitness(witness(403)), true)
    assert.equal(isDenialWitness(witness(302)), true)
    assert.equal(isRoleDenialWitness({ kind: 'operation_denial' }), true)
    assert.equal(isRoleDenialWitness({ kind: 'page_denial' }), true)
  })

  it('CE-11 clean twin: a served (2xx) or errored (5xx) member side, a soft pair, a visibility 404 never order', () => {
    assert.equal(isDenialWitness(witness(200)), false)
    assert.equal(isDenialWitness(witness(503)), false)
    assert.equal(isDenialWitness(witness(403, [])), false)
    assert.equal(isRoleDenialWitness({ kind: 'visibility_not_found' }), false)
    const unlisted = { kind: 'future_kind' } as unknown as Parameters<typeof isRoleDenialWitness>[0]
    assert.equal(isRoleDenialWitness(unlisted), false)
  })
})

describe('CE-12 custody precedence: a refusal names the earliest gate, never a later one', () => {
  it('CE-12 clean twin: a vetoed DELETE reports the session veto, not the lease', () => {
    const out = evaluateAutoReplayCustody(
      custodyInput({
        method: 'DELETE',
        requestBody: undefined,
        sessionVeto: () => ({ kind: 'vetoed', reason: 'shared_principal_addressed' }),
      }),
    )
    assert.equal(out.kind === 'refused' && out.reason, 'own_session_veto')
  })

  it('CE-12 true positive: an admitted session custody hands the same PATCH to the lease, which admits it', () => {
    const out = evaluateAutoReplayCustody(custodyInput({ method: 'PATCH' }))
    assert.deepEqual(out, { kind: 'admitted', replay: 'nondestructive_write' })
  })
})
