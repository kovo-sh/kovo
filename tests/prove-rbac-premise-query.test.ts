/**
 * Rung-1 (<5s, `$0`) pins for the zero-send `kovo-run --premise '<METHOD> <path>' --as <persona>` RBAC premise query:
 *   - parity: on the same settlement inputs the query reports exactly what `settleProveIntraTenantRbac` resolves
 *     (live-ledger denial witness count + resolver miss, named / auto guard anchor) and names the
 *     source the settlement binds first;
 *   - zero egress: no fetch, no `memberAlive` send, no anon control, no kernel evaluation;
 *   - CLI: grammar, fail-closed usage errors (missing `--as`, malformed operation, a script, `--prove` mix), the
 *     audit-worker zero-egress admission, and a real worker session over the hosted runtime on 127.0.0.1 that sends 0.
 */
import assert from 'node:assert/strict'
import { markerMintForTest } from './helpers/rbac-marker-mint.ts'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, before, describe, it, type TestContext } from 'node:test'
import type {
  RbacPremiseOperationQuery,
  RbacPremiseQueryResult,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { camGuardAnchorPortOf } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import { premiseQueryOf } from '../src/server/engine/coding-swarm/kovo-run-premise.ts'
import {
  isZeroEgressKovoRun,
  parseKovoRunArgv,
  renderKovoRunUsage,
  type KovoRunArgs,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type {
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { ProveGuardAnchorPort } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { ProveRoleWitnessPort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { queryRbacPremise } from '../src/server/verify/coding-prove/prove-rbac-premise-query.ts'
import {
  settleProveIntraTenantRbac,
  type ProveRbacSettlementDeps,
} from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RolePremiseGapFacts } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  preRoundFactLogTestSeq,
  sequentialRoundHostOrder,
} from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const ORIGIN = 'http://127.0.0.1:9'
const MARK = 'kovo_rb_5e2a9c7f1d3b4a6c8e0f2d4b6a8c0e1f'
const SETTINGS = '/api/admin/settings'
const ENTITY = '/api/projects/prj-owner-77'
const STALE = { anchor: 'src/routes/admin.ts:1', scope: 'target' } as const
const personas = [
  { id: 'owner', tenant: 'tenant-a', role: 'admin' },
  { id: 'member', tenant: 'tenant-a', role: 'member' },
]
const SCOPE = { targetOrigin: ORIGIN, allowedOrigins: new Set([ORIGIN]) }

/** `true` = `updateSettings` sits beside same-file `requireAdmin` siblings; `false` = no guard anywhere. */
function adminRepo(t: TestContext, guarded: boolean): string {
  const root = mkdtempSync(join(tmpdir(), 'rbac-premise-query-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const rel = 'src/routes/admin.ts'
  const guard = guarded ? 'requireAdmin, ' : ''
  mkdirSync(join(root, dirname(rel)), { recursive: true })
  writeFileSync(
    join(root, rel),
    [
      `import { Router } from 'express'`,
      `export const router = Router()`,
      `function requireAdmin(req, res, next) {`,
      `  if (req.user.role !== 'admin') return res.status(403).json({ error: 'forbidden' })`,
      `  next()`,
      `}`,
      ...['listUsers', 'deleteUser', 'updateSettings'].map(
        n => `export async function ${n}(req, res) { res.json({ ok: true }) }`,
      ),
      `router.get('/api/admin/users', ${guard}listUsers)`,
      `router.delete('/api/admin/users/:id', ${guard}deleteUser)`,
      `router.post('${SETTINGS}', updateSettings)`,
    ].join('\n'),
  )
  return root
}

function ex(
  exchangeId: string,
  seq: number,
  who: string,
  method: string,
  path: string,
  status: number,
  json: unknown,
  extra: { roleTag?: string; body?: unknown } = {},
): RecordedProveExchange {
  const anon = who === 'anonymous'
  const body = extra.body === undefined ? undefined : JSON.stringify(extra.body)
  return {
    exchangeId,
    seq,
    origin: ORIGIN,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: body,
    requestHeaders: { accept: 'application/json' },
    requestBody: body,
    requestJson: extra.body,
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(json),
    responseJson: json,
    actorPersona: who,
    actorTenant: anon ? null : 'tenant-a',
    actorRole: anon ? null : (personas.find(p => p.id === who)?.role ?? null),
    credentialFingerprint: anon ? null : `fp-${who}`,
    usedHandles: [],
    ...(extra.roleTag ? { roleTag: extra.roleTag } : {}),
  }
}

/** Admin control write, before read, member probe write carrying the marker, anon control, after read. */
function round(path: string): RecordedProveExchange[] {
  const write = (id: string, seq: number, who: string, status: number, v: string, tag?: string) =>
    ex(id, seq, who, 'POST', path, status, status === 200 ? { motd: v } : { error: 'no' }, {
      body: { motd: v },
      ...(tag ? { roleTag: tag } : {}),
    })
  // WRU-K4c: a substantive admin read the member is forbidden is the wire owner > member order (no role ladder).
  const users = [{ id: 'u-1001', email: 'admin@example.test' }]
  return [
    ex('sib-own', 1, 'owner', 'GET', '/api/admin/users', 200, users),
    ex('sib-mem', 2, 'member', 'GET', '/api/admin/users', 403, { error: 'forbidden' }),
    write('priv', 3, 'owner', 200, 'owner-set', 'privilegedControl'),
    ex('before', 4, 'owner', 'GET', path, 200, { motd: 'owner-set' }, { roleTag: 'beforeRead' }),
    write('probe', 5, 'member', 200, MARK, 'probe'),
    write('anon', 6, 'anonymous', 401, 'anon'),
    ex('after', 7, 'owner', 'GET', path, 200, { motd: MARK }, { roleTag: 'afterRead' }),
  ]
}

/** The live ledger of the cascade suite: owner 200 / member 403 on the entity, plus a member liveness read. */
function entityLedger(): ProveRoleWitnessPort {
  const ledger = new LiveRoleDenialLedger({
    custodyOf: k => (k === 'member' ? ['member@example.test'] : ['owner@example.test']),
  })
  const live = (id: string, who: string, o: { status?: number; path?: string; body?: unknown }) =>
    ledger.recordExchange({
      dispatchedAfter: ledger.dispatchOrder(),
      exchangeId: id,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: o.path ?? ENTITY,
      status: o.status ?? 200,
      credKey: who,
      tenant: 'tenant-a',
      requestHeaders: { accept: 'application/json' },
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(o.body ?? { id: 'prj-owner-77', name: 'roadmap' }),
      attestedAuthHeaders: ['cookie'],
      sessionGeneration: `gen-${who}`,
    })
  live('w-own', 'owner', {})
  live('w-mem', 'member', { status: 403, body: { error: 'forbidden' } })
  live('w-alive', 'member', {
    path: '/api/me',
    body: { id: 'usr-member-3', email: 'member@example.test' },
  })
  return createRoleWitnessPort(ledger)
}

/** One settlement deps object shared by the settlement and the query, with every egress seam spied. */
function harness(guardAnchors: ProveGuardAnchorPort, roleWitnesses: ProveRoleWitnessPort) {
  const spies = { aliveSends: 0, anonControls: 0, kernelEvals: 0 }
  const counters = new Map<string, number>()
  let exchanges: RecordedProveExchange[] = []
  const deps: ProveRbacSettlementDeps = {
    kernel: createProveHostKernel(),
    personas,
    personaInfoOf: p => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
    credentialFingerprintOf: p => `fp-${p}`,
    roleWitnesses,
    ensureAnonControl: async () => void (spies.anonControls += 1),
    guardAnchors,
    scriptGuardAnchor: null,
    kernelSnapshots: {
      kind: 'bound',
      onRbacKernel: () => void (spies.kernelEvals += 1),
      onTenancyCanaryEvaluated: () => undefined,
      onNonAuthzEvaluated: () => undefined,
      onHeaderContractEvaluated: () => undefined,
      onCausalProofEvaluated: () => undefined,
      onScenarioOracleEvaluated: () => undefined,
    },
    onCounter: n => void counters.set(n, (counters.get(n) ?? 0) + 1),
    hostOrder: sequentialRoundHostOrder(() => exchanges),
    factLogSeqOf: preRoundFactLogTestSeq(() => exchanges),
    memberAlive: {
      kind: 'bound',
      budgetMs: () => 1_000,
      send: async () => {
        spies.aliveSends += 1
        throw new Error('memberAlive must never send from a premise query')
      },
    },
    smallDomainK6: NO_SMALL_DOMAIN_K6,
    wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
    originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
  }
  const settle = (path: string, guardAnchor: typeof STALE | null = null) => {
    exchanges = round(path)
    return settleProveIntraTenantRbac(
      deps,
      exchanges,
      { oracle: 'intra_tenant_rbac', script: '', ...(guardAnchor ? { guardAnchor } : {}) },
      undefined,
      markerMintForTest(MARK),
    )
  }
  const query = (q: Partial<RbacPremiseOperationQuery> & { target: string }) => {
    const before = { ...spies }
    const res = queryRbacPremise(deps, SCOPE, {
      kind: 'operation',
      method: 'POST',
      persona: 'member',
      guardAnchor: null,
      ...q,
    })
    assert.deepEqual(spies, before, 'the query touched no egress / kernel seam')
    return res
  }
  return { deps, spies, counters, settle, query }
}

type OperationAnswer = Extract<RbacPremiseQueryResult, { ok: true; kind: 'operation' }>
const answered = (r: RbacPremiseQueryResult): OperationAnswer => {
  assert.ok(r.ok && r.kind === 'operation', JSON.stringify(r))
  return r
}

describe('premise query parity with settleProveIntraTenantRbac', () => {
  it('guarded siblings: the auto guard resolves, the settlement binds it and confirms', async t => {
    const h = harness(
      camGuardAnchorPortOf(adminRepo(t, true), () => undefined),
      {
        kind: 'unavailable',
        reason: 'test_no_ledger',
      },
    )
    const q = answered(h.query({ target: SETTINGS }))
    assert.equal(q.autoGuard.status, 'resolved')
    assert.equal(q.binds, 'auto_guard')
    assert.equal(q.roleLedger, 'unavailable')
    assert.equal(h.counters.get('coding_prove.premise_query.guard_anchor.auto_resolved'), 1)
    assert.equal(h.counters.get('coding_prove.guard_anchor.auto_resolved'), undefined)
    const out = await h.settle(SETTINGS)
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
  })

  it('no guard anywhere: the query names the same gap facts the missing-premise rejection carries', async t => {
    const h = harness(
      camGuardAnchorPortOf(adminRepo(t, false), () => undefined),
      {
        kind: 'unavailable',
        reason: 'test_no_ledger',
      },
    )
    const q = answered(h.query({ target: SETTINGS, guardAnchor: STALE }))
    const out = await h.settle(SETTINGS, STALE)
    assert.equal(out.reasonCode, 'missing_role_restriction_premise')
    const gap = out.facts as RolePremiseGapFacts
    assert.equal(q.binds, null)
    assert.equal(q.denialWitnessCount, gap.denialWitnessCount)
    assert.equal(q.unresolved, gap.unresolved)
    assert.deepEqual(q.autoGuard, { status: 'unresolved', reason: gap.autoGuardUnresolved })
    assert.deepEqual(q.namedAnchor, { status: 'unresolved', reason: out.failedStage })
  })

  it('live ledger: the denial witness resolves on the synthetic probe (no memberAlive read)', async () => {
    const h = harness({ kind: 'unavailable', reason: 'test_no_repo' }, entityLedger())
    const path = `${ENTITY}/settings`
    const q = answered(h.query({ target: path }))
    assert.equal(q.roleLedger, 'bound')
    assert.equal(q.binds, 'live_witness', JSON.stringify(q))
    assert.equal(q.unresolved, null)
    assert.ok(q.denialWitnessCount >= 1)
    assert.deepEqual(q.autoGuard, { status: 'unavailable', reason: 'test_no_repo' })
    const out = await h.settle(path)
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
    assert.equal(
      (out.receipt?.evidence as { premiseKind?: string }).premiseKind,
      'dynamic_sibling_denial',
    )
  })

  it('a persona the ledger never denied: the resolver miss is reported, never a liveness read', () => {
    const h = harness({ kind: 'unavailable', reason: 'test_no_repo' }, entityLedger())
    const q = answered(h.query({ target: `${ENTITY}/settings`, persona: 'owner' }))
    assert.equal(q.binds, null)
    assert.equal(typeof q.unresolved, 'string')
    assert.equal(h.spies.aliveSends, 0)
  })

  it('fails closed on an unknown persona, an out-of-scope origin and a non-http target', () => {
    const h = harness({ kind: 'unavailable', reason: 'test_no_repo' }, entityLedger())
    const err = (q: Partial<RbacPremiseOperationQuery> & { target: string }) => {
      const r = h.query(q)
      assert.equal(r.ok, false)
      return r.ok ? '' : r.error
    }
    assert.equal(err({ target: SETTINGS, persona: 'mallory' }), 'unknown_persona')
    assert.equal(err({ target: 'http://127.0.0.2:9/x' }), 'target_out_of_scope')
    assert.equal(err({ target: 'ftp://127.0.0.1:9/x' }), 'invalid_target')
    assert.equal(err({ target: 'api/x' }), 'invalid_target')
    assert.equal(err({ target: `${SETTINGS}?id=1&id=2` }), 'invalid_target')
    assert.equal(
      answered(h.query({ target: `${ORIGIN}${SETTINGS}?a=1` })).probe.path,
      `${SETTINGS}?a=1`,
    )
  })
})

describe('kovo-run --premise grammar', () => {
  const parse = (argv: readonly string[]) => parseKovoRunArgv(argv)
  const premiseArgs = (argv: readonly string[]) => {
    const a = parse(argv)
    assert.equal(typeof a, 'object', String(a))
    const args = a as KovoRunArgs
    assert.ok(args.premise !== undefined)
    return { ...args, premise: args.premise }
  }

  it('parses to the typed host query; zero-egress for audit workers; listed in usage', () => {
    const argv = ['--premise', 'DELETE /api/users/1', '--as', 'member']
    assert.deepEqual(premiseQueryOf(premiseArgs(argv), undefined), {
      kind: 'operation',
      method: 'DELETE',
      target: '/api/users/1',
      persona: 'member',
      guardAnchor: null,
    })
    const anchored = premiseQueryOf(
      premiseArgs([...argv, '--guard-anchor', 'src/a.ts:3', '--guard-scope', 'sibling']),
      undefined,
    )
    assert.deepEqual((anchored as RbacPremiseOperationQuery).guardAnchor, {
      anchor: 'src/a.ts:3',
      scope: 'sibling',
    })
    assert.equal(isZeroEgressKovoRun(argv), true)
    assert.equal(isZeroEgressKovoRun(['--args', '{}']), false)
    assert.ok(renderKovoRunUsage().includes(`--premise '<METHOD> <path>' --as <persona>`))
  })

  it('fails closed: missing --as, malformed operation, a script, and mixing with --prove / explore flags', () => {
    const usage = (argv: readonly string[], script?: string) => {
      const q = premiseQueryOf(premiseArgs(argv), script)
      assert.ok('usage' in q, JSON.stringify(q))
      return q.usage
    }
    assert.match(usage(['--premise', 'DELETE /api/users/1']), /--premise needs --as <persona>/)
    assert.match(usage(['--premise', '/api/users/1', '--as', 'member']), /'<METHOD> <path>'/)
    assert.match(usage(['--premise', 'DE-LETE /x', '--as', 'member']), /'<METHOD> <path>'/)
    assert.match(usage(['--premise', 'GET /x', '--as', 'm'], 'return 1'), /takes no script/)
    assert.match(
      String(parse(['--prove', 'bola', '--premise', 'GET /x'])),
      /never combines with --prove/,
    )
    assert.match(
      String(parse(['--premise', 'GET /x', '--as', 'm', '--dry-run'])),
      /not valid with --premise/,
    )
    assert.match(String(parse(['--as', 'member'])), /only valid with --premise/)
  })
})

describe('worker loopback: --premise over the real hosted runtime sends 0 requests', () => {
  let sends = 0
  let close: () => Promise<void> = async () => undefined
  let target = ''
  before(async () => {
    const srv = createServer((req, res) => {
      sends += 1
      req.resume()
      req.on('end', () => {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end('{}')
      })
    })
    await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
    target = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
    close = () =>
      new Promise<void>(r => {
        srv.closeAllConnections()
        srv.close(() => r())
      })
  })
  after(() => close())

  it('an audit worker runs the query (zero-egress admission) and reads the JSON answer', async () => {
    const rt = await createSeamScanRuntime({
      target,
      personas: {
        alice: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer alice-1' } },
      },
    })
    const calls = [
      { command: `kovo-run --premise 'DELETE /api/users/1' --as alice` },
      { command: `kovo-run --premise 'DELETE /api/users/1'` },
    ].map((args, i) => ({
      id: `c${i}`,
      type: 'function' as const,
      function: { name: 'bash', arguments: JSON.stringify(args) },
    }))
    const seen: string[][] = []
    const llm: SwarmLlmPort = {
      model: 'mock',
      contextWindow: 200_000,
      calls: () => seen.length,
      spendUsd: () => 0,
      async complete(req): Promise<SwarmLlmResponse> {
        seen.push(req.messages.map(m => JSON.stringify(m)))
        const first = seen.length === 1
        return {
          text: first ? 'query' : 'done',
          toolCalls: first ? calls : [],
          finishReason: first ? 'tool_calls' : 'stop',
          usage: { inputTokens: 10, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 },
          model: 'mock',
        }
      },
    }
    const scratch = mkdtempSync(join(tmpdir(), 'kovo-premise-query-'))
    try {
      await runMinimalCodingWorker({
        role: { kind: 'child', mode: 'audit', brief: '' } as const,
        rt,
        llm,
        board: new SwarmBoard(() => {}),
        ledger: createSwarmRunLedger(),
        workerId: 'w1',
        area: 'repo:svc',
        target,
        sessionId: 's-w1',
        scratchDir: join(scratch, 'w1'),
        signal: new AbortController().signal,
        admitTurn: () => true,
        contextWindow: 32_000,
        toolOutputMaxBytes: 16_384,
      })
      const [ok, missingAs] = seen[1]!
        .slice(-2)
        .map(m => (JSON.parse(m) as { content: string }).content)
      assert.match(ok!, /^exit=0\n/)
      const res = answered(JSON.parse(ok!.slice(ok!.indexOf('\n') + 1)) as RbacPremiseQueryResult)
      assert.equal(res.probe.method, 'DELETE')
      assert.equal(res.probe.tenant, 't1')
      assert.equal(res.binds, null)
      assert.match(missingAs!, /^exit=2\n.*--premise needs --as <persona>/)
      assert.equal(sends, 0, 'the premise query sent no request')
      assert.equal(rt.counters()['kernel.prove_calls'] ?? 0, 0)
    } finally {
      await rt.dispose()
      rmSync(scratch, { recursive: true, force: true })
    }
  })
})
