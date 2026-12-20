/**
 * Rung-1 (<5s, `$0`) pins for the RBAC premise query after the static guard-anchor verifier retired:
 *   - the host query still answers a `guard_anchor_listing` from whatever mounted `ProveGuardAnchorPort` it is handed
 *     (typed stub), and fails closed without one;
 *   - the CLI no longer offers the argument-less `kovo-run --premise` listing nor `--guard-anchor`: both are usage
 *     errors, while the single-operation `--premise '<METHOD> <path>' --as <persona>` form is unchanged;
 *   - a real worker session over the hosted white-box runtime on 127.0.0.1 answers the operation query with the
 *     retired (`unavailable`) guard port, refuses the bare `--premise`, and sends 0 requests.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import type {
  RbacGuardAnchorListing,
  RbacPremiseQueryResult,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { premiseQueryOf } from '../src/server/engine/coding-swarm/kovo-run-premise.ts'
import {
  isZeroEgressKovoRun,
  parseKovoRunArgv,
  type KovoRunArgs,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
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
import { queryRbacPremise } from '../src/server/verify/coding-prove/prove-rbac-premise-query.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const ROUTES = 'src/routes/admin.ts'
const ROUTE_LINES = [
  `import { Router } from 'express'`,
  `export const router = Router()`,
  `function requireAdmin(req, res, next) {`,
  `  if (req.user.role !== 'admin') return res.status(403).json({ error: 'forbidden' })`,
  `  next()`,
  `}`,
  ...['listUsers', 'deleteUser', 'updateSettings', 'createReport'].map(
    n => `export async function ${n}(req, res) { res.json({ ok: true }) }`,
  ),
  `export async function archiveTeam(req, res) {`,
  `  if (req.user.role !== 'admin') return res.status(403).json({ error: 'forbidden' })`,
  `  res.json({ ok: true })`,
  `}`,
  `router.get('/api/admin/users', requireAdmin, listUsers)`,
  `router.delete('/api/admin/users/:id', requireAdmin, deleteUser)`,
  `router.post('/api/admin/settings', updateSettings)`,
  `router.post('/api/reports', createReport)`,
]
/** `archiveTeam` is spec-dispatched only (no route registration); `POST /api/reports` is a schema-only premise. */
const SPEC = [
  'openapi: 3.0.0',
  'paths:',
  '  /api/teams/{teamId}/archive:',
  '    post:',
  '      operationId: archiveTeam',
  '  /api/reports:',
  '    post:',
  '      operationId: createReport',
  '      x-roles: [admin]',
  '',
].join('\n')

const lineOf = (text: string): number => ROUTE_LINES.indexOf(text) + 1
const LIST_USERS_GUARD = `${ROUTES}:${lineOf(`router.get('/api/admin/users', requireAdmin, listUsers)`)}`
const DELETE_USER_GUARD = `${ROUTES}:${lineOf(`router.delete('/api/admin/users/:id', requireAdmin, deleteUser)`)}`
const EXPECTED: readonly RbacGuardAnchorListing[] = [
  { operationKey: 'DELETE /api/admin/users/:id', requiredRole: 'admin', anchor: DELETE_USER_GUARD },
  { operationKey: 'GET /api/admin/users', requiredRole: 'admin', anchor: LIST_USERS_GUARD },
  // The unguarded settings write binds its same-file attested sibling's verified guard.
  { operationKey: 'POST /api/admin/settings', requiredRole: 'admin', anchor: LIST_USERS_GUARD },
]

function fixtureRepo(disposers: (() => void)[]): string {
  const root = mkdtempSync(join(tmpdir(), 'cam-guard-anchor-listing-'))
  disposers.push(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries({
    [ROUTES]: ROUTE_LINES.join('\n'),
    'openapi.yaml': SPEC,
  })) {
    mkdirSync(join(root, dirname(rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

const disposers: (() => void)[] = []
after(() => {
  for (const d of disposers.reverse()) d()
})

/** A mounted guard port whose `list` answers the listing (the host query reads nothing else of it). */
const LISTING_PORT: ProveGuardAnchorPort = {
  kind: 'mounted',
  verify: () => ({ verified: false, reason: 'test_unused' }),
  resolve: () => ({ kind: 'unresolved', reason: 'test_unused' }),
  list: () => EXPECTED,
}

describe('host listing query + the retired argument-less --premise CLI', () => {
  const deps = (guardAnchors: ProveGuardAnchorPort, counters: Map<string, number>) => ({
    personas: [],
    personaInfoOf: (id: string) => ({ id, tenant: null, role: null }),
    credentialFingerprintOf: () => null,
    roleWitnesses: { kind: 'unavailable', reason: 'test_no_ledger' } as const,
    guardAnchors,
    onCounter: (n: string, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
    factLogSeqOf: () => null,
  })
  const scope = { targetOrigin: 'http://127.0.0.1:9', allowedOrigins: new Set<string>() }

  it('answers the listing from the mounted port; fails closed without a mounted repo', () => {
    const counters = new Map<string, number>()
    const res = queryRbacPremise(deps(LISTING_PORT, counters), scope, {
      kind: 'guard_anchor_listing',
    })
    assert.deepEqual(res, { ok: true, kind: 'guard_anchor_listing', anchors: EXPECTED })
    assert.equal(counters.get('coding_prove.premise_query.guard_anchor_listed'), EXPECTED.length)
    const none = queryRbacPremise(
      deps({ kind: 'unavailable', reason: 'no_source_repo' }, new Map()),
      scope,
      { kind: 'guard_anchor_listing' },
    )
    assert.equal(none.ok, false)
    assert.equal(!none.ok && none.error, 'guard_anchors_unavailable')
  })

  it('argument-less --premise and --guard-anchor are usage errors; the operation form is unchanged', () => {
    const parsed = (argv: readonly string[]) => {
      const a = parseKovoRunArgv(argv)
      assert.equal(typeof a, 'object', String(a))
      const args = a as KovoRunArgs
      assert.ok(args.premise !== undefined)
      return { ...args, premise: args.premise }
    }
    assert.match(String(parseKovoRunArgv(['--premise'])), /--premise needs a value/)
    assert.equal(typeof parseKovoRunArgv(['--premise', '--json']), 'string')
    assert.equal(typeof parseKovoRunArgv(['--premise=']), 'string')
    assert.equal(isZeroEgressKovoRun(['--premise']), false)
    assert.match(
      String(
        parseKovoRunArgv(['--premise', 'DELETE /a', '--as', 'm', '--guard-anchor', 'src/a.ts:3']),
      ),
      /unknown flag '--guard-anchor'/,
    )
    assert.deepEqual(
      premiseQueryOf(parsed(['--premise', 'DELETE /api/users/1', '--as', 'member']), undefined),
      {
        kind: 'operation',
        method: 'DELETE',
        target: '/api/users/1',
        persona: 'member',
        guardAnchor: null,
      },
    )
    const scripted = premiseQueryOf(parsed(['--premise', 'DELETE /a', '--as', 'm']), 'return 1')
    assert.ok('usage' in scripted && scripted.usage.includes('takes no script'))
  })
})

describe('worker loopback: --premise over the real white-box runtime (retired guard port) sends 0 requests', () => {
  let sends = 0
  let close: () => Promise<void> = async () => undefined
  let target = ''
  before(async () => {
    const server = createServer((req, res) => {
      sends += 1
      req.resume()
      req.on('end', () => {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end('{}')
      })
    })
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    target = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    close = () =>
      new Promise<void>(r => {
        server.closeAllConnections()
        server.close(() => r())
      })
  })
  after(() => close())

  it('an audit worker refuses the bare --premise and answers the operation query, both zero-send', async () => {
    const rt = await createSeamScanRuntime({
      target,
      repoDir: fixtureRepo(disposers),
      personas: {
        alice: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer alice-1' } },
      },
    })
    const calls = [
      { command: 'kovo-run --premise' },
      { command: `kovo-run --premise 'POST /api/admin/settings' --as alice` },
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
    const scratch = mkdtempSync(join(tmpdir(), 'kovo-premise-listing-'))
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
      const [listing, single] = seen[1]!
        .slice(-2)
        .map(m => (JSON.parse(m) as { content: string }).content)
      const answer = (text: string): RbacPremiseQueryResult => {
        assert.ok(text.startsWith('exit=0\n'), text)
        return JSON.parse(text.slice(text.indexOf('\n') + 1)) as RbacPremiseQueryResult
      }
      assert.ok(!listing!.startsWith('exit=0\n'), listing)
      assert.ok(listing!.includes('--premise needs a value'), listing)
      const one = answer(single!)
      assert.ok(one.ok && one.kind === 'operation', JSON.stringify(one))
      assert.deepEqual(one.autoGuard, {
        status: 'unavailable',
        reason: 'static_guard_verifier_retired',
      })
      assert.equal(sends, 0, 'neither premise query sent a request')
      assert.equal(rt.counters()['kernel.prove_calls'] ?? 0, 0)
    } finally {
      await rt.dispose()
      rmSync(scratch, { recursive: true, force: true })
    }
  })
})
