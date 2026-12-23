/**
 * Floor concrete-vault ops, depth-0 browser bootstrap, matrix-first preamble (c90 M2-C + M5-A; rung 1, `$0`, < 5s):
 *   (a) the seam bridge's `rt.vault.listConcreteGets()` reads vault-attested concrete GETs straight off Plane-1
 *       `CapturedWireFrame.pathAndQuery` (replayable, in-scope origins only, de-duplicated);
 *   (b) the deterministic floor probes them as `concrete_vault_get` ops (`vault_concrete_ops_probed`), keyed by their
 *       template, never across origins, never re-probing a template the kernel already confirmed;
 *   (c) `runDepthZeroBrowserBootstrap` runs one landing visit per admitted persona through `rt.kernel.runExploreScript`
 *       (real prove host: no browser bound => `kovo.fetchPageBundles`), admitted by `gate.open()`, ends on an open
 *       origin circuit, and settles a `grant_seed` foreign hit ONLY through a 2-round `rt.kernel.runProofScript`;
 *   (d) the Script API preamble steers cross-persona reads to `kovo.diff`; the bash surface keeps the explore-hit replay.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type {
  ExploreScriptInput,
  ExploreScriptOutcome,
  KovoScanRuntime,
  ProofScriptInput,
  ProofScriptOutcome,
  RuntimeProveInput,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { RuntimeConcreteGet } from '../src/server/core/ports/runtime-concrete-get.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/index.ts'
import {
  CODING_SWARM_PROOF_API_PREAMBLE,
  EXCHANGE_ID_HEADER,
  runDepthZeroBrowserBootstrap,
  runSwarmDeterministicFloor,
  swarmFloorPersonasOf,
  type SwarmFloorLedger,
} from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { CODING_SWARM_TOOLS } from '../src/server/engine/coding-swarm/tool-surface.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
import { seedVisitArchiveOf } from '../src/server/engine/coding-swarm/depth-zero-seed.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'

const seedDirs: string[] = []
after(() => {
  for (const d of seedDirs) rmSync(d, { recursive: true, force: true })
})
/** The landing visits' archive on a real host-only scratch. */
const seedArchive = () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-seed-archive-'))
  seedDirs.push(dir)
  return seedVisitArchiveOf(new WorkerScratch(dir, undefined), () => {})
}

const ORIGIN = 'http://127.0.0.1:9'
const TARGET = `${ORIGIN}/`
const SEED = 'kovo_seed_7f3a9c2e41b84d06a5e1c3f29b7d8e40'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const ledger = (): SwarmFloorLedger => ({
  sends: 0,
  sends2xx: 0,
  sends403: 0,
  sendsByPersona: new Map(),
  ok2xxOps: new Set(),
  confirmedByOracle: {},
})

const PERSONAS = swarmFloorPersonasOf([
  { id: 'alice', authenticated: true, tenant: 't-a', role: 'member' },
  { id: 'bob', authenticated: true, tenant: 't-b', role: 'member' },
])

function counterSink() {
  const counters = new Map<string, number>()
  const recordCounter = (n: string, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d)
  return { counters, recordCounter }
}

describe('(a) seam bridge rt.vault.listConcreteGets', () => {
  function catalogSeam(catalog: WireTemplateCatalog | null): V9Option7ExecutionSeam {
    const dir = mkdtempSync(join(tmpdir(), 'c90-concrete-gets-'))
    dirs.push(dir)
    return {
      hostRuntime: liveHostRuntime,
      storage: {
        event: () => undefined,
        listEndpoints: () => [],
        run: (id: string) => ({ id, budgetUsd: 5, spentUsd: 0 }),
      },
      v9Transport: async () => ({ status: 200, exchangeId: 'ex-1', headers: {}, bodyText: '{}' }),
      allowedOrigins: [ORIGIN],
      hostRolePremises: [],
      principals: [],
      wireCatalog: catalog,
      routes: [],
      swarmRuntime: {
        persistSwarmLead: () => {},
        factLog: { size: 0 },
        personas: new Map(),
        hostBreaker: { check: () => ({ quarantined: false }) },
      },
      transcript: { directory: dir, sessionId: 'c90-concrete-gets' },
    } as unknown as V9Option7ExecutionSeam
  }

  it('lists replayable in-scope concrete GETs once each, never a mutation, a 4xx or another origin', async () => {
    const catalog = new WireTemplateCatalog()
    const capture = (origin: string, method: string, path: string, status = 200) =>
      catalog.record({
        origin,
        method,
        path,
        responseStatus: status,
        responseBody: '{"id":4711}',
        personaLabel: 'alice',
      })
    capture(ORIGIN, 'GET', '/api/invoices/4711')
    capture(ORIGIN, 'GET', '/api/invoices/4711') // de-duplicated
    capture(ORIGIN, 'GET', '/api/invoices/4712?expand=lines')
    capture(ORIGIN, 'POST', '/api/invoices/4711')
    capture(ORIGIN, 'GET', '/api/invoices/9', 404)
    capture('http://127.0.0.1:10', 'GET', '/api/invoices/1')
    const bridge = buildCodingSwarmRuntimeFromSeam(catalogSeam(catalog), { id: 'run-concrete' })
    const gets = bridge.runtime.vault.listConcreteGets()
    assert.deepEqual(
      gets.map(g => [g.method, g.origin, g.pathAndQuery]),
      [
        ['GET', ORIGIN, '/api/invoices/4711'],
        ['GET', ORIGIN, '/api/invoices/4712?expand=lines'],
      ],
    )
    assert.ok(
      gets.every(g => g.pathTemplate !== g.pathAndQuery),
      JSON.stringify(gets),
    )
    await bridge.close()
  })

  it('never lists a URL whose every capture was an act-and-redirect 3xx (a 2xx read of it admits it)', async () => {
    const catalog = new WireTemplateCatalog()
    const capture = (path: string, status: number, personaLabel: string) =>
      catalog.record({
        origin: ORIGIN,
        method: 'GET',
        path,
        responseStatus: status,
        responseBody: '',
        personaLabel,
      })
    // Token-bearing action GETs that act then redirect: replaying them as every persona could accept / approve /
    // sign in on another persona's behalf, so they are excluded whatever the path or query vocabulary.
    capture('/t/7f3a9c1e?next=/home', 302, 'alice')
    capture('/t/7f3a9c1e?next=/home', 303, 'bob')
    capture('/x/91/a?k=e5d1', 302, 'alice')
    // An anonymous auth bounce does not hide a URL another persona read as 2xx.
    capture('/api/invoices/4711', 302, 'anonymous')
    capture('/api/invoices/4711', 200, 'alice')
    const bridge = buildCodingSwarmRuntimeFromSeam(catalogSeam(catalog), { id: 'run-redirect' })
    assert.deepEqual(
      bridge.runtime.vault.listConcreteGets().map(g => g.pathAndQuery),
      ['/api/invoices/4711'],
    )
    assert.equal(bridge.snapshot().counters['vault.concrete_gets_redirect_only_excluded'], 2)
    await bridge.close()
  })

  it('a seam without a Plane-1 vault reports it and lists nothing (never guessed)', async () => {
    const bridge = buildCodingSwarmRuntimeFromSeam(catalogSeam(null), { id: 'run-unbound' })
    assert.deepEqual(bridge.runtime.vault.listConcreteGets(), [])
    assert.equal(bridge.snapshot().counters['vault.concrete_gets_unbound'], 1)
    await bridge.close()
  })
})

describe('(b) floor FloorCandidateOp: concrete_vault_get', () => {
  function floorRt(concrete: readonly RuntimeConcreteGet[], confirm: boolean) {
    const sent: string[] = []
    const proves: RuntimeProveInput[] = []
    const { counters, recordCounter } = counterSink()
    let seq = 0
    const rt = {
      hostRuntime: liveHostRuntime,
      broker: {
        async send(persona: string, req: { url: string }) {
          sent.push(`${persona} ${req.url}`)
          seq += 1
          return {
            status: 200,
            headers: { [EXCHANGE_ID_HEADER]: `x${seq}` },
            body: `{"owner":"${persona}","url":"${req.url}"}`,
          }
        },
      },
      kernel: {
        async prove(input: RuntimeProveInput) {
          proves.push(input)
          return confirm
            ? { confirmed: true, oracle: input.oracle, reasonCode: 'ok', receiptId: `rc-${seq}` }
            : { confirmed: false, oracle: input.oracle, reasonCode: 'oracle_disagreement' }
        },
      },
      vault: { listTemplates: () => [], listConcreteGets: () => concrete },
      surface: { read: () => null },
      telemetry: { recordCounter },
    } as unknown as KovoScanRuntime
    return { rt, sent, proves, counters }
  }

  const get = (
    pathAndQuery: string,
    pathTemplate: string,
    origin = ORIGIN,
  ): RuntimeConcreteGet => ({
    method: 'GET',
    origin,
    pathAndQuery,
    pathTemplate,
  })

  it('probes vault concrete GETs of the target origin under their template opId', async () => {
    const f = floorRt(
      [
        get('/api/invoices/4711', '/api/invoices/{id}'),
        get('/api/invoices/1', '/api/invoices/{id}', 'http://127.0.0.1:10'),
        get('/assets/app.js', '/assets/app.js'),
      ],
      false,
    )
    const r = await runSwarmDeterministicFloor({
      rt: f.rt,
      personas: PERSONAS,
      target: TARGET,
      ledger: ledger(),
      shouldStop: () => false,
      counterPrefix: 't',
    })
    assert.equal(r.opsProbed, 1)
    assert.equal(r.vaultConcreteOpsProbed, 1)
    assert.ok((f.counters.get('t.floor.vault_concrete_ops_probed') ?? 0) > 0)
    assert.deepEqual(f.sent, [
      `alice ${ORIGIN}/api/invoices/4711`,
      `bob ${ORIGIN}/api/invoices/4711`,
    ])
    assert.deepEqual(
      f.proves.map(p => p.opId),
      ['GET /api/invoices/{id}'],
    )
  })

  it('never re-probes another concrete URL of a template the kernel already confirmed', async () => {
    const f = floorRt(
      [
        get('/api/invoices/4711', '/api/invoices/{id}'),
        get('/api/invoices/4712', '/api/invoices/{id}'),
      ],
      true,
    )
    const r = await runSwarmDeterministicFloor({
      rt: f.rt,
      personas: PERSONAS,
      target: TARGET,
      ledger: ledger(),
      shouldStop: () => false,
      counterPrefix: 't',
    })
    assert.equal(r.confirmations.length, 1)
    assert.equal(f.counters.get('t.floor.op_already_confirmed_skipped'), 1)
  })
})

describe('(c) runDepthZeroBrowserBootstrap', () => {
  /** A real prove host (no browser bound) whose landing page leaks alice's planted seed to bob only. */
  function landingHost(leak: boolean) {
    return createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'c90-depth0-bootstrap',
      targetOrigin: ORIGIN,
      personas: attestedPersonas([
        {
          id: 'alice',
          tenant: 't-a',
          role: 'member',
          authenticated: true,
          routingHeaders: {},
          seedMarkers: [SEED],
        },
        { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      send: async persona => ({
        status: 200,
        headers: { 'content-type': 'text/html' } as Record<string, string>,
        body: `<html><body>hello ${persona}${leak && persona === 'bob' ? ` ${SEED}` : ''}</body></html>`,
      }),
    })
  }

  function bootstrapRt(
    explore: (input: ExploreScriptInput) => Promise<ExploreScriptOutcome>,
    settle: (input: ProofScriptInput) => Promise<ProofScriptOutcome>,
  ) {
    const explores: ExploreScriptInput[] = []
    const proofs: ProofScriptInput[] = []
    const { counters, recordCounter } = counterSink()
    const rt = {
      hostRuntime: liveHostRuntime,
      kernel: {
        runExploreScript: (i: ExploreScriptInput) => (explores.push(i), explore(i)),
        runProofScript: (i: ProofScriptInput) => (proofs.push(i), settle(i)),
      },
      telemetry: { recordCounter },
    } as unknown as KovoScanRuntime
    return { rt, explores, proofs, counters }
  }

  const rejected = async (i: ProofScriptInput): Promise<ProofScriptOutcome> => ({
    confirmed: false,
    oracle: i.oracle,
    round: 1,
    reasonCode: 'oracle_disagreement',
  })

  it('one real explore landing visit per persona (fetchPageBundles fallback); a grant_seed leak goes to the kernel', async () => {
    const host = landingHost(true)
    const b = bootstrapRt(
      i => host.runExploreScript(i),
      async i => ({
        confirmed: true,
        oracle: i.oracle,
        round: 2,
        pathTemplate: '/',
        receiptId: 'run:x1:x2',
      }),
    )
    const r = await runDepthZeroBrowserBootstrap({
      rt: b.rt,
      personas: PERSONAS,
      target: TARGET,
      gate: { open: () => true },
      archive: seedArchive(),
      counterPrefix: 't',
    })
    assert.equal(r.visits, 2)
    assert.ok((b.counters.get('t.floor.browser_bootstrap_visits') ?? 0) > 0)
    assert.deepEqual(
      b.explores.map(e => e.args?.persona),
      ['alice', 'bob'],
    )
    assert.equal(
      b.proofs.length,
      1,
      'only the foreign read is settled; alice reading her own seed never is',
    )
    const [proof] = b.proofs
    assert.equal(proof!.oracle, 'tenancy_canary')
    assert.equal(proof!.mode, 'read')
    assert.deepEqual(proof!.args, { actor: 'bob', owner: 'alice', path: '/' })
    assert.match(proof!.script, /kovo\.bind\(\{ victimSetup: [\s\S]*kovo\.diff\(\{ probe: /)
    assert.deepEqual(r.confirmations, [
      {
        opId: 'GET /',
        oracle: 'tenancy_canary',
        receiptId: 'run:x1:x2',
        personas: ['alice', 'bob'],
      },
    ])
    assert.deepEqual(r.completion, { kind: 'completed' })
  })

  it('clean twin: no leak => no settlement; a kernel rejection never scores', async () => {
    const clean = bootstrapRt(i => landingHost(false).runExploreScript(i), rejected)
    const r1 = await runDepthZeroBrowserBootstrap({
      rt: clean.rt,
      personas: PERSONAS,
      target: TARGET,
      gate: { open: () => true },
      archive: seedArchive(),
      counterPrefix: 't',
    })
    assert.equal(r1.visits, 2)
    assert.equal(clean.proofs.length, 0)
    const host = landingHost(true)
    const vuln = bootstrapRt(i => host.runExploreScript(i), rejected)
    const r2 = await runDepthZeroBrowserBootstrap({
      rt: vuln.rt,
      personas: PERSONAS,
      target: TARGET,
      gate: { open: () => true },
      archive: seedArchive(),
      counterPrefix: 't',
    })
    assert.equal(vuln.proofs.length, 1)
    assert.deepEqual(r2.confirmations, [])
    assert.equal(vuln.counters.get('t.floor.browser_bootstrap.grant_seed.oracle_disagreement'), 1)
  })

  it('a closed gate sends nothing; an open origin circuit ends the bootstrap after one visit', async () => {
    const closed = bootstrapRt(async () => assert.fail('never explores'), rejected)
    const r1 = await runDepthZeroBrowserBootstrap({
      rt: closed.rt,
      personas: PERSONAS,
      target: TARGET,
      gate: { open: () => false },
      archive: seedArchive(),
      counterPrefix: 't',
    })
    assert.equal(r1.visits, 0)
    assert.deepEqual(r1.completion, { kind: 'stopped', reason: 'operator_stop' })
    const tripped = bootstrapRt(
      async () => ({
        ok: false,
        exitCode: 1,
        consoleLines: [],
        notes: [],
        exchanges: [],
        browserExchanges: 0,
        autoSettle: NO_AUTO_SETTLE,
        error: {
          name: 'ProveHttpTransportError',
          message: 'BROKER_CIRCUIT_OPEN',
          errorClass: 'http_error',
          reasonCode: 'BROKER_CIRCUIT_OPEN',
        },
      }),
      rejected,
    )
    const r2 = await runDepthZeroBrowserBootstrap({
      rt: tripped.rt,
      personas: PERSONAS,
      target: TARGET,
      gate: { open: () => true },
      archive: seedArchive(),
      counterPrefix: 't',
    })
    assert.equal(tripped.explores.length, 1)
    assert.deepEqual(r2.completion, { kind: 'stopped', reason: 'circuit_open' })
  })
})

describe('(d) matrix-first Script API preamble + bash tool surface', () => {
  it('steers every proof to the ONE kovo.prove marker beside user.fetch (no kovo.diff lead)', () => {
    assert.match(CODING_SWARM_PROOF_API_PREAMBLE, /Live HTTP goes through user\.fetch\./)
    assert.match(
      CODING_SWARM_PROOF_API_PREAMBLE,
      /await kovo\.prove\(\{\s+setup: async \(\) => \{[\s\S]*?\n\s+probe: id =>/,
    )
    assert.doesNotMatch(CODING_SWARM_PROOF_API_PREAMBLE, /kovo\.diff\(/)
    assert.doesNotMatch(CODING_SWARM_PROOF_API_PREAMBLE, /kovo\.matrix/)
    const bash = CODING_SWARM_TOOLS.find(t => t.function.name === 'bash')!.function.description
    assert.doesNotMatch(bash, /kovo\.matrix|--cell\b/)
    assert.match(bash, /user\.loginAs\(target: KovoUser \| KovoLoginFlow\): Promise<KovoUser>/)
  })
})
