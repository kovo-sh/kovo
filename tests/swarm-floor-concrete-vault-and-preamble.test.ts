/**
 * Vault concrete GETs and the Script API preamble (rung 1, `$0`, < 5s):
 *   (a) the seam bridge's `rt.vault.listConcreteGets()` reads vault-attested concrete GETs straight off Plane-1
 *       `CapturedWireFrame.pathAndQuery` (replayable, in-scope origins only, de-duplicated);
 *   (b) the Script API preamble steers every proof to `kovo.prove`; the bash surface keeps the explore-hit replay.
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
import { CODING_SWARM_PROOF_API_PREAMBLE } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { CODING_SWARM_TOOLS } from '../src/server/engine/coding-swarm/tool-surface.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'

const ORIGIN = 'http://127.0.0.1:9'
const TARGET = `${ORIGIN}/`
const SEED = 'kovo_seed_7f3a9c2e41b84d06a5e1c3f29b7d8e40'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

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

describe('(b) matrix-first Script API preamble + bash tool surface', () => {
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
