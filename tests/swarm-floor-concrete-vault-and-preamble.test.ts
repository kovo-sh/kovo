/**
 * Vault concrete GETs and the Script API preamble (rung 1, `$0`, < 5s):
 *   (a) the seam bridge's `rt.vault.listConcreteGets()` reads vault-attested concrete GETs straight off Plane-1
 *       `CapturedWireFrame.pathAndQuery` (replayable, in-scope origins only, de-duplicated);
 *   (b) the Script API preamble steers every proof to the `kovo.probe` blocks; the bash surface keeps the explore-hit replay.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/index.ts'
import { CODING_SWARM_PROOF_API_PREAMBLE } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { CODING_SWARM_TOOLS } from '../src/server/engine/coding-swarm/tool-surface.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import { realScanSeam } from './helpers/real-scan-seam.ts'

const ORIGIN = 'http://127.0.0.1:9'

describe('(a) seam bridge rt.vault.listConcreteGets', () => {
  /** The live seam of a run that captured the traffic of `catalog`. */
  function catalogSeam(t: TestContext, catalog: WireTemplateCatalog | null) {
    const { seam, run } = realScanSeam(t, { origins: [ORIGIN] })
    return { seam: { ...seam, wireCatalog: catalog }, run }
  }

  it('lists replayable in-scope concrete GETs once each, never a mutation, a 4xx or another origin', async t => {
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
    const { seam, run } = catalogSeam(t, catalog)
    const bridge = buildCodingSwarmRuntimeFromSeam(seam, run)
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

  it('never lists a URL whose every capture was an act-and-redirect 3xx (a 2xx read of it admits it)', async t => {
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
    const { seam, run } = catalogSeam(t, catalog)
    const bridge = buildCodingSwarmRuntimeFromSeam(seam, run)
    assert.deepEqual(
      bridge.runtime.vault.listConcreteGets().map(g => g.pathAndQuery),
      ['/api/invoices/4711'],
    )
    assert.equal(bridge.snapshot().counters['vault.concrete_gets_redirect_only_excluded'], 2)
    await bridge.close()
  })

  it('a seam without a Plane-1 vault reports it and lists nothing (never guessed)', async t => {
    const { seam, run } = catalogSeam(t, null)
    const bridge = buildCodingSwarmRuntimeFromSeam(seam, run)
    assert.deepEqual(bridge.runtime.vault.listConcreteGets(), [])
    assert.equal(bridge.snapshot().counters['vault.concrete_gets_unbound'], 1)
    await bridge.close()
  })
})

describe('(b) matrix-first Script API preamble + bash tool surface', () => {
  it('steers every proof to the ONE kovo.probe marker beside user.fetch (no kovo.diff lead)', () => {
    assert.match(CODING_SWARM_PROOF_API_PREAMBLE, /Live HTTP goes through user\.fetch\./)
    assert.match(
      CODING_SWARM_PROOF_API_PREAMBLE,
      /await kovo\.setup\(async \(\) =>\n[^\n]+\n\s+await kovo\.probe\(made =>/,
    )
    assert.doesNotMatch(CODING_SWARM_PROOF_API_PREAMBLE, /kovo\.diff\(/)
    assert.doesNotMatch(CODING_SWARM_PROOF_API_PREAMBLE, /kovo\.matrix/)
    const bash = CODING_SWARM_TOOLS.find(t => t.function.name === 'bash')!.function.description
    assert.doesNotMatch(bash, /kovo\.matrix|--cell\b/)
    assert.match(bash, /user\.loginAs\(target: KovoUser \| KovoLoginFlow\): Promise<KovoUser>/)
  })
})
