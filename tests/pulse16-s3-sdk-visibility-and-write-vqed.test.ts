/**
 * PULSE16 S3: SDK recipe visibility, persona custody-lane tags, self-correcting option refusals and the live write
 * foothold on the raw Root idle surface.
 *
 *   - The session preamble and `kovo-run --help` both name `kovo.chain`; the retired slot primitives are in neither.
 *   - Roster labels tag `[explore-only]` (a dedicated recon seat) and `[prove-only]` (outside the explore lane
 *     `sharedReconExplorePersonasOf`: an elevated `shared_any` account is untagged, a reserved seat stays prove-only).
 *   - `primitiveOptions` (every `kovo.diff` / `kovo.prove` options object) lists the sorted allowed
 *     keys beside the unknown one.
 *   - A single-stratum `2xx` `POST` / `PUT` / `PATCH` / `DELETE` on an id-bearing op is an `unprovedLive2xxOps` row on
 *     the Root idle surface; a non-`2xx` write, an id-free write and a single-stratum read are not.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, it } from 'node:test'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { renderKovoRunHelp } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import type { RouteCoverageFacts } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  rootIdleSurfaceOf,
  UnprobedWriteRouteDeltas,
} from '../src/server/engine/coding-swarm/root-idle-surface.ts'
import type { SwarmFloorPersona } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import {
  CODING_SWARM_PROOF_API_PREAMBLE,
  KOVO_SDK_RECIPE_LINES,
} from '../src/server/engine/coding-swarm/swarm-proof-api-preamble.ts'
import {
  personaPromptLabel,
  personaPromptLabels,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import {
  SwarmRouteLedger,
  type LedgerPersona,
} from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import { primitiveOptions } from '../src/server/verify/coding-prove/prove-exchange-scope.ts'

describe('SDK recipes: preamble and kovo-run --help', () => {
  it('the session preamble names every recipe primitive in one compact line', () => {
    const line = CODING_SWARM_PROOF_API_PREAMBLE.split('\n').findIndex(l =>
      l.startsWith('- Recipes:'),
    )
    assert.ok(line >= 0, 'a Recipes bullet')
    const recipe = CODING_SWARM_PROOF_API_PREAMBLE.split('\n')
      .slice(line, line + 2)
      .join('\n')
    for (const call of ['kovo.chain()', 'kovo.hop(', 'kovo.bindFromHop('])
      assert.ok(recipe.includes(call), call)
  })

  it('kovo-run --help prints one usage line per recipe primitive', () => {
    const help = renderKovoRunHelp().split('\n')
    assert.ok(help.some(l => l.includes('kovo.chain()')))
    assert.doesNotMatch(help.join('\n'), /solveBaseline|proveSlot/)
    for (const recipe of KOVO_SDK_RECIPE_LINES) assert.ok(help.includes(recipe))
  })
})

describe('persona roster lane tags', () => {
  const persona = (id: string, p: Partial<SwarmFloorPersona> = {}): SwarmFloorPersona => ({
    id,
    authenticated: true,
    tenant: 't1',
    role: 'member',
    ...p,
  })
  const ANON: SwarmFloorPersona = {
    id: 'anonymous',
    authenticated: false,
    tenant: null,
    role: null,
  }

  it('dedicated recon seats are explore-only, shared members prove-only, the elevated shared owner any (P25-3b)', () => {
    const labels = personaPromptLabels([
      persona('scout-a', { custody: 'recon_only' }),
      persona('scout-b', { custody: 'recon_only', tenant: 't2' }),
      persona('dave'),
      persona('owner', { role: 'owner' }),
      ANON,
    ])
    assert.deepEqual(labels, [
      'scout-a (tenant=t1, role=member) [explore-only]',
      'scout-b (tenant=t2, role=member) [explore-only]',
      'dave (tenant=t1, role=member) [prove-only]',
      'owner (tenant=t1, role=owner)',
      'anonymous (unauthenticated)',
    ])
  })

  it('an elevated account on an explicit prove_lane / round_disposable_pool seat stays prove-only', () => {
    const labels = personaPromptLabels([
      persona('alice'),
      persona('bob', { tenant: 't2' }),
      persona('erin', { custody: 'prove_lane', role: 'admin' }),
      persona('frank', { custody: 'round_disposable_pool', role: 'owner', tenant: 't2' }),
    ])
    assert.deepEqual(labels, [
      'alice (tenant=t1, role=member)',
      'bob (tenant=t2, role=member)',
      'erin (tenant=t1, role=admin) [prove-only]',
      'frank (tenant=t2, role=owner) [prove-only]',
    ])
  })

  it('a reserved prove_lane account is prove-only; recon-lane accounts carry no tag', () => {
    const labels = personaPromptLabels([
      persona('alice'),
      persona('bob', { tenant: 't2' }),
      persona('carol', { custody: 'prove_lane', tenant: 't3' }),
    ])
    assert.deepEqual(labels, [
      'alice (tenant=t1, role=member)',
      'bob (tenant=t2, role=member)',
      'carol (tenant=t3, role=member) [prove-only]',
    ])
    assert.equal(
      personaPromptLabel(persona('x'), 'explore-only'),
      'x (tenant=t1, role=member) [explore-only]',
    )
  })
})

describe('primitiveOptions: unknown option refusals list the allowed keys', () => {
  it('names the unknown key and the sorted allowed keys', () => {
    assert.throws(
      () => primitiveOptions({ teardown: 1 }, 'diff', ['probe', 'afterEach', 'control'], 'usage'),
      (e: Error) => {
        assert.match(
          e.message,
          /kovo\.diff: unknown option "teardown" \(allowed: afterEach, control, probe\)/,
        )
        return true
      },
    )
    assert.deepEqual(primitiveOptions({ probe: 1 }, 'diff', ['probe'], 'usage'), { probe: 1 })
  })
})

describe('single-stratum live write footholds surface as unprovedLive2xxOps', () => {
  const dirs: string[] = []
  afterEach(() => {
    for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true })
  })
  const PERSONAS: readonly LedgerPersona[] = [
    { id: 'owner', authenticated: true, tenant: 't1', role: 'r-high' },
    { id: 'peer', authenticated: true, tenant: 't2', role: 'r-high' },
  ]
  let seq = 0
  const ex = (
    persona: string,
    method: string,
    path: string,
    status: number,
  ): ExploreScriptExchange => ({
    exchangeId: `e${(seq += 1)}`,
    persona,
    method,
    path,
    status,
    bytes: 2,
    preview: '{}',
    bodyDigest: `sha256:${seq}`,
    foreignCanaryHits: [],
  })

  function routesOf(exchanges: ExploreScriptExchange[]): RouteCoverageFacts {
    const ledger = new SwarmRouteLedger({
      target: 'http://127.0.0.1:9',
      counter: () => {},
      personas: PERSONAS,
      onAnomaly: () => {},
    })
    const plane = mkdtempSync(join(tmpdir(), 'pulse16-s3-'))
    dirs.push(plane)
    void ledger.foldExplore({ workerId: 'w1', roundId: 'r1', exchanges, personaCount: 2, plane })
    return { ...ledger.coverage(), untouchedDirs: [], thrashRoutes: [] }
  }

  it('POST / PUT / PATCH / DELETE 2xx on an id-bearing op are unproved_2xx; non-2xx, id-free and reads are not', () => {
    const routes = routesOf([
      ex('owner', 'DELETE', '/api/docs/1', 204),
      ex('owner', 'PATCH', '/api/docs/1', 200),
      ex('owner', 'PUT', '/api/notes/7', 200),
      ex('owner', 'POST', '/api/docs/1/share', 201),
      ex('owner', 'PATCH', '/api/tags/3', 403), // a refused write: no foothold
      ex('owner', 'POST', '/api/docs', 201), // an id-free create: no object to cross
      ex('owner', 'GET', '/api/docs/2', 200), // a single-stratum read: no differential yet
    ])
    const unproved = new Set(routes.unprovedLive2xxOps.map(u => u.op))
    for (const op of ['PATCH /api/tags/:id', 'POST /api/docs', 'GET /api/docs/:id'])
      assert.equal(unproved.has(op), false, op)

    const surface = rootIdleSurfaceOf({
      maxChildren: 1,
      activeChildren: 0,
      repeatedRejectClasses: [],
      remainingWallSec: null,
      tier0Open: () => [],
      unprobedRouteFamilies: () => [],
      routes,
      routeCoverageFile: null,
      writeRouteDeltas: new UnprobedWriteRouteDeltas(),
      provesRun: { authz: 0, nonAuthz: 0 },
    })
    assert.equal(surface?.slots, 'idle')
    if (surface?.slots !== 'idle') return
    assert.deepEqual(surface.unprovedLive2xxOps.map(u => u.op).sort(), [
      'DELETE /api/docs/:id',
      'PATCH /api/docs/:id',
      'POST /api/docs/:id/share',
      'PUT /api/notes/:id',
    ])
  })
})
