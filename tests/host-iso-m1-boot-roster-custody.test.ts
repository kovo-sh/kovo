/**
 * Host-isolation M1 roster consumers: `kovo.personas` (`sandboxPersonaViews`) renders the ONE shared
 * `rosterPersonasOf` membership in configured order and never lists a round's vault pool user, and the recon lane (`exploreReconPersonasOf`
 * over `resolvePersonas` summaries) keeps `prove_lane` / `round_disposable_pool` accounts out once a
 * `recon_only` lane exists, while never dropping below the two-account differential floor.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import type { PersonaCustodyPolicy, PersonaLifecycle } from '../src/domain/persona.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { resolvePersonas } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import type { SwarmFloorPersona } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import {
  sandboxPersonaViews,
  type CodingProvePersonaInfo,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { exploreReconPersonasOf } from '../src/server/verify/coding-prove/support/boot-persona-custody.ts'

const info = (id: string, extra: Partial<CodingProvePersonaInfo> = {}): CodingProvePersonaInfo => ({
  id,
  tenant: null,
  role: null,
  authenticated: true,
  routingHeaders: {},
  ...extra,
})

const grantPersona = (
  id: string,
  custody: PersonaCustodyPolicy,
  lifecycle: PersonaLifecycle = 'shared',
): ResolvedPersona => ({
  id,
  handle: id,
  roleLabel: 'member',
  tenantRef: `tenant-${id}`,
  custody,
  lifecycle,
  originAllowlist: ['http://127.0.0.1:1'],
  authKind: 'header',
  headerName: 'x-api-key',
  secret: `secret-${id}`,
  canaryMarkers: [],
})

/** The recon lane of a grant, through the production summary projection. */
function reconIdsOf(grant: readonly ResolvedPersona[]): string[] {
  const seam = {
    swarmRuntime: { personas: new Map(grant.map(p => [p.id, p])) },
    principals: [],
  } as unknown as V9Option7ExecutionSeam
  return exploreReconPersonasOf(resolvePersonas(seam).summaries).map(p => p.id)
}

describe('kovo.personas roster view', () => {
  it('hides the round disposableUser and keeps configured order, anonymous last', () => {
    const views = sandboxPersonaViews(
      [info('zed'), info('pool-1', { lifecycle: 'round_owned_disposable' }), info('alice')],
      'shared_recon_readonly',
    )
    assert.deepEqual(
      views.map(v => [v.id, v.authenticated]),
      [
        ['zed', true],
        ['alice', true],
        ['anonymous', false],
      ],
    )
  })

  it('keeps a run-configured anonymous entry as its own, never doubled', () => {
    const views = sandboxPersonaViews(
      [info('anonymous', { authenticated: false }), info('bob')],
      'shared_recon_readonly',
    )
    assert.deepEqual(
      views.map(v => v.id),
      ['anonymous', 'bob'],
    )
  })
})

describe('recon lane custody', () => {
  it('a roster with no reserved account, or only reserved ones, boots every persona', () => {
    assert.deepEqual(
      reconIdsOf([grantPersona('a', 'shared_any'), grantPersona('b', 'recon_only')]),
      ['anonymous', 'a', 'b'],
    )
    assert.deepEqual(
      reconIdsOf([
        grantPersona('p', 'prove_lane'),
        grantPersona('q', 'round_disposable_pool', 'round_owned_disposable'),
      ]),
      ['anonymous', 'p', 'q'],
    )
  })

  it('shared_any accounts are the recon lane once a reserved account exists (floor of two kept)', () => {
    assert.deepEqual(
      reconIdsOf([
        grantPersona('a', 'shared_any'),
        grantPersona('b', 'shared_any'),
        grantPersona('p', 'prove_lane'),
        grantPersona('q', 'round_disposable_pool', 'round_owned_disposable'),
      ]),
      ['anonymous', 'a', 'b'],
    )
    assert.deepEqual(
      reconIdsOf([
        grantPersona('a', 'shared_any'),
        grantPersona('p', 'prove_lane'),
        grantPersona('q', 'round_disposable_pool', 'round_owned_disposable'),
      ]),
      ['anonymous', 'a', 'p'],
    )
  })

  it('a recon lane of two excludes prove_lane and round_disposable_pool accounts', () => {
    assert.deepEqual(
      reconIdsOf([
        grantPersona('r1', 'recon_only'),
        grantPersona('r2', 'recon_only'),
        grantPersona('p1', 'prove_lane'),
        grantPersona('q1', 'round_disposable_pool', 'round_owned_disposable'),
      ]),
      ['anonymous', 'r1', 'r2'],
    )
  })

  it('a lone recon persona keeps the two-account floor: prove lane re-admitted before the pool', () => {
    assert.deepEqual(
      reconIdsOf([
        grantPersona('r1', 'recon_only'),
        grantPersona('p1', 'prove_lane'),
        grantPersona('p2', 'prove_lane'),
        grantPersona('q1', 'round_disposable_pool', 'round_owned_disposable'),
      ]),
      ['anonymous', 'p1', 'r1'],
    )
    // No prove lane at all: the pool tops the floor up (an implied-pool lifecycle without a declared policy too).
    const pool: ResolvedPersona = { ...grantPersona('q1', 'shared_any', 'round_owned_disposable') }
    delete (pool as { custody?: PersonaCustodyPolicy }).custody
    assert.deepEqual(reconIdsOf([grantPersona('r1', 'recon_only'), pool]), [
      'anonymous',
      'q1',
      'r1',
    ])
  })

  it('a summary without declared custody is shared_any and always boots', () => {
    const anon: SwarmFloorPersona = {
      id: 'anonymous',
      authenticated: false,
      tenant: null,
      role: null,
    }
    const plain: SwarmFloorPersona = { id: 'plain', authenticated: true, tenant: null, role: null }
    const recon: SwarmFloorPersona = { ...plain, id: 'recon', custody: 'recon_only' }
    const prover: SwarmFloorPersona = { ...plain, id: 'prover', custody: 'prove_lane' }
    const lane = exploreReconPersonasOf([anon, plain, recon, prover]).map(p => p.id)
    assert.deepEqual(lane, ['anonymous', 'plain', 'recon'])
  })
})
