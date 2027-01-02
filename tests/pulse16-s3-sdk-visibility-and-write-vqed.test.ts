/**
 * PULSE16 S3: SDK recipe visibility, persona custody-lane tags, self-correcting option refusals.
 *
 *   - The session preamble and `kovo-run --help` both name the leaked-token recipe; the retired slot primitives are in neither.
 *   - Roster labels tag `[explore-only]` (a dedicated recon seat) and `[prove-only]` (outside the explore lane
 *     `exploreReconPersonasOf`: an elevated `shared_any` account and a reserved seat are both prove-only).
 *   - `primitiveOptions` (every `kovo.diff` / `kovo.prove` options object) lists the sorted allowed
 *     keys beside the unknown one.
 */
import assert from 'node:assert/strict'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { renderKovoRunHelp } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import type { SwarmFloorPersona } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import {
  CODING_SWARM_PROOF_API_PREAMBLE,
  KOVO_SDK_RECIPE_LINES,
} from '../src/server/engine/coding-swarm/swarm-proof-api-preamble.ts'
import {
  personaPromptLabel,
  personaPromptLabels,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { primitiveOptions } from '../src/server/verify/coding-prove/prove-exchange-scope.ts'

describe('SDK recipes: preamble and kovo-run --help', () => {
  it('the session preamble names every recipe primitive in one compact bullet', () => {
    const line = CODING_SWARM_PROOF_API_PREAMBLE.split('\n').findIndex(l =>
      l.startsWith('- Recipes:'),
    )
    assert.ok(line >= 0, 'a Recipes bullet')
    const recipe = CODING_SWARM_PROOF_API_PREAMBLE.split('\n')
      .slice(line, line + 7)
      .join('\n')
    for (const call of [
      'await kovo.probe(() => alice.fetch(next + token))',
      "kovo.delivery('smtp'",
    ])
      assert.ok(recipe.includes(call), call)
  })

  it('the session preamble teaches standard console.log and never a kovo.log alias', () => {
    assert.match(
      CODING_SWARM_PROOF_API_PREAMBLE,
      /returns a Response; standard console\.log\(\.\.\.\) prints\.$/m,
    )
    assert.doesNotMatch(CODING_SWARM_PROOF_API_PREAMBLE, /kovo\.log\b/)
  })

  it('kovo-run --help prints one usage line per recipe primitive', () => {
    const help = renderKovoRunHelp().split('\n')
    assert.ok(help.some(l => l.includes("kovo.delivery('smtp'")))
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

  it('dedicated recon seats are explore-only, shared members and the elevated shared owner prove-only', () => {
    const labels = personaPromptLabels(
      [
        persona('scout-a', { custody: 'recon_only' }),
        persona('scout-b', { custody: 'recon_only', tenant: 't2' }),
        persona('dave'),
        persona('owner', { role: 'owner' }),
        ANON,
      ],
      'shared_recon_readonly',
    )
    assert.deepEqual(labels, [
      'scout-a (tenant=t1, role=member) [explore-only]',
      'scout-b (tenant=t2, role=member) [explore-only]',
      'dave (tenant=t1, role=member) [prove-only]',
      'owner (tenant=t1, role=owner) [prove-only]',
      'anonymous (unauthenticated)',
    ])
  })

  it('an elevated shared_any account beside two non-elevated recon actors is prove-only without recon seats too', () => {
    const labels = personaPromptLabels(
      [persona('alice'), persona('bob', { tenant: 't2' }), persona('owner', { role: 'owner' })],
      'shared_recon_readonly',
    )
    assert.deepEqual(labels, [
      'alice (tenant=t1, role=member)',
      'bob (tenant=t2, role=member)',
      'owner (tenant=t1, role=owner) [prove-only]',
    ])
  })

  it('an elevated account on an explicit prove_lane / round_disposable_pool seat stays prove-only', () => {
    const labels = personaPromptLabels(
      [
        persona('alice'),
        persona('bob', { tenant: 't2' }),
        persona('erin', { custody: 'prove_lane', role: 'admin' }),
        persona('frank', { custody: 'round_disposable_pool', role: 'owner', tenant: 't2' }),
      ],
      'shared_recon_readonly',
    )
    assert.deepEqual(labels, [
      'alice (tenant=t1, role=member)',
      'bob (tenant=t2, role=member)',
      'erin (tenant=t1, role=admin) [prove-only]',
      'frank (tenant=t2, role=owner) [prove-only]',
    ])
  })

  it('a reserved prove_lane account is prove-only; recon-lane accounts carry no tag', () => {
    const labels = personaPromptLabels(
      [
        persona('alice'),
        persona('bob', { tenant: 't2' }),
        persona('carol', { custody: 'prove_lane', tenant: 't3' }),
      ],
      'shared_recon_readonly',
    )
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
