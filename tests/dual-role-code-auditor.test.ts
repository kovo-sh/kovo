/**
 * Dual-Role Code Auditor surviving seams (`code-auditor-backend.ts` + `cli-auditor-backend-args.ts`), hermetic, $0 LLM:
 *   1. `splitCodeAuditorProfiles` makes the auditor profile the only reasoning profile; unknown ids fail fast;
 *   2. the run-id backend registry arms / disarms deterministically;
 *   3. the `--auditor-*` CLI flags resolve to exactly `default | profile` and reject misconfiguration up front.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { resolveAuditorBackendFlags } from '../scripts/lib/cli-auditor-backend-args.ts'
import {
  armedRunCodeAuditorBackend,
  armRunCodeAuditorBackend,
  disarmRunCodeAuditorBackend,
  splitCodeAuditorProfiles,
} from '../src/server/engine/code-auditor-backend.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'

describe('profile backend: role-split API profiles', () => {
  it('splits profiles: the auditor profile becomes the only reasoning profile; unknown ids fail fast', () => {
    const p = (id: string, name: string, roleAffinity: ResolvedModelProfile['roleAffinity']) =>
      ({ id, name, roleAffinity, enabled: true, priority: 100 }) as ResolvedModelProfile
    const profiles = [
      p('flash', 'Flash', 'any'),
      p('opus', 'Opus', 'tactical'),
      p('r1', 'R1', 'reasoning'),
    ]
    const split = splitCodeAuditorProfiles(profiles, { kind: 'profile', profileId: 'Opus' })
    assert.deepEqual(
      split.map(x => [x.id, x.roleAffinity, x.enabled]),
      [
        ['flash', 'any', true],
        ['opus', 'reasoning', true],
        ['r1', 'reasoning', false],
      ],
    )
    assert.equal(splitCodeAuditorProfiles(profiles, { kind: 'default' }), profiles)
    assert.throws(() => splitCodeAuditorProfiles(profiles, { kind: 'profile', profileId: 'nope' }))
  })
})

describe('routing, config and privacy invariants', () => {
  it('run-id registry arms and disarms deterministically (default when unarmed)', () => {
    armRunCodeAuditorBackend('run_x', { kind: 'profile', profileId: 'p' })
    assert.equal(armedRunCodeAuditorBackend('run_x').kind, 'profile')
    disarmRunCodeAuditorBackend('run_x')
    assert.equal(armedRunCodeAuditorBackend('run_x').kind, 'default')
  })

  it('CLI flags resolve to default | profile and reject misconfiguration up front', () => {
    assert.deepEqual(resolveAuditorBackendFlags({}, false), { kind: 'default' })
    assert.deepEqual(resolveAuditorBackendFlags({ '--auditor-profile': ' p ' }, false), {
      kind: 'profile',
      profileId: 'p',
    })
    assert.deepEqual(
      resolveAuditorBackendFlags(
        { '--auditor-profile': 'p', '--auditor-escalation': 'selective' },
        false,
      ),
      { kind: 'profile', profileId: 'p', escalation: 'selective' },
    )
    assert.throws(() => resolveAuditorBackendFlags({ '--auditor-escalation': 'all' }, false), {
      message: '--auditor-escalation requires --auditor-profile.',
    })
    assert.throws(
      () =>
        resolveAuditorBackendFlags(
          { '--auditor-profile': 'p', '--auditor-escalation': 'x' },
          false,
        ),
      { message: '--auditor-escalation must be all or selective.' },
    )
    assert.throws(() => resolveAuditorBackendFlags({ '--auditor-profile': 'p' }, true), /--no-llm/)
  })
})
