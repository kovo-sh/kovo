/**
 * Dual-Role Code Auditor surviving seams (`code-auditor-backend.ts` + `cli-bridge-client.ts`), hermetic, $0 LLM:
 *   1. `splitCodeAuditorProfiles` makes the auditor profile the only reasoning profile; unknown ids fail fast;
 *   2. the run-id backend registry arms / disarms deterministically;
 *   3. bridge addresses are loopback / unix only and CLI flags validate without echoing the token.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { resolveAuditorBackendFlags } from '../scripts/lib/cli-auditor-backend-args.ts'
import {
  armedRunCodeAuditorBackend,
  armRunCodeAuditorBackend,
  disarmRunCodeAuditorBackend,
  splitCodeAuditorProfiles,
} from '../src/server/engine/code-auditor-backend.ts'
import { parseCliBridgeAddr } from '../src/server/runtime/llm/cli-bridge-client.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'

const TOKEN = 'b'.repeat(64)
const WORK = mkdtempSync(join(tmpdir(), 'kovo-dual-'))
after(() => rmSync(WORK, { recursive: true, force: true }))
const TOKEN_FILE = join(WORK, 'bridge.token')
writeFileSync(TOKEN_FILE, TOKEN, { mode: 0o600 })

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
    const bridge = { kind: 'cli_bridge', provider: 'claude', bridgeAddr: 'unix:///s' } as const
    assert.throws(
      () => splitCodeAuditorProfiles(profiles, bridge),
      /not supported by the current engine/,
    )
  })
})

describe('routing, config and privacy invariants', () => {
  it('run-id registry arms and disarms deterministically (default when unarmed)', () => {
    armRunCodeAuditorBackend('run_x', { kind: 'profile', profileId: 'p' })
    assert.equal(armedRunCodeAuditorBackend('run_x').kind, 'profile')
    disarmRunCodeAuditorBackend('run_x')
    assert.equal(armedRunCodeAuditorBackend('run_x').kind, 'default')
  })

  it('bridge addresses are loopback / unix only; CLI flags validate up front without echoing the token', () => {
    assert.throws(() => parseCliBridgeAddr('http://10.0.0.5:9000'))
    assert.throws(() => parseCliBridgeAddr('unix:relative.sock'))
    assert.deepEqual(parseCliBridgeAddr('unix:///tmp/b.sock'), {
      kind: 'unix',
      socketPath: '/tmp/b.sock',
    })
    assert.deepEqual(resolveAuditorBackendFlags({}, false), { kind: 'default' })
    assert.throws(() => resolveAuditorBackendFlags({ '--auditor-escalation': 'all' }, false))
    assert.throws(() =>
      resolveAuditorBackendFlags(
        { '--auditor-profile': 'p', '--auditor-cli-bridge': 'unix:///x' },
        false,
      ),
    )
    assert.throws(() => resolveAuditorBackendFlags({ '--auditor-profile': 'p' }, true))
    const short = join(WORK, 'short.token')
    writeFileSync(short, 'tiny-secret-value', { mode: 0o600 })
    assert.throws(
      () =>
        resolveAuditorBackendFlags(
          { '--auditor-cli-bridge': 'http://127.0.0.1:9', '--auditor-cli-token-file': short },
          false,
          {},
        ),
      (err: Error) => !err.message.includes('tiny-secret-value'),
    )
    assert.deepEqual(
      resolveAuditorBackendFlags(
        {
          '--auditor-cli-bridge': 'http://127.0.0.1:9',
          '--auditor-cli-token-file': TOKEN_FILE,
          '--auditor-escalation': 'selective',
        },
        false,
      ),
      {
        kind: 'cli_bridge',
        provider: 'claude',
        bridgeAddr: 'http://127.0.0.1:9',
        tokenFile: TOKEN_FILE,
        escalation: 'selective',
      },
    )
  })
})
