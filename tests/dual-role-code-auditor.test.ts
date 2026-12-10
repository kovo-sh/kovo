/**
 * Dual-Role Code Auditor surviving seams (`code-auditor-backend.ts` + `cli-bridge-client.ts`) over a REAL
 * `createCliBridgeServer` (hermetic, $0 LLM):
 *   1. a registered `.kovo-links` snapshot link onto the snapshots root or an ancestor fails closed;
 *   2. `splitCodeAuditorProfiles` makes the auditor profile the only reasoning profile; unknown ids fail fast;
 *   3. the run-id backend registry arms / disarms deterministically;
 *   4. bridge addresses are loopback / unix only and CLI flags validate without echoing the token.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  createCliBridgeServer,
  listenCliBridge,
  type CliBridgeServer,
} from '../scripts/lib/cli-bridge-core.mjs'
import { resolveAuditorBackendFlags } from '../scripts/lib/cli-auditor-backend-args.ts'
import {
  armedRunCodeAuditorBackend,
  armRunCodeAuditorBackend,
  disarmRunCodeAuditorBackend,
  splitCodeAuditorProfiles,
} from '../src/server/engine/code-auditor-backend.ts'
import {
  createCliBridgeClient,
  parseCliBridgeAddr,
} from '../src/server/runtime/llm/cli-bridge-client.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'

const TOKEN = 'b'.repeat(64)
const WORK = mkdtempSync(join(tmpdir(), 'kovo-dual-'))
after(() => rmSync(WORK, { recursive: true, force: true }))
// Kovo resolves the bridge's default snapshots root (`${KOVO_DATA_DIR}/scratch`); the test bridge serves the same one.
process.env.KOVO_DATA_DIR = WORK
const SNAPSHOTS = join(WORK, 'scratch')
mkdirSync(join(SNAPSHOTS, 'repo_snapshot'), { recursive: true })
const TOKEN_FILE = join(WORK, 'bridge.token')
writeFileSync(TOKEN_FILE, TOKEN, { mode: 0o600 })

/** A fake CLI that answers any session with an empty success result (never reached by the fail-closed cases). */
const OK_STUB = join(WORK, 'fake-ok.cjs')
writeFileSync(
  OK_STUB,
  `#!/usr/bin/env node
process.stdin.resume()
process.stdin.on('end', () => {
  process.stdout.write(JSON.stringify({ type: 'result', subtype: 'success', is_error: false, result: '' }))
})
`,
)
chmodSync(OK_STUB, 0o755)

const bridges: CliBridgeServer[] = []
after(async () => {
  for (const b of bridges) await b.close()
})
async function startBridge(bin: string, socket?: string): Promise<string> {
  const bridge = createCliBridgeServer({
    token: TOKEN,
    snapshotsRoot: SNAPSHOTS,
    tmpRoot: WORK,
    bins: { claude: bin, codex: bin, gemini: join(WORK, 'missing-gemini') },
    env: { PATH: process.env.PATH },
    minTimeoutMs: 50,
    killGraceMs: 100,
  })
  bridges.push(bridge)
  return listenCliBridge(bridge, socket ? { socket } : { port: 0 })
}

describe('cli_bridge snapshot links', () => {
  it('a registered snapshot link onto the snapshots root or an ancestor fails closed', async () => {
    const addr = await startBridge(OK_STUB)
    const links = join(SNAPSHOTS, '.kovo-links')
    mkdirSync(links, { recursive: true, mode: 0o700 })
    symlinkSync(WORK, join(links, 'ancestor-link'))
    symlinkSync(SNAPSHOTS, join(links, 'root-link'))
    const client = createCliBridgeClient({ env: {}, addr, tokenFile: TOKEN_FILE })
    for (const repoSnapshotId of ['ancestor-link', 'root-link']) {
      const res = await client.runReadOnlyAgent(
        { taskId: 't', provider: 'claude', systemPrompt: 's', userPrompt: 'u', repoSnapshotId },
        new AbortController().signal,
      )
      assert.deepEqual(res, { status: 'error', reason: 'repo_snapshot_escapes_root' })
    }
  })
})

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
