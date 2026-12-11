/**
 * Settings → Code Auditor backend reaches product runs: the live turn source's `prepare` (run start) arms the saved
 * backend for the run id through the same registry the CLI `--auditor-*` flags use, and the graph scope disarms it on
 * close. Clean twins: no saved setting => default + no arming; invalid stored value => default + a structured event;
 * an explicit (CLI) arming wins over the saved setting; a `cli_bridge` backend (no engine consumer) fails run start.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  armedRunCodeAuditorBackend,
  armRunCodeAuditorBackend,
  CLI_BRIDGE_AUDITOR_UNSUPPORTED,
  CODE_AUDITOR_BACKEND_SETTING,
} from '../src/server/engine/code-auditor-backend.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { writeStoreSetting } from '../src/server/storage/repos/telemetry-settings.ts'
import { Store, type Run } from '../src/server/store.ts'

const DIR = mkdtempSync(join(tmpdir(), 'kovo-auditor-setting-'))
const store = new Store(DIR)
after(() => {
  store.close()
  rmSync(DIR, { recursive: true, force: true })
})

const profile = (id: string, roleAffinity: ResolvedModelProfile['roleAffinity']) =>
  ({ id, name: id, roleAffinity, enabled: true, priority: 100 }) as ResolvedModelProfile
const TACTICAL = '00000000-0000-4000-8000-00000000000a'
const AUDITOR = '00000000-0000-4000-8000-00000000000b'
const MISSING = '00000000-0000-4000-8000-00000000000c'
const PROFILES = [profile(TACTICAL, 'tactical'), profile(AUDITOR, 'any')]

interface Harness {
  readonly events: { kind: string; detail: Record<string, unknown> }[]
  /** Drains the graph scope's deferred cleanups (what `RunSession.close` does). */
  close(): void
  prepare(): void
}

function startRun(runId: string): Harness {
  const events: Harness['events'] = []
  const cleanups: (() => void | Promise<void>)[] = []
  const storage = {
    client: store.client,
    event: (
      _runId: string | null,
      kind: string,
      _message: string,
      detail: Record<string, unknown> = {},
    ) => {
      events.push({ kind, detail })
    },
  }
  const graph = {
    storage,
    profiles: PROFILES,
    scope: {
      defer: (_name: string, cleanup: () => void | Promise<void>) => void cleanups.push(cleanup),
    },
  } as unknown as Parameters<ReturnType<typeof createLlmTurnSource>['prepare']>[0]
  const run = { id: runId } as Run
  return {
    events,
    prepare: () => void createLlmTurnSource().prepare(graph, run),
    close: () => {
      for (const c of cleanups.reverse()) void c()
    },
  }
}

const save = (value: string) => writeStoreSetting(store, CODE_AUDITOR_BACKEND_SETTING, value)

describe('code auditor backend setting at run start', () => {
  it('clean twin: no saved setting => default backend, nothing armed, no event', () => {
    const h = startRun('run_absent')
    h.prepare()
    assert.deepEqual(armedRunCodeAuditorBackend('run_absent'), { kind: 'default' })
    assert.deepEqual(h.events, [])
    h.close()
  })

  it('a saved non-default backend arms the run id and disarms on close', () => {
    save(JSON.stringify({ kind: 'profile', profileId: AUDITOR, escalation: 'all' }))
    const h = startRun('run_profile')
    h.prepare()
    assert.deepEqual(armedRunCodeAuditorBackend('run_profile'), {
      kind: 'profile',
      profileId: AUDITOR,
      escalation: 'all',
    })
    assert.deepEqual(armedRunCodeAuditorBackend('run_other'), { kind: 'default' })
    h.close()
    assert.deepEqual(armedRunCodeAuditorBackend('run_profile'), { kind: 'default' })
  })

  it('a saved cli_bridge backend fails the run start (never a silent default) and still disarms on close', () => {
    save(
      JSON.stringify({
        kind: 'cli_bridge',
        provider: 'codex',
        model: '',
        bridgeAddr: 'http://127.0.0.1:7777',
        escalation: 'selective',
      }),
    )
    const h = startRun('run_bridge')
    assert.throws(
      () => h.prepare(),
      (err: Error) =>
        err.message === CLI_BRIDGE_AUDITOR_UNSUPPORTED && !err.message.includes('127.0.0.1'),
    )
    h.close()
    assert.deepEqual(armedRunCodeAuditorBackend('run_bridge'), { kind: 'default' })
  })

  it('a CLI-armed cli_bridge backend fails the run start the same way', () => {
    save(JSON.stringify({ kind: 'default' }))
    armRunCodeAuditorBackend('run_cli_bridge', {
      kind: 'cli_bridge',
      provider: 'claude',
      bridgeAddr: 'unix:///tmp/kovo-bridge.sock',
    })
    const h = startRun('run_cli_bridge')
    assert.throws(() => h.prepare(), { message: CLI_BRIDGE_AUDITOR_UNSUPPORTED })
    h.close()
    assert.deepEqual(armedRunCodeAuditorBackend('run_cli_bridge'), { kind: 'default' })
  })

  it('an invalid stored value falls back to the default with a structured event', () => {
    save('{not json')
    const h = startRun('run_invalid')
    h.prepare()
    assert.deepEqual(armedRunCodeAuditorBackend('run_invalid'), { kind: 'default' })
    assert.deepEqual(h.events, [
      {
        kind: 'code_auditor.backend_setting_invalid',
        detail: { setting: CODE_AUDITOR_BACKEND_SETTING, fallback: 'default' },
      },
    ])
    h.close()
  })

  it('an explicit CLI arming wins over the saved setting and is still disarmed on close', () => {
    save(JSON.stringify({ kind: 'profile', profileId: AUDITOR, escalation: 'all' }))
    armRunCodeAuditorBackend('run_cli', { kind: 'profile', profileId: TACTICAL })
    const h = startRun('run_cli')
    h.prepare()
    assert.deepEqual(armedRunCodeAuditorBackend('run_cli'), {
      kind: 'profile',
      profileId: TACTICAL,
    })
    h.close()
    assert.deepEqual(armedRunCodeAuditorBackend('run_cli'), { kind: 'default' })
  })

  it('a saved profile that no longer resolves fails the run start and still disarms on close', () => {
    save(JSON.stringify({ kind: 'profile', profileId: MISSING, escalation: 'all' }))
    const h = startRun('run_gone')
    assert.throws(() => h.prepare(), /auditor profile not found/)
    h.close()
    assert.deepEqual(armedRunCodeAuditorBackend('run_gone'), { kind: 'default' })
  })
})
