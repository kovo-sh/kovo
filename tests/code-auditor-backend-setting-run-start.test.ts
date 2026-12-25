/**
 * Code Auditor backend at run start: an armed (CLI `--auditor-*`) `profile` backend fails the live turn source's
 * `prepare`, because no swarm session sends a `role: 'reasoning'` turn and the profile would be silently ignored; the
 * graph scope disarms it on close. Clean twin: nothing armed => default.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  armedRunCodeAuditorBackend,
  armRunCodeAuditorBackend,
  CODE_AUDITOR_PROFILE_UNSERVED,
} from '../src/server/engine/code-auditor-backend.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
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

describe('code auditor backend at run start', () => {
  it('clean twin: nothing armed => default backend, no event', () => {
    const h = startRun('run_absent')
    h.prepare()
    assert.deepEqual(armedRunCodeAuditorBackend('run_absent'), { kind: 'default' })
    assert.deepEqual(h.events, [])
    h.close()
  })

  it('an explicit CLI profile arming fails the run start and is disarmed on close', () => {
    armRunCodeAuditorBackend('run_cli', { kind: 'profile', profileId: TACTICAL })
    const h = startRun('run_cli')
    assert.throws(() => h.prepare(), { message: CODE_AUDITOR_PROFILE_UNSERVED })
    h.close()
    assert.deepEqual(armedRunCodeAuditorBackend('run_cli'), { kind: 'default' })
  })
})
