/**
 * The oracle harness's static-pass memo scope reaches the REAL `Execution`: two synth runs over fresh white-box copies
 * of one checkout (the harness's per-case `attachWhiteboxRepo`) analyse it once (`miss` then `hit`). $0 LLM,
 * 127.0.0.1 only, stub worker backend.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { applyEnv } from './cassette-replay-harness.ts'
import { NO_ENGINE_HOST } from './sim-loopback-edge.ts'
import { startRecordsTwin } from './synth-records-twin.ts'
import { runSynthExecution } from '../../scripts/lib/synth-llm/execution-harness.ts'
import { idealOraclePolicy } from '../../scripts/lib/synth-llm/policies.ts'
import { createSynthLlmServer, type SynthLlmServer } from '../../scripts/lib/synth-llm/server.ts'
import { withSessionStaticMemo } from '../../src/server/orchestration/session-static-memo.ts'
import { LAB_HOST_PROCESS_ORIGIN_ENV } from '../../src/server/runtime/lab/lab-host-process-target.ts'

let server: SynthLlmServer
let repo: string
const priorLabEnv = process.env.KOVO_ALLOW_LOCAL_LAB

before(async () => {
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  server = await createSynthLlmServer()
  repo = mkdtempSync(join(tmpdir(), 'kovo-static-memo-harness-'))
  mkdirSync(join(repo, 'api'))
  writeFileSync(
    join(repo, 'api/routes.ts'),
    "import express from 'express'\nconst r = express.Router()\nr.get('/api/records/:id', requireAuth, getRecord)\n",
  )
})
after(async () => {
  await server?.close()
  rmSync(repo, { recursive: true, force: true })
  if (priorLabEnv === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
  else process.env.KOVO_ALLOW_LOCAL_LAB = priorLabEnv
})

test('two harness runs over copies of one checkout share one static white-box pass', async () => {
  const twin = await startRecordsTwin('hardened')
  // The twin is declared the host process it is, so no fork checkout surveys the containers of the host.
  const restoreEnv = applyEnv({
    DOCKER_HOST: NO_ENGINE_HOST,
    [LAB_HOST_PROCESS_ORIGIN_ENV]: twin.target.seeds[0],
  })
  try {
    const outcomes = await withSessionStaticMemo(async () => {
      const seen: string[] = []
      for (const i of [0, 1]) {
        const sid = `static-memo-${i}`
        server.registerSession(sid, {
          policy: idealOraclePolicy,
          seed: 7,
          manifest: twin.manifest,
          secrets: twin.secrets,
        })
        await runSynthExecution({
          target: { ...twin.target, whitebox: { sourceDir: repo, name: 'app-a', link: true } },
          server,
          sessionIds: [sid],
          onBeforeTeardown: (storage, runId) => {
            const rows = storage.client
              .prepare(
                "SELECT detail FROM events WHERE run_id = ? AND kind = 'session.static_surface.memo'",
              )
              .all(runId) as Array<{ detail: string }>
            for (const r of rows) seen.push((JSON.parse(r.detail) as { kind: string }).kind)
          },
        })
      }
      return seen
    })
    assert.deepEqual(outcomes, ['miss', 'hit'])
  } finally {
    restoreEnv()
    await twin.stop()
  }
})
