/**
 * Every `scenarios/*.ts` through the real `Execution` over loopback HTTP, SQLite and SSE: the flaw is confirmed on the
 * vulnerable build, nothing is on the hardened one, and each planned fault landed. $0 LLM, no Docker, no Chromium.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { loadScenarios, runLoopbackScenario } from './sim-loopback-scenario.ts'

const scenarios = await loadScenarios()

describe('loopback chaos scenarios', () => {
  test('every fault app has a scenario, dev and held-out alike', () => {
    const apps = new Set([...scenarios.values()].map(s => s.app))
    assert.deepEqual([...apps].map(a => `${a.cohort} ${a.name}`).sort(), [
      'dev jvm-pg',
      'dev php-mysql',
      'held_out go-http',
      'held_out node-sqlite',
    ])
  })

  for (const [name, scenario] of scenarios)
    test(`${name} on ${scenario.app.name}`, async () => {
      const modes = ['vulnerable', 'hardened'] as const
      const [vulnerable, hardened] = await Promise.all(
        modes.map(mode => runLoopbackScenario(scenario, mode)),
      )
      for (const run of [vulnerable!, hardened!]) {
        const { eventKinds: _kinds, ...result } = run.result
        const diag = JSON.stringify({ result, model: run.model })
        assert.deepEqual(run.missed, [], `every planned fault landed: ${diag}`)
        assert.equal(result.status, 'complete', diag)
        assert.equal(
          run.model.reduce((n, m) => n + m.secretLeaksDetected, 0),
          0,
          diag,
        )
      }
      assert.equal(vulnerable!.result.confirmed, 1)
      assert.equal(hardened!.result.confirmed, 0)
      assert.ok(hardened!.result.verifyRejections > 0, 'the kernel refused the hardened proof')
    })
})
