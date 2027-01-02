/**
 * The suite behind `loopback-scenarios[-part-<n>].test.ts`: each part file runs its round-robin slice of `scenarios/*.ts`
 * (`test-file-parts.ts`), so a new scenario lands in one part by itself and a new part file takes its share.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { discoverFilePart, partItems, partLabel } from '../helpers/test-file-parts.ts'
import { loadScenarios, runLoopbackScenario } from './sim-loopback-scenario.ts'

export const LOOPBACK_SUITE = 'loopback-scenarios'

/** The names of the scenarios the part file `fileUrl` runs. */
export const scenariosOfPart = (names: Iterable<string>, fileUrl: string): string[] =>
  partItems([...names], discoverFilePart(LOOPBACK_SUITE, fileUrl))

/** Define the calling part file's tests: one per scenario and build, so no single test holds more than one scan. */
export async function defineLoopbackScenarioPart(fileUrl: string): Promise<void> {
  const scenarios = await loadScenarios()
  describe(`loopback chaos scenarios${partLabel(discoverFilePart(LOOPBACK_SUITE, fileUrl))}`, () => {
    for (const name of scenariosOfPart(scenarios.keys(), fileUrl)) {
      const scenario = scenarios.get(name)!
      for (const mode of ['vulnerable', 'hardened'] as const)
        test(`${name} on ${scenario.app.name}, ${mode}`, async () => {
          const run = await runLoopbackScenario(scenario, mode)
          const { eventKinds: _kinds, ...result } = run.result
          const diag = JSON.stringify({ result, model: run.model })
          assert.deepEqual(run.missed, [], `every planned fault landed: ${diag}`)
          assert.equal(result.status, 'complete', diag)
          assert.equal(
            run.model.reduce((n, m) => n + m.secretLeaksDetected, 0),
            0,
            diag,
          )
          const confirms = mode === 'vulnerable' && scenario.app.settles === 'confirmed'
          assert.equal(result.confirmed, confirms ? 1 : 0, diag)
          if (mode === 'vulnerable' && !confirms)
            assert.deepEqual(Object.keys(result.topRejected), [
              `${scenario.app.settles}|${scenario.app.settles}`,
            ])
          if (mode === 'hardened')
            assert.ok(result.verifyRejections > 0, 'the kernel refused the hardened proof')
        })
    }
  })
}
