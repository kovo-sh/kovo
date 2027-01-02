/**
 * Proof (P1 candidate 10): `runSmokePreflight` on a live race (no `--no-llm`, no `--skip-smoke`) must not smoke the
 * experiment engine in the retired no-LLM mode. Every registered swarm arm fails a no-LLM run closed
 * (`NO_LLM_RETIRED`), so a hard-coded `--no-llm` smoke vetoes every cell of a healthy live race.
 */
import assert from 'node:assert/strict'
import type { Server } from 'node:http'
import { after, describe, it } from 'node:test'
import { parseArenaArgs, runSmokePreflight, type ArenaOptions } from '../scripts/arena-race.ts'
import { NO_MODEL_PROFILE } from '../scripts/experiment-smoke.ts'
import { createSynthLlmServer } from '../scripts/lib/synth-llm/server.ts'
import {
  removeAll,
  startLoopbackTarget,
  tempDir,
  writeBakeoffRepo,
  writeBakeoffSeeds,
} from './helpers/arena-bakeoff-loopback.ts'
import { finishReply } from './helpers/engine-chaos-harness.ts'
import { holdEnv } from './helpers/env-hold.ts'
import { seedEnabledModelProfile } from './helpers/seed-model-profile.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'

const roots: string[] = []
const servers: Server[] = []
after(() => {
  for (const s of servers) {
    s.closeAllConnections()
    s.close()
  }
  removeAll(roots)
})

describe('arena smoke preflight on a live (LLM-bound) race', () => {
  it('does not smoke the swarm engine through the retired --no-llm path', async () => {
    const app = await startLoopbackTarget(false, servers)
    const seeds = tempDir('kovo-arena-smoke-seeds-', roots)
    const repo = tempDir('kovo-arena-smoke-repo-', roots)
    const { personasJson } = writeBakeoffSeeds(seeds, ['bake-app'])
    writeBakeoffRepo(repo, false)
    const opts = parseArenaArgs([
      '--engines',
      'coding-swarm-solo',
      '--apps',
      'bake-app',
      '--target-urls',
      `bake-app=${app.url}`,
      '--repo-dirs',
      `bake-app=${repo}`,
      '--personas-json',
      personasJson,
    ])
    assert.equal(opts.noLlm, false, 'precondition: a live race')
    assert.equal(opts.skipSmoke, false, 'precondition: the mandatory preflight runs')
    const rec = await runSmokePreflight('coding-swarm-solo', opts)
    const retired = rec.errors.filter(e => e.includes('NO_LLM_RETIRED'))
    assert.deepEqual(
      retired,
      [],
      `live-race preflight ran the engine with no LLM bound: ${JSON.stringify(rec)}`,
    )
  })

  it('smokes on the model profile of the race data dir, and binds no such profile to a no-LLM or playback race', async () => {
    const app = await startLoopbackTarget(false, servers)
    let modelTurns = 0
    const model = await createSynthLlmServer({
      seed: 'arena-smoke-preflight',
      policy: {
        id: 'scripted',
        plan: () => {
          modelTurns += 1
          return finishReply('smoke')
        },
      },
    })
    try {
      const dataDir = tempDir('kovo-arena-smoke-data-', roots)
      await seedEnabledModelProfile(dataDir, { endpoint: model.baseUrlFor('default') })
      const { personasJson } = writeBakeoffSeeds(tempDir('kovo-arena-smoke-seeds-', roots), [
        'bake-app',
      ])
      const race = (...extra: string[]): ArenaOptions =>
        parseArenaArgs([
          ...['--engines', 'coding-swarm-solo', '--apps', 'bake-app'],
          ...['--target-urls', `bake-app=${app.url}`, '--personas-json', personasJson],
          ...['--repo-dirs', `bake-app=${SOURCE_REPO_DIR}`],
          ...['--data-dir', dataDir, ...extra],
        ])

      const noLlm = await runSmokePreflight('coding-swarm-solo', race('--no-llm'))
      assert.equal(noLlm.ok, false)
      assert.match(noLlm.errors.join('\n'), /NO_LLM_RETIRED/)
      const playback = await runSmokePreflight(
        'coding-swarm-solo',
        race('--playback-cassettes', tempDir('kovo-arena-smoke-cassettes-', roots)),
      )
      assert.equal(playback.ok, false)
      // The bound profile is the smoke's inert one, so a $0 race never holds the data dir's (possibly paid) model.
      assert.match(playback.errors.join('\n'), new RegExp(NO_MODEL_PROFILE.name))

      using _env = holdEnv({ KOVO_ALLOW_LOCAL_MODEL: '1' }) // the loopback model of the live race only
      const live = await runSmokePreflight('coding-swarm-solo', race())
      assert.ok(modelTurns > 0, `the live smoke never called the model: ${JSON.stringify(live)}`)
    } finally {
      await model.close()
    }
  })
})
