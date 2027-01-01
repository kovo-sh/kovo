/**
 * A clean twin whose app races with credentialed personas must bring its own persona source. With `--personas-dir`
 * alone and no `<state>/<twin>/personas.json`, a twin cell that runs anonymous-only never exercises an authenticated
 * surface, so its 0 twin FP is vacuous and must not produce a `WINNER` / exit 0. Drives the real `arena-race` `main()`
 * (arg parsing, persona resolution, persona gate, in-process cells, scorecard, exit code) over loopback targets.
 */
import assert from 'node:assert/strict'
import { cpSync, mkdirSync, writeFileSync } from 'node:fs'
import type { Server } from 'node:http'
import { join } from 'node:path'
import { after, before, describe, it, type TestContext } from 'node:test'

import { main } from '../scripts/arena-race.ts'
import { ArenaUsageError, loadArenaPersonas } from '../scripts/lib/arena-cell-runtime.ts'
import type { KovoEngine } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { STOP_REASON_COUNTER_PREFIX } from '../src/server/engine/coding-swarm/types.ts'
import { registerExperimentEngine } from '../src/server/experiments/registry.ts'
import {
  REST_ROUTE,
  removeAll,
  startLoopbackTarget,
  tempDir,
  type LoopbackTarget,
} from './helpers/arena-bakeoff-loopback.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'

const APP = 'persona-app'
const TWIN = 'persona-app-clean'
const ENGINE = 'twin-persona-source-probe'
const ENV_KEYS = [
  'KOVO_ALLOW_LOCAL_LAB',
  'KOVO_WARM_FARM_META_DIR',
  'KOVO_WARM_FARM_STATE_DIR',
  'KOVO_CONTAINER_SCRATCH_DIR',
] as const

const roots: string[] = []
const servers: Server[] = []
const priorEnv = ENV_KEYS.map(k => [k, process.env[k]] as const)

/** Reads the member list route as `org_a` in every cell, then stops on its budget. */
const engine: KovoEngine = {
  id: ENGINE,
  experimental: true,
  async run(rt, cfg) {
    // An undeclared persona is refused by the broker; the target's own request log is the asserted fact.
    await rt.broker
      .send('org_a', {
        method: 'GET',
        url: new URL(REST_ROUTE, cfg.target).href,
        round: { kind: 'no_round', reason: 'test' },
      })
      .catch((err: unknown) => console.error(`[${ENGINE}] ${cfg.target}: ${String(err)}`))
    rt.telemetry.recordCounter(`${STOP_REASON_COUNTER_PREFIX}usd_budget`)
    return {
      engineId: ENGINE,
      target: cfg.target,
      confirmedCount: 0,
      nonAuthzConfirmedCount: 0,
      confirmedByOracle: {},
      distinct2xxOps: 1,
      twoXxRate: 1,
      turnsUsed: 1,
      spendUsd: 1,
      elapsedSec: 1,
    }
  },
}

before(() => {
  for (const k of ENV_KEYS) delete process.env[k]
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  registerExperimentEngine(
    {
      id: ENGINE,
      owner: 'arena-team',
      createdAt: '2026-12-27T00:00:00Z',
      hypothesis: 'twin persona source probe',
      winMetric: 'authenticated twin request observed',
      killCriterion: 'anonymous-only twin clears the gate',
      status: 'active',
    },
    engine,
  )
})

after(() => {
  for (const s of servers) {
    s.closeAllConnections()
    s.close()
  }
  for (const [k, v] of priorEnv)
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  removeAll(roots)
})

function writePersonas(stateDir: string, name: string, origin: string): void {
  const member = (tenant: string, token: string) => ({
    headers: { authorization: `Bearer ${token}` },
    tenant,
    role: 'member',
  })
  mkdirSync(join(stateDir, name), { recursive: true })
  writeFileSync(
    join(stateDir, name, 'personas.json'),
    JSON.stringify({
      origin,
      personas: {
        org_a: member('org_a', 'tok-bake-org-a'),
        org_b: member('org_b', 'tok-bake-org-b'),
      },
    }),
  )
}

interface Race {
  readonly code: number
  readonly stdout: string
  readonly app: LoopbackTarget
  readonly twin: LoopbackTarget
}

/** One race with `--personas-dir` only; `personaFilesFor` names the targets that get a `personas.json`. */
async function race(t: TestContext, personaFilesFor: readonly string[]): Promise<Race> {
  const app = await startLoopbackTarget(false, servers)
  const twin = await startLoopbackTarget(false, servers)
  const urls: Readonly<Record<string, string>> = { [APP]: app.url, [TWIN]: twin.url }
  const stateDir = tempDir('kovo-twin-persona-state-', roots)
  for (const name of personaFilesFor) writePersonas(stateDir, name, urls[name]!)
  const repos = [APP, TWIN].map(n => {
    const dir = tempDir('kovo-twin-persona-repo-', roots) // a twin may not share its app's checkout
    cpSync(SOURCE_REPO_DIR, dir, { recursive: true })
    return `${n}=${dir}`
  })
  const log = t.mock.method(console, 'log', () => {})
  const code = await main([
    ...['--engines', ENGINE, '--apps', APP, '--twins', TWIN],
    ...['--target-urls', `${APP}=${app.url},${TWIN}=${twin.url}`],
    ...['--personas-dir', stateDir, '--repo-dirs', repos.join(',')],
    ...['--run-dir', tempDir('kovo-twin-persona-run-', roots), '--budget', '1'],
    ...['--no-llm', '--local', '--skip-smoke'],
  ])
  const stdout = log.mock.calls.map(c => c.arguments.join(' ')).join('\n')
  log.mock.restore()
  return { code, stdout, app, twin }
}

/** The cell engine's own authenticated read reached the target (the persona gate only ever probes `/`). */
const authenticated = (t: LoopbackTarget): boolean =>
  t.seen.some(s => s.path === REST_ROUTE && s.tenant === 'org_a')

describe('arena-race clean twin persona source (--personas-dir only)', () => {
  it('a twin with its own personas.json is tested authenticated and clears the twin gate', async t => {
    const r = await race(t, [APP, TWIN])
    assert.equal(authenticated(r.app), true, 'app saw an authenticated request')
    assert.equal(authenticated(r.twin), true, 'twin saw an authenticated request')
    assert.match(r.stdout, new RegExp(`WINNER: ${ENGINE} \\(0 twin FP\\)`))
    assert.equal(r.code, 0)
  })

  it('a twin without its own personas.json never clears the gate anonymous-only', async t => {
    const r = await race(t, [APP])
    t.diagnostic(`exit=${r.code} app=${authenticated(r.app)} twin=${authenticated(r.twin)}`)
    t.diagnostic(r.stdout)
    assert.equal(authenticated(r.twin), false, 'the twin has no credential to send')
    assert.doesNotMatch(r.stdout, /WINNER: twin-persona-source-probe/)
    assert.notEqual(r.code, 0)
    assert.equal(r.code, 2, 'operator misconfiguration')
    assert.equal(r.app.seen.length + r.twin.seen.length, 0, 'refused before any cell ran')
  })

  it('a pair with no personas on either side still races', async t => {
    const r = await race(t, [])
    assert.equal(authenticated(r.app) || authenticated(r.twin), false)
    assert.match(r.stdout, new RegExp(`WINNER: ${ENGINE} \\(0 twin FP\\)`))
    assert.equal(r.code, 0)
  })
})

describe('loadArenaPersonas clean twin pairing', () => {
  const load = (stateDir: string, pairedApp: string | null) =>
    loadArenaPersonas(TWIN, {
      personasJson: null,
      personasDir: stateDir,
      role: {
        kind: 'twin',
        pairedApp: pairedApp === null ? null : { target: pairedApp, targetUrl: null },
      },
      targetUrl: null,
    })

  it('refuses a twin whose own file has no credential while the app has one', () => {
    const stateDir = tempDir('kovo-twin-persona-state-', roots)
    writePersonas(stateDir, APP, 'http://127.0.0.1:1')
    mkdirSync(join(stateDir, TWIN))
    const own = join(stateDir, TWIN, 'personas.json')
    for (const personas of [{}, { guest: { tenant: 'org_a', role: 'member' } }]) {
      writeFileSync(own, JSON.stringify({ personas }))
      assert.throws(
        () => load(stateDir, APP),
        (err: unknown) =>
          err instanceof ArenaUsageError &&
          err.message.includes(TWIN) &&
          !err.message.includes('tok-bake'),
      )
    }
  })

  it('a twin-only race names no app to compare with', () => {
    const stateDir = tempDir('kovo-twin-persona-state-', roots)
    writePersonas(stateDir, APP, 'http://127.0.0.1:1')
    assert.deepEqual(load(stateDir, null), {})
  })
})
