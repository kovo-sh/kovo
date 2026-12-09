/**
 * `runCell` port-binding contract (Council #43 W0-05): every engine cell — arena race, experiment smoke, hosted
 * `Execution` — binds its ports through the ONE in-process seam spine:
 *
 *   - `ScopedBrowser`: the shared `bindLiveSeamBrowser` (live-adapters) grant-binds the run's browser, so `rt.browser`
 *     (and the prove host's `kovo.browser`, built from the same `seam.browser`) reaches it — `seam.browser_bound`;
 *     a cell without one fails closed (`seam.in_process.browser_unbound`), never an HTTP GET posing as a render.
 *   - repo: `whitebox` mounts a CoW clone under the project's `/repos` root (`rt.repo` reads it) and removes it on
 *     dispose; `blackbox` binds no repo port.
 *   - LLM: `cassette` hands the engine the seam's own provider port through the cassette observer.
 *   - `run_cell.executions` per cell; `scripts/run-cell.ts` drives the same bindings in a real child process.
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import type {
  InProcessPersonaConfig,
  InProcessRepoBinding,
} from '../src/server/app/in-process-execution-seam.ts'
import { runCell, type RunCellResult, type RunLlmBinding } from '../src/server/app/run-cell.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { KovoEngine, KovoEngineResult } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
process.env.KOVO_SCA_TRIVY = 'off'

const TOKEN = `tok-${randomUUID()}`
const PERSONAS: readonly InProcessPersonaConfig[] = [
  {
    id: 'cell_member',
    tenantId: 'org-a',
    role: 'member',
    privilegeTier: 'low',
    authKind: 'bearer',
    secret: TOKEN,
  },
]
const LAUNCH_REFUSED = 'contract: chromium launch refused'
const UNBOUND = /has no ScopedBrowser bound/

const INERT_PROFILE = {
  name: 'Cell-Contract-Inert',
  endpoint: 'http://127.0.0.1:9/v1',
  model: 'kovo-cell-contract-inert',
  protocol: 'responses' as const,
  key: `sk-cell-${randomUUID().replace(/-/g, '')}`,
  priority: 100,
  enabled: true,
  contextWindow: 128_000,
  maxTokens: 4096,
  thinkingLevel: 'medium' as const,
  roleAffinity: 'tactical' as const,
  inputCostPerMtok: 0,
  cachedInputCostPerMtok: 0,
  outputCostPerMtok: 0,
}

let server: Server
let origin = ''
const dirs: string[] = []

const tempDir = (prefix: string): string => {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(dir)
  return dir
}

/** A tiny white-box checkout (`src/app.ts`). */
function makeRepo(): string {
  const repo = join(tempDir('run-cell-contract-repo-'), 'shop-api')
  mkdirSync(join(repo, 'src'), { recursive: true })
  writeFileSync(join(repo, 'src', 'app.ts'), 'export const marker = "cell-repo-marker"\n')
  return repo
}

before(async () => {
  server = createServer((req, res) => {
    const ok = req.headers.authorization === `Bearer ${TOKEN}`
    res.writeHead(ok ? 200 : 401, { 'content-type': 'application/json' })
    res.end(JSON.stringify(ok ? { id: 'cell_member' } : { error: 'unauthenticated' }))
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})

after(async () => {
  await new Promise<void>(r => server.close(() => r()))
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

/** What the engine observed through `rt` (the seam runtime handed to every engine). */
interface Observed {
  browserError: string
  repoRead: string | null
  llm: unknown
}

function probeEngine(observed: Observed): KovoEngine {
  return {
    id: 'cell-contract-engine',
    async run(rt, cfg): Promise<KovoEngineResult> {
      const swarmRt = rt as MinimalSwarmRuntime
      observed.llm = swarmRt.llm ?? null
      observed.repoRead = swarmRt.repo ? await swarmRt.repo.readSlice('src/app.ts', 1, 1) : null
      try {
        await rt.browser.navigate('cell_member', `${origin}/`)
        observed.browserError = 'navigated'
      } catch (err) {
        observed.browserError = err instanceof Error ? err.message : String(err)
      }
      return {
        engineId: 'cell-contract-engine',
        target: cfg.target,
        confirmedCount: 0,
        nonAuthzConfirmedCount: 0,
        confirmedByOracle: {},
        distinct2xxOps: 0,
        twoXxRate: 0,
        turnsUsed: 0,
        spendUsd: 0,
        elapsedSec: rt.telemetry.elapsedSec(),
      }
    },
  }
}

interface CellCase {
  readonly repo: InProcessRepoBinding
  readonly llm: RunLlmBinding
  readonly withBrowser: boolean
}

async function runContractCell(
  c: CellCase,
): Promise<{ result: RunCellResult; observed: Observed; reposDir: string }> {
  const dir = tempDir('run-cell-contract-')
  const storage = new Store(dir)
  await saveModelProfile(INERT_PROFILE, storage, { skipConnectionCheck: true })
  const runtime = getAppRuntime({ dataDir: dir, store: storage })
  const broker = new RequestBroker({
    storage,
    canaryBroker: runtime.canaryBroker,
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
  })
  // Lazy: constructing never launches Chromium; a visit reaches the injected launcher.
  const launchBrowser = async (): Promise<never> => {
    throw new Error(LAUNCH_REFUSED)
  }
  const browser = new ScopedBrowser(broker, { storage, launchBrowser })
  const observed: Observed = { browserError: '', repoRead: null, llm: undefined }
  try {
    const result = await runCell({
      storage,
      repo: c.repo,
      llm: c.llm,
      services: {
        broker,
        personaAuth: new PersonaAuthManager(),
        canaryBroker: runtime.canaryBroker,
        ...(c.withBrowser ? { browser } : {}),
      },
      engine: probeEngine(observed),
      target: origin,
      environment: 'local-lab',
      capabilityTier: 2,
      goal: 'runCell port-binding contract cell',
      personas: PERSONAS,
      budgetUsd: 1,
      maxDurationMs: 30_000,
      signal: new AbortController().signal,
    })
    const reposDir = projectReposDir(dir, storage.run(result.runId).projectId)
    return { result, observed, reposDir }
  } finally {
    await browser.close()
    await runtime.dispose()
    storage.close()
  }
}

describe('runCell port bindings (arena / smoke / Execution share one spine)', () => {
  it('white-box cell: repo mounted + read via rt.repo, browser bound, mount removed at dispose', async () => {
    const { result, observed, reposDir } = await runContractCell({
      repo: { kind: 'whitebox', repoDir: makeRepo() },
      llm: { kind: 'live' },
      withBrowser: true,
    })
    assert.equal(result.stopReason, 'completed', String(result.error))
    assert.equal(result.hostCounters['run_cell.executions'], 1)
    assert.equal(result.hostCounters['seam.browser_bound'], 1)
    assert.equal(result.hostCounters['seam.in_process.repo_whitebox'], 1)
    assert.equal(result.hostCounters['seam.in_process.browser_unbound'], undefined)
    assert.match(observed.repoRead ?? '', /cell-repo-marker/)
    // The visit reached the bound ScopedBrowser (its launcher), never the unbound fail-closed path.
    assert.doesNotMatch(observed.browserError, UNBOUND)
    assert.match(observed.browserError, new RegExp(LAUNCH_REFUSED))
    assert.equal(existsSync(join(reposDir, 'cell')), false, 'cell repo mount removed at dispose')
  })

  it('black-box cell: no repo port; an unbound browser fails closed', async () => {
    const { result, observed } = await runContractCell({
      repo: { kind: 'blackbox' },
      llm: { kind: 'live' },
      withBrowser: false,
    })
    assert.equal(result.stopReason, 'completed', String(result.error))
    assert.equal(result.hostCounters['run_cell.executions'], 1)
    assert.equal(result.hostCounters['seam.in_process.repo_blackbox'], 1)
    assert.equal(result.hostCounters['seam.in_process.browser_unbound'], 1)
    assert.equal(result.hostCounters['seam.browser_bound'], undefined)
    assert.equal(observed.repoRead, null)
    assert.match(observed.browserError, UNBOUND)
  })

  it('cassette cell: the engine gets the seam provider port through the cassette observer', async () => {
    const wrapped: unknown[] = []
    const marker = { model: 'cassette-observed' }
    const { result, observed } = await runContractCell({
      repo: { kind: 'blackbox' },
      llm: {
        kind: 'cassette',
        mode: 'playback',
        wrap: llm => {
          wrapped.push(llm)
          return llm && Object.assign(Object.create(llm) as typeof llm, marker)
        },
      },
      withBrowser: true,
    })
    assert.equal(result.stopReason, 'completed', String(result.error))
    assert.equal(wrapped.length, 1)
    assert.equal((wrapped[0] as { model?: string } | null)?.model, INERT_PROFILE.model)
    assert.equal((observed.llm as { model?: string }).model, 'cassette-observed')
    assert.equal(result.hostCounters['run_cell.llm_cassette_playback'], 1)
    assert.equal(result.hostCounters['seam.browser_bound'], 1)
  })

  it('a cassette with no bound port fails the cell closed (never a silent no-LLM cell)', async () => {
    const { result } = await runContractCell({
      repo: { kind: 'blackbox' },
      llm: {
        kind: 'cassette',
        mode: 'record',
        wrap: () => {
          throw new Error('contract: no live LLM port bound')
        },
      },
      withBrowser: true,
    })
    assert.equal(result.stopReason, 'engine_error')
    assert.match(result.error ?? '', /no live LLM port bound/)
    assert.equal(result.engine, null)
  })
})

describe('scripts/run-cell.ts white-box + cassette record (real process)', () => {
  it('binds repo, browser and the recording cassette through runCell', async () => {
    const dir = tempDir('run-cell-contract-cli-')
    const storage = new Store(dir)
    await saveModelProfile(INERT_PROFILE, storage, { skipConnectionCheck: true })
    storage.close()
    const cellJson = join(dir, 'cell.json')
    writeFileSync(
      cellJson,
      JSON.stringify({
        target: origin,
        environment: 'local-lab',
        capabilityTier: 2,
        personas: PERSONAS,
      }),
    )
    const cassettes = tempDir('run-cell-contract-cassettes-')
    const args = ['scripts/run-cell.ts', '--cell-json', cellJson, '--data-dir', dir]
    args.push('--duration-sec', '3', '--repo-dir', makeRepo(), '--record-cassettes', cassettes)
    const child = spawn(process.execPath, args, {
      env: { ...process.env, KOVO_DATA_DIR: dir },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', (c: Buffer) => (stdout += c.toString()))
    child.stderr.on('data', (c: Buffer) => (stderr += c.toString()))
    const code = await new Promise<number | null>(r => child.on('close', r))
    const result = JSON.parse(stdout) as Record<string, unknown>
    // The production swarm's first LLM turn hits the refused inert profile: a typed engine error, exit 1.
    assert.equal(result.stopReason, 'engine_error', stderr)
    assert.equal(code, 1)
    assert.equal(result.cassetteMode, 'record')
    assert.match(String(result.cassettePath), /__/)
    const counters = result.hostCounters as Record<string, number>
    assert.equal(counters['run_cell.executions'], 1)
    assert.equal(counters['run_cell.llm_cassette_record'], 1)
    assert.equal(counters['seam.in_process.repo_whitebox'], 1)
    assert.equal(
      counters['seam.browser_bound'],
      1,
      'the app runtime ScopedBrowser binds like Execution',
    )
    assert.doesNotMatch(stdout + stderr, new RegExp(TOKEN), 'persona secret never printed')
  })
})
