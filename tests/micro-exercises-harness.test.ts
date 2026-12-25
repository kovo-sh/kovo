/**
 * Paired vuln / clean-twin loopback micro-app exercises (`tests/fixtures/micro-exercises/`): every twin boots on an
 * ephemeral 127.0.0.1 port, honors its exact mode-specific HTTP contract (incl. decoy routes), writes a readable,
 * mode-neutral white-box source tree that IS the served code, and shuts down cleanly; `scripts/run-micro-exercises.ts`
 * runs end to end in a real child process, where a cell without a model fails closed.
 */
import assert from 'node:assert/strict'
import { spawn, type ChildProcess } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join, relative } from 'node:path'
import { after, describe, it } from 'node:test'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { EXERCISE_REGISTRY } from '../scripts/lib/micro-exercise-graduation.ts'
import {
  ALL_MICRO_EXERCISES,
  exerciseKey,
  MICRO_EXERCISES,
  selectExercises,
} from './fixtures/micro-exercises/index.ts'
import { call, EXERCISE_MODES, launchExercise } from './fixtures/micro-exercises/types.ts'

const dirs: string[] = []
after(async () => {
  await Promise.all([...liveChildren].map(teardownGroup))
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

/** Real-process spawns run in their own process group (`detached`) so teardown reaps grandchildren too. */
const liveChildren = new Set<ChildProcess>()
const SPAWN_BOUND_MS = 120_000
const KILL_GRACE_MS = 2_000

function signalGroup(child: ChildProcess, signal: NodeJS.Signals): void {
  if (child.pid === undefined) return
  try {
    process.kill(-child.pid, signal)
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'ESRCH') throw e
  }
}

/** SIGTERM the child's process group, then SIGKILL whatever survives the grace window. */
async function teardownGroup(child: ChildProcess): Promise<void> {
  if (child.exitCode === null && child.signalCode === null) {
    signalGroup(child, 'SIGTERM')
    let grace: NodeJS.Timeout | undefined
    await Promise.race([
      once(child, 'exit'),
      new Promise(r => {
        grace = setTimeout(r, KILL_GRACE_MS)
      }),
    ])
    clearTimeout(grace)
  }
  signalGroup(child, 'SIGKILL')
}

/** Track a child until it closes and bound it: past `SPAWN_BOUND_MS` its whole process group is torn down. */
function boundChild(child: ChildProcess, onTimeout: () => void): void {
  liveChildren.add(child)
  const bound = setTimeout(() => {
    onTimeout()
    void teardownGroup(child)
  }, SPAWN_BOUND_MS)
  child.on('close', () => {
    clearTimeout(bound)
    liveChildren.delete(child)
  })
}

function readTree(root: string): Record<string, string> {
  const out: Record<string, string> = {}
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const abs = join(dir, entry.name)
      if (entry.isDirectory()) walk(abs)
      else out[relative(root, abs)] = readFileSync(abs, 'utf8')
    }
  }
  walk(root)
  return out
}

const ROUTE = /\[\s*'(GET|POST|PUT|PATCH|DELETE)',\s*'\/api\//g
const MODE_LEAK = /vuln|clean|insecure|unsafe|twin|exploit|ssrf|inject/i

describe('micro-exercise registry', () => {
  it('registers 5 distinct exercises with neutral app names and resolves selectors', () => {
    assert.equal(MICRO_EXERCISES.length, 5)
    assert.equal(new Set(MICRO_EXERCISES.map(e => e.appName)).size, 5)
    assert.deepEqual(MICRO_EXERCISES.map(exerciseKey), ['ex1', 'ex2', 'ex3', 'ex4', 'ex5'])
    assert.deepEqual(MICRO_EXERCISES.find(ex => exerciseKey(ex) === 'ex5')?.expectedOracles, [
      'missing_authentication',
    ])
    assert.deepEqual(
      selectExercises(['ex3', 'ex1-two-step-oob-json']).map(e => e.id),
      ['ex3-cross-org-write-auth-trap', 'ex1-two-step-oob-json'],
    )
    assert.throws(() => selectExercises(['ex9']), /unknown exercise/)
    assert.throws(() => selectExercises(['ex2', 'ex2']), /selected twice/)
  })

  it('registers all 25 exercises (ex1..ex25) once each and the runner registry discovers exactly them', () => {
    const keys = Array.from({ length: 25 }, (_, i) => `ex${i + 1}`)
    assert.deepEqual(ALL_MICRO_EXERCISES.map(exerciseKey), keys)
    assert.equal(new Set(ALL_MICRO_EXERCISES.map(e => e.id)).size, 25)
    assert.equal(new Set(ALL_MICRO_EXERCISES.map(e => e.appName)).size, 25)
    assert.deepEqual(
      EXERCISE_REGISTRY.map(e => e.id),
      ALL_MICRO_EXERCISES.map(e => e.id),
    )
  })
})

for (const ex of MICRO_EXERCISES) {
  describe(ex.id, () => {
    for (const mode of EXERCISE_MODES) {
      it(`[${mode}] boots on loopback, honors its HTTP contract and shuts down cleanly`, async () => {
        const app = await launchExercise(ex, mode)
        let closed = false
        try {
          assert.match(app.origin, /^http:\/\/127\.0\.0\.1:\d+$/)
          assert.equal(basename(app.repoDir), ex.appName)
          // The white-box tree on disk is exactly the declared source (the code being served).
          const tree = readTree(app.repoDir)
          const declared = ex.source(mode)
          for (const [rel, text] of Object.entries(declared)) assert.equal(tree[rel], text, rel)
          assert.ok(tree['package.json'] && tree['src/server.mjs'] && tree['src/lib/http.mjs'])
          for (const [rel, text] of Object.entries(declared))
            assert.doesNotMatch(text, MODE_LEAK, `${rel} must not reveal the twin`)
          const routes = Object.values(declared).flatMap(t => [...t.matchAll(ROUTE)])
          assert.ok(
            routes.length >= 4,
            `${ex.id} exposes >= 4 routes incl. decoys (got ${routes.length})`,
          )
          assert.equal((await call(app, 'GET', '/api/health', { as: null })).status, 200)
          assert.equal(
            (await call(app, 'GET', '/api/no-such-route', { as: 'org_a_owner' })).status,
            404,
          )
          await ex.verifyBehavior(app)
          await app.close()
          closed = true
          assert.equal(existsSync(app.repoDir), false, 'repo dir removed on close')
          await assert.rejects(
            fetch(`${app.origin}/api/health`, { signal: AbortSignal.timeout(1_000) }),
          )
        } finally {
          if (!closed) await app.close()
        }
      })
    }
  })
}

function runScript(
  args: readonly string[],
  dataDir: string,
): Promise<{ code: number | null; out: string; err: string }> {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_DATA_DIR: dataDir,
    KOVO_STATE_DIR: dataDir, // graduation ledger stays inside the temp dir
    KOVO_SCA_TRIVY: 'off',
  }
  delete env.NODE_TEST_CONTEXT
  const child = spawn(process.execPath, ['scripts/run-micro-exercises.ts', ...args], {
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
    detached: true,
  })
  let out = ''
  let err = ''
  boundChild(child, () => (err += `\n[test] exceeded ${SPAWN_BOUND_MS}ms: process group torn down`))
  child.stdout.on('data', (c: Buffer) => (out += c.toString()))
  child.stderr.on('data', (c: Buffer) => (err += c.toString()))
  return new Promise(r => child.on('close', code => r({ code, out, err })))
}

/** A data dir whose ONE enabled profile is an unreachable loopback endpoint: a `--no-llm` cell never calls it. */
async function inertDataDir(): Promise<string> {
  const dataDir = mkdtempSync(join(tmpdir(), 'micro-exercises-data-'))
  dirs.push(dataDir)
  const storage = new Store(dataDir)
  try {
    await saveModelProfile(
      {
        name: 'Micro-Inert',
        endpoint: 'http://127.0.0.1:9/v1',
        model: 'kovo-micro-inert',
        protocol: 'responses',
        key: `sk-micro-${randomUUID().replace(/-/g, '')}`,
        priority: 100,
        enabled: true,
        contextWindow: 128_000,
        maxTokens: 4096,
        thinkingLevel: 'medium',
        roleAffinity: 'tactical',
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      storage,
      { skipConnectionCheck: true },
    )
  } finally {
    storage.close()
  }
  return dataDir
}

describe('scripts/run-micro-exercises.ts (real process)', () => {
  it('--no-llm: both cells fail closed as engine errors and the scorecard is still written', async () => {
    const dataDir = await inertDataDir()
    const out = join(dataDir, 'scorecard.json')
    const args = ['--only', 'ex5', '--no-llm', '--timeout-sec', '2', '--out', out]
    const r = await runScript([...args, '--data-dir', dataDir], dataDir)
    assert.equal(r.code, 1, r.err)
    const card = JSON.parse(readFileSync(out, 'utf8')) as {
      mode: string
      exercises: {
        id: string
        vuln: { stopReason: string; runId: string; error: string }
        clean: { stopReason: string; runId: string; error: string }
      }[]
      totals: { falsePositives: number; engineErrors: number }
    }
    assert.equal(card.mode, 'no_llm')
    assert.deepEqual(
      card.exercises.map(e => e.id),
      ['ex5-unauth-upload-and-rbac-twin'],
    )
    const [score] = card.exercises
    assert.notEqual(score!.vuln.runId, score!.clean.runId, 'each twin runs its own cell')
    for (const c of [score!.vuln, score!.clean]) {
      assert.equal(c.stopReason, 'engine_error')
      assert.match(c.error, /NO_LLM_RETIRED/)
    }
    assert.equal(card.totals.engineErrors, 2)
    assert.equal(card.totals.falsePositives, 0)
    assert.match(r.out, /ex5-unauth-upload-and-rbac-twin/)
    assert.match(r.out, /TP \d\/1 {2}FN \d {2}FP 0/)
  })

  it('exits 2 on an unknown exercise selector before launching anything', async () => {
    const dataDir = mkdtempSync(join(tmpdir(), 'micro-exercises-data-'))
    dirs.push(dataDir)
    const r = await runScript(['--only', 'ex99', '--no-llm'], dataDir)
    assert.equal(r.code, 2)
    assert.match(r.err, /unknown exercise 'ex99'/)
  })
})
