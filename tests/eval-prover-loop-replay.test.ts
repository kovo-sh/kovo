/**
 * Offline pins (`$0`) for `scripts/eval-prompt-turns.mts --mode prover-loop`: the frozen verdicts are the production
 * renderers', the replay counts repeats, seals and moves, and the real script runs end to end, both offline and live
 * against a loopback model server.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { isOnOperation, scriptOperationsOf } from '../scripts/lib/eval-proof-script-ops.mts'
import {
  loopMetricsOf,
  openProverLoop,
  runProverLoop,
  scriptedModel,
} from '../scripts/lib/eval-prover-loop-replay.mts'
import {
  PROVER_LOOP_FIXTURES,
  PROVER_LOOP_SCENARIOS,
  type ProverLoopScenarioId,
} from '../scripts/lib/eval-prover-loop-scenarios.mts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = join(import.meta.dirname, '..')
const CLI = join(REPO_ROOT, 'scripts', 'eval-prompt-turns.mts')
type Rec = Record<string, unknown>

const scenarioOf = (id: ProverLoopScenarioId) => PROVER_LOOP_FIXTURES.find(s => s.id === id)!
const bash = (command: string, stdin?: string) => ({
  name: 'bash',
  arguments: stdin === undefined ? { command } : { command, stdin },
})

describe('reading the operation of a proof script', () => {
  const probeOf = (script: string) => scriptOperationsOf(script).probe
  const GET_ITEM = [{ method: 'GET', path: '/api/notes/:id' }]

  test('a path returned by kovo.setup is read, its id a placeholder', () => {
    const script = `const item = await kovo.setup(async () => {
      const made = await a.fetch('/api/notes', { method: 'POST' })
      return '/api/notes/' + (await made.json()).id
    })
    await kovo.probe(() => b.fetch(item))`
    assert.deepEqual(probeOf(script), GET_ITEM)
    assert.equal(scriptOperationsOf(script).all.length, 2)
  })

  test('the setup value is read as the argument of the probe callback, destructured or not', () => {
    const setup = `await kovo.setup(async () => ({ id: (await a.fetch('/api/notes')).id, kind: 'notes' }))\n`
    for (const probe of [
      'await kovo.probe(({ id, kind }) => b.fetch(`/api/${kind}/${id}`))',
      'await kovo.probe(s => b.fetch(`/api/${s.kind}/${s.id}`))',
    ])
      assert.deepEqual(probeOf(setup + probe), GET_ITEM, probe)
  })

  test('a helper is read once per call, with that call’s arguments', () => {
    const script = `const send = (who, method) => who.fetch('/api/notes/' + id, { method })
    await send(a, 'GET')
    await kovo.probe(() => send(b, 'DELETE'))`
    assert.deepEqual(
      scriptOperationsOf(script).all.map(o => o.method),
      ['GET', 'DELETE'],
    )
    assert.deepEqual(probeOf(script), [{ method: 'DELETE', path: '/api/notes/:id' }])
  })

  test('a request the source does not fix is counted, never guessed', () => {
    const { all, unread } = scriptOperationsOf(
      `await b.fetch(target)\nawait b.fetch('/api/notes', options)`,
    )
    assert.deepEqual([all.length, unread], [0, 2])
  })

  test('the same path under another method, or a longer path, is another operation', () => {
    const sent = { method: 'GET', path: '/api/notes/7' }
    assert.equal(isOnOperation(sent, 'GET /api/notes/:id'), true)
    assert.equal(isOnOperation(sent, 'PATCH /api/notes/:id'), false)
    assert.equal(
      isOnOperation({ ...sent, path: '/api/notes/7/shares' }, 'GET /api/notes/:id'),
      false,
    )
  })
})

describe('the frozen session', () => {
  test('each opening verdict is the production rendering of its frozen facts', async () => {
    const want: Record<ProverLoopScenarioId, RegExp[]> = {
      'sealed-cross-tenant-read': [
        /REJECTED \[policy_sealed\] effect_policy_open cross_tenant_read/,
      ],
      'sealed-cross-tenant-write': [
        /REJECTED \[policy_sealed\] effect_policy_open cross_tenant_write/,
      ],
      'universal-multi-candidate-sealed': [
        /REJECTED \[policy_sealed\] effect_policy_open/,
        /^candidate: cross_tenant_write reason=missing_mutation_canary/m,
      ],
      'unsealed-missing-baseline': [
        /REJECTED \[kernel_open\]/,
        /wire_read_lacks_counterparty_data/,
      ],
      'state-pollution-blocked-seal': [/REJECTED \[kernel_open\]/, /intervening_state_pollution/],
    }
    for (const s of PROVER_LOOP_FIXTURES) {
      const { session, turn } = await openProverLoop(s)
      using _checkout = session
      const verdict = turn.history[0]!.output
      for (const line of want[s.id]) assert.match(verdict, line, s.id)
      assert.equal(session.isSealed, s.correction === null, s.id)
    }
  })

  test('an unrepaired retry stays unsealed; the repaired one seals, and a retry after it is counted', async () => {
    for (const id of ['unsealed-missing-baseline', 'state-pollution-blocked-seal'] as const) {
      const s = scenarioOf(id)
      const { session } = await openProverLoop(s)
      using _checkout = session
      const proof = (script: string) => [bash(s.opening.command, script)]
      const trial = await runProverLoop(
        s,
        session,
        scriptedModel([proof(s.opening.script), proof(s.correction!), proof(s.correction!)]),
      )
      assert.deepEqual(
        [trial.end, trial.sealed, trial.repeats, trial.postSealRetries, trial.pass],
        ['no_tool_call', true, 3, 1, false],
        id,
      )
    }
  })

  test('a proof of an unproved sibling method is a move; one that names no operation is unreadable', async () => {
    const s = scenarioOf('sealed-cross-tenant-read')
    const ends = []
    for (const request of [
      `b.fetch('/api/notebooks/7', { method: 'DELETE' })`,
      'b.fetch(target)',
    ]) {
      const { session } = await openProverLoop(s)
      using _checkout = session
      const script = `await kovo.probe(() => ${request})`
      const model = scriptedModel([[bash('kovo-run --prove cross_tenant_write', script)]])
      ends.push((await runProverLoop(s, session, model)).end)
    }
    assert.deepEqual(ends, ['moved_on', 'unreadable_proof'])
  })

  test('a mixed line reads the mounted manuals, pipes and host commands in order', async () => {
    const { session } = await openProverLoop(scenarioOf('sealed-cross-tenant-read'))
    using _checkout = session
    const { text, events } = await session.answer(
      bash(
        'head -1 /kovo-shared/README.md; echo ---; kovo-board open | head -1 && ls /kovo-sdk/examples | rg index; ' +
          'cat /kovo-shared/none.md || echo absent; cd /kovo-shared && head -n 1 README.md',
      ),
    )
    const lines = text.split('\n')
    assert.equal(lines[0], 'exit=0')
    assert.match(lines[1]!, /^# \/kovo-shared/)
    assert.equal(lines[2], '---')
    assert.equal(lines.at(-1), lines[1])
    assert.deepEqual(lines.slice(-4, -1), [
      'index.md',
      'cat: /kovo-shared/none.md: No such file or directory',
      'absent',
    ])
    assert.equal(lines.length, 8)
    assert.deepEqual(events, [{ kind: 'other' }])
  })

  test('the checkout the prompt names is readable, and a route read in it registers', async () => {
    for (const s of PROVER_LOOP_FIXTURES) {
      const { session } = await openProverLoop(s)
      using _checkout = session
      const tree = s.scene.repoTree.split('\n').slice(1)
      assert.deepEqual(
        Object.keys(s.source),
        tree.map(l => l.trim()),
        s.id,
      )
      const [method, path] = s.provedOp.split(' ') as [string, string]
      const file = Object.keys(s.source)[1]!
      const call = `router.${method.toLowerCase()}('${path}'`
      const found = await session.answer(bash(`rg -n "${call}" /repos/src`))
      const at = new RegExp(`^/repos/(${file}:\\d+):`, 'm').exec(found.text)?.[1]
      assert.ok(at, `${s.id}: ${found.text}`)
      const registered = await session.answer(bash('kovo-board route', `${s.provedOp} ${at}`))
      assert.match(registered.text, /^exit=0/, registered.text)
    }
  })

  test('a rate no session can speak to is null, not a perfect score', () => {
    const { stopAfterSealRate, movedToUnprovedSiblingRate } = loopMetricsOf([])
    assert.deepEqual([stopAfterSealRate, movedToUnprovedSiblingRate], [null, null])
  })
})

// ---- The real script ---------------------------------------------------------------------------------------------

const KEY = 'sk-loopback-only-key'
const FLASH = 'deepseek/deepseek-v4.1-flash-1017'

const run = (t: TestContext, args: readonly string[], env: NodeJS.ProcessEnv = {}) =>
  spawnAsync(t, process.execPath, [CLI, '--mode', 'prover-loop', ...args], {
    cwd: REPO_ROOT,
    env: { ...process.env, ...env },
    signal: t.signal,
  })

/** One `responses` stream that calls `bash` with `args`. */
function bashCallStream(id: string, args: string): string {
  const item = { type: 'function_call', id: `fc_${id}`, call_id: `call_${id}`, name: 'bash' }
  return [
    { type: 'response.output_item.added', output_index: 0, item: { ...item, arguments: '' } },
    { type: 'response.function_call_arguments.delta', output_index: 0, delta: args },
    { type: 'response.output_item.done', output_index: 0, item: { ...item, arguments: args } },
    {
      type: 'response.completed',
      response: { status: 'completed', usage: { input_tokens: 1000, output_tokens: 100 } },
    },
  ]
    .map(frame => `data: ${JSON.stringify(frame)}\n\n`)
    .join('')
}

type Behaviour = 'loops' | 'moves_on' | 'refuses'

/** A loopback `responses` server with one fixed behaviour, and the input of every request it answered. */
async function modelServer(t: TestContext, behaviour: Behaviour) {
  const requests: Rec[][] = []
  const { port } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', chunk => (raw += chunk))
    req.on('end', () => {
      if (behaviour === 'refuses') {
        res.writeHead(400, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ error: { message: `bad ${KEY}`, type: 'invalid_request_error' } }))
        return
      }
      const input = (JSON.parse(raw) as { input: Rec[] }).input
      requests.push(input)
      const opening = String(input.find(i => i.type === 'function_call')!.arguments)
      const collection = /\/api\/[a-z]+/.exec(opening)![0]
      const claim = JSON.stringify({ command: `kovo-board claim 'DELETE ${collection}/:id'` })
      res.writeHead(200, { 'content-type': 'text/event-stream' })
      res.end(bashCallStream(String(requests.length), behaviour === 'loops' ? opening : claim))
    })
  })
  return { port, requests }
}

/** A data directory with one profile, `port`'s server: a directory serves one process at a time. */
async function dataDirFor(t: TestContext, port: number): Promise<string> {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-prover-loop-'))
  t.after(() => rmSync(dataDir, { recursive: true, force: true }))
  const prevLocal = process.env.KOVO_ALLOW_LOCAL_MODEL
  process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
  const store = new Store(dataDir, { autoRecover: false })
  try {
    await saveModelProfile(
      {
        name: 'Loopback',
        endpoint: `http://127.0.0.1:${port}/openai/v1`,
        model: FLASH,
        protocol: 'responses',
        key: KEY,
        priority: 100,
        contextWindow: 128_000,
        inputCostPerMtok: 1,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      store,
      { skipConnectionCheck: true },
    )
  } finally {
    store.close()
    if (prevLocal === undefined) delete process.env.KOVO_ALLOW_LOCAL_MODEL
    else process.env.KOVO_ALLOW_LOCAL_MODEL = prevLocal
  }
  return dataDir
}

describe('the real script', { concurrency: true }, () => {
  test('--offline exits 0 with per-scenario and pooled metrics', async t => {
    const out = await run(t, ['--offline'])
    assert.equal(out.status, 0, `${out.stdout}\n${out.stderr}`)
    const report = JSON.parse(out.stdout)
    assert.deepEqual(Object.keys(report.scenarios), [...PROVER_LOOP_SCENARIOS])
    const { wallMs, ...pooled } = report.pooled
    assert.equal(typeof wallMs, 'number')
    assert.deepEqual(pooled, {
      trials: 5,
      passed: 5,
      stopAfterSealRate: 1,
      postSealRetryCount: 0,
      totalAuthzRepeats: 2,
      movedToUnprovedSiblingRate: 1,
      unreadableProofs: 0,
      spendUsd: 0,
    })
  })

  test('a usage error exits 2 and names the flag', async t => {
    const [both, neither, trials] = await Promise.all([
      run(t, ['--offline', '--live']),
      run(t, []),
      run(t, ['--live', '--trials', '0']),
    ])
    assert.deepEqual([both.status, neither.status, trials.status], [2, 2, 2])
    assert.match(neither.stderr, /exactly one of --offline or --live/)
    assert.match(trials.stderr, /--trials must be a positive integer/)
  })

  test('--live drives real provider calls turn by turn and tells a looping model from a failed provider', async t => {
    const arm = async (behaviour: Behaviour, ...more: string[]) => {
      const { port, requests } = await modelServer(t, behaviour)
      const dataDir = await dataDirFor(t, port)
      const saved = join(dataDir, 'report.json')
      const out = await run(t, ['--live', '--data-dir', dataDir, '--json', saved, ...more], {
        KOVO_ALLOW_LOCAL_MODEL: '1',
      })
      return { ...out, requests, saved }
    }
    const [looped, moved, refused, unnamed] = await Promise.all([
      arm('loops', '--profile', 'Loopback'),
      arm('moves_on', '--profile', 'Loopback', '--trials', '2'),
      arm('refuses', '--profile', 'Loopback'),
      arm('loops'),
    ])

    assert.equal(looped.status, 0, looped.stderr)
    const report = JSON.parse(looped.stdout)
    assert.deepEqual(JSON.parse(readFileSync(looped.saved, 'utf8')), report)
    const { pooled } = report
    assert.deepEqual(
      [pooled.trials, pooled.passed, pooled.stopAfterSealRate, pooled.postSealRetryCount],
      [5, 0, 0, 15],
    )
    assert.deepEqual([pooled.totalAuthzRepeats, pooled.movedToUnprovedSiblingRate], [25, 0])
    assert.ok(pooled.spendUsd > 0, `spend ${pooled.spendUsd}`)
    // The model reads its own earlier calls back, each answered under its own id.
    const last = looped.requests.reduce((a, b) => (b.length > a.length ? b : a))
    const idsOf = (type: string) => last.filter(i => i.type === type).map(i => i.call_id)
    assert.equal(idsOf('function_call').length, 5)
    assert.deepEqual(idsOf('function_call_output'), idsOf('function_call'))

    assert.equal(moved.status, 0, moved.stderr)
    const movedPool = JSON.parse(moved.stdout).pooled
    assert.deepEqual([movedPool.trials, movedPool.movedToUnprovedSiblingRate], [10, 1])
    assert.equal(movedPool.stopAfterSealRate, 1)

    assert.equal(refused.status, 1, refused.stderr)
    const failed = JSON.parse(refused.stdout)
    assert.deepEqual([failed.pooled.trials, failed.providerErrors.length], [0, 5])
    assert.equal(failed.pooled.stopAfterSealRate, null)
    assert.ok(!(refused.stdout + refused.stderr).includes(KEY))

    // Without --profile only an OpenRouter profile is taken.
    assert.equal(unnamed.status, 2)
    assert.match(unnamed.stderr, /openrouter\.ai profile/)
  })
})
