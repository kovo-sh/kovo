/**
 * Vercel AI Gateway profiles + first-class LLM refusal / content-filter telemetry, end to end against a real
 * 127.0.0.1 HTTP server:
 *   - the scan runtime's OpenAI-compatible port meters `llm.refusals`, `llm.finish.<bucket>`, and
 *     `llm.empty_responses` on both wire modes, surfaced on the arena latency summary;
 *   - a chat-completions endpoint that 400s the reasoning knob costs exactly one extra request per run (sticky);
 *   - `scripts/configure-model-pool.ts --vercel` (real process) saves both gateway profiles standalone and key-safe;
 *   - `scripts/preflight-provider-canary.mjs --profile-filter` (real process) dials only the matching profile.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import { listModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { createArenaLlmLatencyMeter } from '../scripts/lib/arena-llm-latency.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const POOL_SCRIPT = join(REPO_ROOT, 'scripts', 'configure-model-pool.ts')
const CANARY_SCRIPT = join(REPO_ROOT, 'scripts', 'preflight-provider-canary.mjs')
const VERCEL_KEY = 'vck-synthetic-gateway-key-0123456789abcdef'

interface SeenRequest {
  readonly path: string
  readonly body: Record<string, unknown>
}

const seen: SeenRequest[] = []
let server: Server
let base = ''
const tmpDirs: string[] = []

function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  tmpDirs.push(dir)
  return dir
}

const chat = (message: Record<string, unknown>, finishReason: string | null) => ({
  model: 'loopback',
  choices: [{ index: 0, message: { role: 'assistant', ...message }, finish_reason: finishReason }],
  usage: { prompt_tokens: 3, completion_tokens: 1 },
})

/** Scenario routing by path prefix; every scenario has its own endpoint (the reasoning cache is per endpoint). */
function respond(path: string, body: Record<string, unknown>, res: ServerResponse): void {
  const json = (status: number, payload: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(payload))
  }
  if (path.startsWith('/chat-refusal/')) {
    return json(200, chat({ content: null, refusal: 'I cannot help with that.' }, 'content_filter'))
  }
  if (path.startsWith('/chat-empty/')) return json(200, chat({ content: '' }, 'stop'))
  if (path.startsWith('/chat-length/')) return json(200, chat({ content: 'partial' }, 'length'))
  if (path.startsWith('/responses-refusal/')) {
    return json(200, {
      model: 'loopback',
      status: 'incomplete',
      incomplete_details: { reason: 'content_filter' },
      output: [{ type: 'message', content: [{ type: 'refusal', refusal: 'No.' }] }],
      usage: { input_tokens: 3, output_tokens: 1 },
    })
  }
  if (path.startsWith('/no-reasoning/')) {
    if ('reasoning' in body) {
      return json(400, {
        error: {
          message: "Unsupported parameter: 'reasoning.effort' is not supported with this model.",
        },
      })
    }
    return json(200, chat({ content: 'ok' }, 'stop'))
  }
  if (path.startsWith('/canary-')) {
    // The canary dials the production streaming provider: answer with a minimal chat-completions SSE "ok".
    res.writeHead(200, { 'content-type': 'text/event-stream' })
    const delta = { choices: [{ index: 0, delta: { role: 'assistant', content: 'ok' } }] }
    const stop = { choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] }
    res.end(`data: ${JSON.stringify(delta)}\n\ndata: ${JSON.stringify(stop)}\n\ndata: [DONE]\n\n`)
    return
  }
  json(404, { error: { message: 'unknown scenario' } })
}

before(async () => {
  server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as Record<
        string,
        unknown
      >
      const path = req.url ?? '/'
      seen.push({ path, body })
      respond(path, body, res)
    })
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})

after(async () => {
  await new Promise<void>(done => server.close(() => done()))
  for (const dir of tmpDirs) rmSync(dir, { recursive: true, force: true })
})

function runtimeFor(scenario: string, protocol: 'responses' | 'chat-completions') {
  return createKovoScanRuntime({
    target: 'http://127.0.0.1:9',
    llmConfig: {
      endpoint: `${base}/${scenario}/v1`,
      model: 'loopback-model',
      protocol,
      apiKey: 'loopback-key',
      inputCostPerMtok: 1,
      cachedInputCostPerMtok: 0.1,
      outputCostPerMtok: 2,
    },
    llmFetchImpl: globalThis.fetch,
  })
}

const turn = { messages: [{ role: 'user' as const, content: 'hi' }] }

describe('LLM refusal / finish telemetry (loopback wire)', () => {
  it('chat-completions refusal + content_filter finish meters refusals and surfaces on the arena summary', async () => {
    const rt = runtimeFor('chat-refusal', 'chat-completions')
    try {
      const meter = createArenaLlmLatencyMeter()
      const out = await meter.wrap(rt.llm!).complete(turn)
      assert.equal(out.finishReason, 'content_filter')
      const counters = rt.counters()
      assert.ok((counters['llm.refusals'] ?? 0) >= 1)
      assert.ok((counters['llm.finish.content_filter'] ?? 0) >= 1)
      assert.equal(counters['llm.empty_responses'], undefined, 'a refusal is not an empty response')
      const s = meter.snapshot(counters)
      assert.equal(s.refusalCount, 1)
      assert.equal(s.contentFilterCount, 1)
      assert.equal(s.emptyResponseCount, 0)
    } finally {
      rt.dispose()
    }
  })

  it('responses refusal part + incomplete content_filter meters the same buckets', async () => {
    const rt = runtimeFor('responses-refusal', 'responses')
    try {
      await rt.llm!.complete(turn)
      const counters = rt.counters()
      assert.equal(counters['llm.refusals'], 1)
      assert.equal(counters['llm.finish.content_filter'], 1)
    } finally {
      rt.dispose()
    }
  })

  it('empty chat-completions answers and length finishes are counted separately', async () => {
    const empty = runtimeFor('chat-empty', 'chat-completions')
    const length = runtimeFor('chat-length', 'chat-completions')
    try {
      await empty.llm!.complete(turn)
      const ec = empty.counters()
      assert.ok((ec['llm.empty_responses'] ?? 0) >= 1)
      assert.equal(ec['llm.finish.stop'], 1)
      assert.equal(ec['llm.refusals'], undefined)
      await length.llm!.complete(turn)
      const s = createArenaLlmLatencyMeter().snapshot(length.counters())
      assert.equal(s.finishLengthCount, 1)
      assert.equal(s.emptyResponseCount, 0)
    } finally {
      empty.dispose()
      length.dispose()
    }
  })

  it('a reasoning-rejecting endpoint costs one 400 per run, not per turn (3 requests for 2 turns)', async () => {
    const rt = runtimeFor('no-reasoning', 'chat-completions')
    try {
      await rt.llm!.complete(turn)
      await rt.llm!.complete(turn)
      const hits = seen.filter(r => r.path.startsWith('/no-reasoning/'))
      assert.equal(hits.length, 3)
      assert.deepEqual(
        hits.map(r => 'reasoning' in r.body),
        [true, false, false],
      )
      assert.equal(rt.counters()['llm.calls'], 2)
    } finally {
      rt.dispose()
    }
  })
})

function runNode(
  args: readonly string[],
  env: NodeJS.ProcessEnv,
): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise(done => {
    execFile(
      process.execPath,
      [...args],
      { cwd: REPO_ROOT, env, encoding: 'utf8' },
      (err, stdout, stderr) => {
        const code = err ? (typeof err.code === 'number' ? err.code : 1) : 0
        done({ code, stdout, stderr })
      },
    )
  })
}

async function seedLoopbackProfiles(dataDir: string): Promise<void> {
  const store = new Store(dataDir, { autoRecover: false })
  try {
    for (const [name, priority] of [
      ['Loopback Canary Alpha', 400],
      ['Loopback Canary Beta', 350],
    ] as const) {
      await saveModelProfile(
        {
          name,
          endpoint: `${base}/${name === 'Loopback Canary Alpha' ? 'canary-alpha' : 'canary-beta'}/v1`,
          model: 'loopback-model',
          protocol: 'chat-completions',
          key: `loopback-${priority}-secret-key`,
          priority,
        },
        store,
        { skipConnectionCheck: true },
      )
    }
  } finally {
    store.close()
  }
}

describe('Vercel AI Gateway profiles (real-process CLIs)', () => {
  it('configure-model-pool --vercel saves both gateway profiles standalone, idempotently, key-safe', async () => {
    const dataDir = tempDir('kovo-vercel-pool-')
    const home = tempDir('kovo-vercel-home-')
    // A default Morph fixture key exists: a standalone --vercel run must still leave the Morph tier alone.
    mkdirSync(join(home, '.config', 'guardian-fixtures'), { recursive: true })
    writeFileSync(
      join(home, '.config', 'guardian-fixtures', 'morph.key'),
      'sk-morph-fixture-key-999\n',
      {
        mode: 0o600,
      },
    )
    await seedLoopbackProfiles(dataDir)
    const env = {
      ...process.env,
      HOME: home,
      VERCEL_AI_GATEWAY_API_KEY: VERCEL_KEY,
      KOVO_DATA_DIR: dataDir,
    }

    const missing = await runNode([POOL_SCRIPT, '--vercel', '--data-dir', dataDir], {
      ...env,
      VERCEL_AI_GATEWAY_API_KEY: '',
    })
    assert.equal(missing.code, 1)
    assert.match(missing.stderr, /VERCEL_AI_GATEWAY_API_KEY to be set/)

    // Twice: the second run updates in place (still exactly one profile per preset).
    for (let i = 0; i < 2; i += 1) {
      const run = await runNode([POOL_SCRIPT, '--vercel', '--data-dir', dataDir], env)
      assert.equal(run.code, 0, run.stderr)
      assert.ok(
        !run.stdout.includes(VERCEL_KEY) && !run.stderr.includes(VERCEL_KEY),
        'key never printed',
      )
      assert.match(run.stdout, /Upserted: 2 \| Skipped: 2 \| Total profiles: 4/)
    }

    const store = new Store(dataDir, { autoRecover: false })
    try {
      const profiles = listModelProfiles(store)
      assert.deepEqual(profiles.map(p => `${p.priority}:${p.name}`).sort(), [
        '350:Loopback Canary Beta',
        '400:Loopback Canary Alpha',
        '50:Vercel AI Gateway Ergo 1.0',
        '50:Vercel AI Gateway Muse Ember 1.1',
      ])
      const gateway = profiles.filter(p => p.name.startsWith('Vercel AI Gateway'))
      assert.deepEqual(gateway.map(p => [p.endpoint, p.protocol, p.model]).sort(), [
        ['https://ai-gateway.vercel.sh/v1', 'chat-completions', 'amazon/ergo-1.0'],
        ['https://ai-gateway.vercel.sh/v1', 'chat-completions', 'meta/muse-ember-1.1'],
      ])
      const ergo = gateway.find(p => p.model === 'amazon/ergo-1.0')!
      assert.deepEqual(
        [ergo.inputCostPerMtok, ergo.outputCostPerMtok, ergo.cachedInputCostPerMtok],
        [1, 3, 0.03],
      )
    } finally {
      store.close()
    }
    const credDir = join(dataDir, 'credentials')
    for (const file of readdirSync(credDir)) {
      assert.equal(statSync(join(credDir, file)).mode & 0o077, 0, `${file} is owner-only`)
    }
  })

  it('preflight-provider-canary --profile-filter dials only the matching profile', async () => {
    const dataDir = tempDir('kovo-vercel-canary-')
    await seedLoopbackProfiles(dataDir)
    const env = { ...process.env, KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_DATA_DIR: dataDir }
    const before = seen.length
    const run = await runNode(
      [CANARY_SCRIPT, '--data-dir', dataDir, '--profile-filter', 'canary beta', '--json'],
      env,
    )
    assert.equal(run.code, 0, run.stderr)
    const hits = seen.slice(before).map(r => r.path)
    assert.deepEqual(hits, ['/canary-beta/v1/chat/completions'])
    assert.match(run.stdout, /Loopback Canary Beta/)
    assert.doesNotMatch(run.stdout, /Loopback Canary Alpha/)

    const none = await runNode(
      [CANARY_SCRIPT, '--data-dir', dataDir, '--profile-filter', 'no-such-gateway'],
      env,
    )
    assert.equal(none.code, 1)
    assert.match(none.stdout, /no_enabled_profiles/)
    assert.equal(seen.length, before + 1, 'an unmatched filter dials nothing')
  })
})
