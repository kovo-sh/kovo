/**
 * Hermetic contract for `scripts/flash-dx-eval.mts` (the live DX micro-eval CLI): spec validation, truncation /
 * malformed-output detection, the four deterministic graders, exact `usage.cost` accounting, `--dry-run` (zero calls),
 * `--help`, and one real-process run against a 127.0.0.1 `/chat/completions` stub. Zero real network calls; every
 * credential and reply is a neutral synthetic string.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import {
  type CompletionRequest,
  type CompletionResult,
  type CliIo,
  decodeChatCompletion,
  main,
  runEval,
  type Transport,
} from '../scripts/flash-dx-eval.mts'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'
import { outputShapeOf, runChecks } from '../scripts/lib/flash-dx-eval-graders.mts'
import {
  type CheckSpec,
  loadSpec,
  parseSpec,
  SpecError,
} from '../scripts/lib/flash-dx-eval-spec.mts'

const SCRIPT = new URL('../scripts/flash-dx-eval.mts', import.meta.url).pathname
const scratch = mkdtempSync(join(tmpdir(), 'flash-dx-eval-test-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const VALID_SCRIPT = "const r = await kovo.http('alice', '/api/items')\nconsole.log(r.status)"
const fenced = (code: string): string => `Here you go:\n\n\`\`\`ts\n${code}\n\`\`\`\n`

const SPEC = {
  arms: [
    { id: 'base', label: 'current card', promptCard: 'CARD-A' },
    { id: 'cand', label: 'candidate card', systemPrompt: 'SYS', promptCard: 'CARD-B' },
  ],
  checks: [{ kind: 'ts-typecheck' }, { kind: 'line-count', max: 5 }],
  scenarios: [
    { id: 'list-items', prompt: 'list items' },
    { id: 'short', prompt: 'be short', checks: [{ kind: 'token-estimate', max: 50 }] },
  ],
}

const ok = (
  text: string,
  costUsd: number | null,
  finishReason: string | null = 'stop',
): CompletionResult => ({
  ok: true,
  text,
  finishReason,
  promptTokens: 10,
  completionTokens: 20,
  costUsd,
})

function capture(transport: CliIo['transport']): { io: CliIo; out: string[]; err: string[] } {
  const out: string[] = []
  const err: string[] = []
  return {
    io: { env: {}, stdout: s => out.push(s), stderr: s => err.push(s), transport },
    out,
    err,
  }
}

describe('flash-dx-eval spec', () => {
  it('accepts a valid spec, inheriting shared checks and defaulting systemPrompt to null', () => {
    const spec = parseSpec(SPEC, null)
    assert.equal(spec.arms[0]!.systemPrompt, null)
    assert.deepEqual(
      spec.scenarios[0]!.checks.map(c => c.kind),
      ['ts-typecheck', 'line-count'],
    )
    assert.deepEqual(spec.scenarios[1]!.checks, [{ kind: 'token-estimate', max: 50 }])
  })

  it('reports every problem at once and refuses ungraded scenarios', () => {
    const bad = {
      arms: [{ id: 'a' }, { id: 'a', label: 'x', promptCard: '' }],
      scenarios: [
        { id: 's', prompt: 'p' },
        { id: 't', prompt: 'p', checks: [{ kind: 'vibes' }] },
      ],
    }
    assert.throws(
      () => parseSpec(bad, null),
      (e: unknown) =>
        e instanceof SpecError &&
        e.problems.some(p => p.includes('arms[0].promptCard')) &&
        e.problems.some(p => p.includes('duplicate id "a"')) &&
        e.problems.some(p => p.includes('scenarios[0]: no checks')) &&
        e.problems.some(p => p.includes('"vibes"')),
    )
  })
})

describe('flash-dx-eval output shape', () => {
  it('fails closed on truncation, abnormal finish, unclosed fences and empty replies', () => {
    const cls = (text: string, fr: string | null): string => {
      const s = outputShapeOf(text, fr)
      return s.kind === 'ok' ? 'ok' : s.failureClass
    }
    assert.equal(cls(fenced('x()'), 'length'), 'truncated')
    assert.equal(cls(fenced('x()'), null), 'abnormal_finish')
    assert.equal(cls(fenced('x()'), 'content_filter'), 'abnormal_finish')
    assert.equal(cls('```ts\nconst a = 1\n', 'stop'), 'unclosed_fence')
    assert.equal(cls('  \n', 'stop'), 'empty_output')
    assert.equal(cls(fenced('x()'), 'stop'), 'ok')
  })

  it('extracts the first TS/JS fence, else the whole reply', () => {
    const two = '```text\nnot code\n```\n```typescript\nconst a = 1\n```'
    assert.deepEqual(outputShapeOf(two, 'stop'), { kind: 'ok', code: 'const a = 1' })
    assert.deepEqual(outputShapeOf('  plain()  ', 'stop'), { kind: 'ok', code: 'plain()' })
  })
})

describe('flash-dx-eval deterministic graders', () => {
  const classes = (checks: CheckSpec[], code: string, text = code): string[] =>
    runChecks(checks, text, code).map(f => f.failureClass)
  const tsc: CheckSpec = { kind: 'ts-typecheck', oracle: null, mode: null }

  it('ts-typecheck runs the host preflight and strict tsc against kovo.d.ts', () => {
    assert.deepEqual(classes([tsc], VALID_SCRIPT), [])
    assert.deepEqual(classes([tsc], "await kovo.httpz('alice', '/x')"), [
      'ts-typecheck:sandbox_api_misuse',
    ])
    assert.deepEqual(classes([tsc], "await kovo.http('alice', '/x'\n"), ['ts-typecheck:syntax'])
    assert.deepEqual(classes([tsc], "const n: number = 'x'"), ['ts-typecheck:tsc'])
  })

  it('ts-typecheck with an oracle runs the --prove preflight (unknown oracle refused)', () => {
    const prove: CheckSpec = { kind: 'ts-typecheck', oracle: 'no_such_oracle_xyz', mode: null }
    const out = classes([prove], VALID_SCRIPT)
    assert.equal(out.length, 1)
    assert.match(out[0]!, /^ts-typecheck:/)
    assert.notEqual(out[0], 'ts-typecheck:tsc')
  })

  it('ast-assert checks callee and identifier presence structurally', () => {
    const check: CheckSpec = {
      kind: 'ast-assert',
      calls: ['kovo.http'],
      forbidCalls: ['fetch'],
      forbidIdentifiers: ['eval'],
    }
    assert.deepEqual(classes([check], VALID_SCRIPT), [])
    assert.deepEqual(classes([check], "await fetch('/x')\nconst e = eval"), [
      'ast-assert:missing_call',
      'ast-assert:forbidden_call',
      'ast-assert:forbidden_identifier',
    ])
    // A mention inside a string or comment is not a call.
    assert.deepEqual(classes([check], "// kovo.http('a')\nconst s = 'kovo.http()'"), [
      'ast-assert:missing_call',
    ])
  })

  it('line-count counts non-blank code lines; token-estimate bounds the reply', () => {
    assert.deepEqual(classes([{ kind: 'line-count', min: 0, max: 2 }], 'a()\n\n\nb()'), [])
    assert.deepEqual(classes([{ kind: 'line-count', min: 3, max: 9 }], 'a()\nb()'), ['line-count'])
    assert.deepEqual(classes([{ kind: 'token-estimate', max: 2 }], 'x', 'abcdefgh'), [])
    assert.deepEqual(classes([{ kind: 'token-estimate', max: 2 }], 'x', 'abcdefghi'), [
      'token-estimate',
    ])
  })
})

describe('flash-dx-eval run + scorecard (stubbed transport)', () => {
  it('sums exact usage.cost, flags missing cost, groups failure classes, and keeps arms blind', async () => {
    const seen: CompletionRequest[] = []
    const replies: Record<string, CompletionResult> = {
      'CARD-A|list items': ok(fenced(VALID_SCRIPT), 0.00125),
      'SYS\n\nCARD-B|list items': ok(fenced(VALID_SCRIPT), null),
      'CARD-A|be short': ok(fenced(VALID_SCRIPT), 0.0005, 'length'),
      'SYS\n\nCARD-B|be short': ok('```ts\nconst a = 1\n', 0.002),
    }
    const transport: Transport = async req => {
      seen.push(req)
      return replies[`${req.system}|${req.user}`]!
    }
    const spec = parseSpec(SPEC, null)
    const report = await runEval(
      spec,
      { model: 'm', trials: 2, concurrency: 3, maxOutputTokens: 99 },
      transport,
    )
    assert.equal(seen.length, 8)
    assert.ok(seen.every(r => r.model === 'm' && r.maxOutputTokens === 99))
    assert.ok(seen.every(r => !r.system.includes('base') && !r.system.includes('cand')))
    // Exact fold of the provider-reported costs in record order (no estimate, no rounding).
    const expected = [0.00125, 0.00125, 0.0005, 0.0005, 0.002, 0.002].reduce((a, b) => a + b, 0)
    assert.equal(report.totalCostUsd, expected)
    assert.equal(report.callsWithoutCost, 2)
    assert.equal(report.transportErrors, 0)
    const byArm = (id: string): boolean[] =>
      report.records.filter(r => r.armId === id).map(r => r.pass)
    assert.deepEqual(byArm('base'), [true, true, false, false])
    assert.deepEqual(byArm('cand'), [true, true, false, false])
    const classes = report.records.flatMap(r => r.failures.map(f => f.failureClass)).sort()
    assert.deepEqual(classes, ['truncated', 'truncated', 'unclosed_fence', 'unclosed_fence'])
  })

  it('main: transport errors exit 2, the scorecard and raw dumps are written', async () => {
    const specPath = join(scratch, 'spec-main.json')
    writeFileSync(specPath, JSON.stringify(SPEC))
    const dump = join(scratch, 'dump-main')
    const outMd = join(scratch, 'card.md')
    let calls = 0
    const transport: Transport = async () =>
      ++calls === 1
        ? { ok: false, error: 'HTTP 503: synthetic outage' }
        : ok(fenced(VALID_SCRIPT), 0.001)
    const { io, out } = capture({ kind: 'injected', transport })
    const argv = [
      '--spec',
      specPath,
      '--trials',
      '1',
      '--concurrency',
      '1',
      '--dump-dir',
      dump,
      '--out',
      outMd,
    ]
    assert.equal(await main(argv, io), 2)
    const card = out.join('\n')
    assert.match(card, /\| A `base` \| current card \| 1\/2 \| 50% \|/)
    assert.match(card, /\| transport_error \| 1 \| A \|/)
    assert.match(card, /Total cost: \$0\.0030/)
    assert.match(card, /Transport errors: 1/)
    assert.equal(readFileSync(outMd, 'utf8'), `${card}\n`)
    assert.equal(readFileSync(join(dump, 'trials.jsonl'), 'utf8').trim().split('\n').length, 4)
    const failures = readFileSync(join(dump, 'failures.jsonl'), 'utf8').trim().split('\n')
    assert.equal(failures.length, 1)
    assert.equal(JSON.parse(failures[0]!).failures[0].failureClass, 'transport_error')
  })

  it('--dry-run validates, prints call count + estimate and sends nothing; --help exits 0', async () => {
    const specPath = join(scratch, 'spec-dry.json')
    writeFileSync(specPath, JSON.stringify(SPEC))
    const never: Transport = async () => assert.fail('dry-run must not call the transport')
    const dry = capture({ kind: 'injected', transport: never })
    const argv = ['--spec', specPath, '--dry-run', '--trials', '3', '--max-output-tokens', '1000']
    assert.equal(
      await main([...argv, '--price-in-per-mtok', '0', '--price-out-per-mtok', '1'], dry.io),
      0,
    )
    const text = dry.out.join('\n')
    assert.match(text, /calls: 12 \(0 sent\)/)
    assert.match(text, /output ceiling: 12000/)
    assert.match(text, /estimated cost: <= \$0\.0120/)
    const help = capture({ kind: 'injected', transport: never })
    assert.equal(await main(['--help'], help.io), 0)
    assert.match(help.out.join('\n'), /--spec <file\.json\|file\.mts>/)
    const bad = capture({ kind: 'injected', transport: never })
    assert.equal(await main(['--spec', specPath, '--trials', '0', '--dry-run'], bad.io), 1)
  })

  it('decodes chat-completions bodies (finish_reason + usage.cost) and refuses a choice-less body', () => {
    const body = {
      choices: [{ message: { content: 'hi' }, finish_reason: 'length' }],
      usage: { prompt_tokens: 3, completion_tokens: 4, cost: 0.0002 },
    }
    assert.deepEqual(decodeChatCompletion(body), {
      ok: true,
      text: 'hi',
      finishReason: 'length',
      promptTokens: 3,
      completionTokens: 4,
      costUsd: 0.0002,
    })
    assert.equal(decodeChatCompletion({ error: 'x' }).ok, false)
  })
})

describe('flash-dx-eval custom graders', () => {
  it('loads a JSON-referenced grader module and a module spec with an inline grader (contract enforced)', async () => {
    writeFileSync(
      join(scratch, 'grader.mjs'),
      "export function grade(i) { return i.code.includes('kovo.http') ? { pass: true } : " +
        "{ pass: false, failureClass: 'no_http', detail: i.scenarioId } }\n",
    )
    const jsonSpec = join(scratch, 'spec-grader.json')
    const scenarios = [{ id: 's', prompt: 'p' }]
    writeFileSync(jsonSpec, JSON.stringify({ arms: SPEC.arms, scenarios, grader: './grader.mjs' }))
    const replies = [fenced(VALID_SCRIPT), fenced('noop()')]
    let n = 0
    const transport: Transport = async () => ok(replies[n++ % 2]!, 0)
    const spec = await loadSpec(jsonSpec)
    const report = await runEval(
      spec,
      { model: 'm', trials: 1, concurrency: 1, maxOutputTokens: 9 },
      transport,
    )
    assert.deepEqual(
      report.records.map(r => r.failures.map(f => f.failureClass)),
      [[], ['grader:no_http']],
    )
    const modSpec = join(scratch, 'spec-inline.mjs')
    const body = JSON.stringify({ arms: SPEC.arms, scenarios })
    writeFileSync(modSpec, `export default { ...${body}, grader: () => ({ verdict: 'yes' }) }\n`)
    const inline = await runEval(
      await loadSpec(modSpec),
      { model: 'm', trials: 1, concurrency: 1, maxOutputTokens: 9 },
      transport,
    )
    assert.ok(inline.records.every(r => r.failures[0]?.failureClass === 'grader_contract'))
  })
})

/** Run the real CLI as a child process (process group torn down by the test's `t.after`). */
async function runCli(
  t: TestContext,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  const { child } = spawnDisposable(t, process.execPath, [SCRIPT, ...args], {
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let stdout = ''
  let stderr = ''
  child.stdout?.on('data', (d: Buffer) => (stdout += d.toString()))
  child.stderr?.on('data', (d: Buffer) => (stderr += d.toString()))
  const code = await new Promise<number | null>(done => child.once('close', c => done(c)))
  return { code, stdout, stderr }
}

describe('flash-dx-eval real process (127.0.0.1 loopback)', () => {
  it('runs end to end with an owner-only credential and exact cost from usage', async t => {
    const dataDir = join(scratch, 'data')
    mkdirSync(join(dataDir, 'credentials'), { recursive: true })
    const credPath = join(dataDir, 'credentials', 'synthetic-profile')
    writeFileSync(credPath, 'synthetic-test-credential\n')
    chmodSync(credPath, 0o600)
    const specPath = join(scratch, 'spec-live.json')
    writeFileSync(specPath, JSON.stringify(SPEC))
    const auths: string[] = []
    const bodies: Array<Record<string, unknown>> = []
    const read = async (req: IncomingMessage): Promise<string> => {
      let s = ''
      for await (const chunk of req) s += String(chunk)
      return s
    }
    const { origin } = await listenDisposable(
      t,
      async (req, res) => {
        auths.push(String(req.headers.authorization))
        bodies.push(JSON.parse(await read(req)) as Record<string, unknown>)
        res.setHeader('content-type', 'application/json')
        const message = { role: 'assistant', content: fenced(VALID_SCRIPT) }
        const usage = { prompt_tokens: 5, completion_tokens: 7, cost: 0.00025 }
        res.end(JSON.stringify({ choices: [{ message, finish_reason: 'stop' }], usage }))
      },
      { host: '127.0.0.1' },
    )
    const outJson = join(scratch, 'report.json')
    const { code, stdout, stderr } = await runCli(
      t,
      [
        ...['--spec', specPath, '--trials', '1', '--base-url', `${origin}/api/v1`],
        ...[
          '--dump-dir',
          join(scratch, 'dump-live'),
          '--out',
          outJson,
          '--model',
          'synthetic/model',
        ],
      ],
      { ...process.env, KOVO_DATA_DIR: dataDir },
    )
    assert.equal(code, 0, stderr)
    assert.ok(!`${stdout}${stderr}`.includes('synthetic-test-credential'))
    assert.match(stdout, /\| A `base` \| current card \| 2\/2 \| 100% \|/)
    assert.match(stdout, /Total cost: \$0\.0010 \(exact provider usage\.cost\)/)
    assert.equal(auths.length, 4)
    assert.ok(auths.every(a => a === 'Bearer synthetic-test-credential'))
    assert.ok(bodies.every(b => b.model === 'synthetic/model' && b.max_tokens === 8000))
    const report = JSON.parse(readFileSync(outJson, 'utf8')) as {
      totalCostUsd: number
      records: unknown[]
    }
    assert.equal(report.records.length, 4)
    assert.equal(
      report.totalCostUsd,
      [0.00025, 0.00025, 0.00025, 0.00025].reduce((a, b) => a + b, 0),
    )
  })

  it('--help exits 0 as a real process', async t => {
    const { code, stdout } = await runCli(t, ['--help'], process.env)
    assert.equal(code, 0)
    assert.match(stdout, /--dry-run/)
  })
})
