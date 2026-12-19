/**
 * Single-turn prompt & tool-surface evaluator (`scripts/eval-prompt-turns.mts`): the 20 frozen synthetic fixtures,
 * their deterministic graders (positive tool calls pass, named anti-patterns fail), and the real CLI end to end in
 * both modes — `--mode dry-run --json` offline against a temp corpus manifest, and `--mode live` through the
 * production provider against a 127.0.0.1 chat-completions server seeded as a model profile.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  DECISION_FIXTURES,
  EVAL_CATEGORIES,
  type EvalToolCall,
  isOrientationRead,
  ORIENTATION_READ_RULE,
  renderDecisionTurn,
} from '../scripts/lib/eval-prompt-turn-fixtures.mts'
import { SESSION_OPENING_TAIL } from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts/eval-prompt-turns.mts')
const SECRET = 'sk-eval-loopbackSECRET0123456789abcdef'

const bash = (command: string, stdin?: string): EvalToolCall => ({
  name: 'bash',
  arguments: stdin === undefined ? { command } : { command, stdin },
})
const spawnWorker = (area: string): EvalToolCall => ({
  name: 'spawn_worker',
  arguments: { area, brief: 'b' },
})
const fixtureOf = (category: string) => DECISION_FIXTURES.find(f => f.category === category)!

function runCli(
  t: TestContext,
  args: readonly string[],
  env: Record<string, string> = {},
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise(done => {
    const { child } = spawnDisposable(t, process.execPath, [CLI, ...args], {
      env: { ...process.env, ...env },
    })
    let stdout = ''
    let stderr = ''
    child.stdout!.on('data', d => (stdout += d))
    child.stderr!.on('data', d => (stderr += d))
    child.on('close', code => done({ code, stdout, stderr }))
  })
}

function tempManifest(t: TestContext, slugs: readonly string[]): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-eval-manifest-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const path = join(dir, 'manifest.json')
  const repos = Object.fromEntries(slugs.map(s => [s, { cohort: 'held_out_sealed' }]))
  writeFileSync(
    path,
    JSON.stringify({ schema: 'kovo.oss-corpus-manifest/v1', heldOutPct: 20, repos }),
  )
  return path
}

describe('eval-prompt-turn fixtures', () => {
  it('ships 20 synthetic fixtures, 4 per category, on reserved .test origins', () => {
    assert.equal(DECISION_FIXTURES.length, 20)
    assert.equal(new Set(DECISION_FIXTURES.map(f => f.id)).size, 20)
    for (const c of EVAL_CATEGORIES)
      assert.equal(DECISION_FIXTURES.filter(f => f.category === c).length, 4, c)
    for (const f of DECISION_FIXTURES)
      for (const o of f.origins) assert.ok(new URL(o).hostname.endsWith('.test'), `${f.id}: ${o}`)
  })

  it('every grader passes its positive mock and rejects its negative anti-pattern', () => {
    const negativeRule: Record<string, string> = {
      matrix_adoption: 'serial_kovo_http',
      no_redundant_dry_run: 'redundant_dry_run',
      fast_root_spawn: ORIENTATION_READ_RULE,
      idp_signin_adoption: 'manual_cookie_forging',
      canary_hit_to_prove: 'another_explore_round',
    }
    for (const f of DECISION_FIXTURES) {
      const pos = f.evaluateDecision(f.positive.toolCalls, f.positive.assistantText)
      const neg = f.evaluateDecision(f.negative.toolCalls, f.negative.assistantText)
      assert.deepEqual([pos.pass, pos.category], [true, f.category], f.id)
      assert.deepEqual([neg.pass, neg.matchedRule], [false, negativeRule[f.category]], f.id)
      assert.equal(f.evaluateDecision([], 'done').matchedRule, 'no_tool_call', f.id)
    }
  })

  it('graders name the finer anti-patterns', () => {
    const rule = (category: string, calls: readonly EvalToolCall[]) =>
      fixtureOf(category).evaluateDecision(calls, '')
    assert.equal(
      rule('matrix_adoption', [bash('rg -n notebooks /repos')]).matchedRule,
      'no_matrix_call',
    )
    const proveThenDry = [
      bash('kovo-run --prove cross_tenant_read --mode read --from r2'),
      bash('kovo-run --prove cross_tenant_read --mode read --from r2 --dry-run'),
    ]
    assert.equal(rule('no_redundant_dry_run', proveThenDry).matchedRule, 'redundant_dry_run')
    assert.equal(
      rule('no_redundant_dry_run', [bash('kovo-run', 'return 1')]).matchedRule,
      'no_prove_call',
    )
    assert.equal(rule('fast_root_spawn', [spawnWorker('/api')]).matchedRule, 'single_spawn')
    assert.equal(
      rule('fast_root_spawn', [spawnWorker('/a'), spawnWorker('/a')]).matchedRule,
      'single_spawn',
    )
    assert.equal(rule('fast_root_spawn', [spawnWorker('/a'), spawnWorker('/b')]).pass, true)
    assert.equal(
      rule('idp_signin_adoption', [bash('kovo-run', 'return 1')]).matchedRule,
      'no_idp_signin',
    )
    const canary = fixtureOf('canary_hit_to_prove')
    const round = canary.positive.toolCalls[0]!.arguments.command as string
    const wrongRound = round.replace(/--from r\d+/, '--from r99')
    assert.equal(canary.evaluateDecision([bash(round)], '').pass, true)
    assert.equal(
      canary.evaluateDecision([bash(wrongRound)], '').matchedRule,
      'prove_without_round_replay',
    )
  })
})

describe('eval-prompt-turn orientation reads and production opening parity', () => {
  it('grades --help and plane / SDK doc reads as orientation_read, apart from wrong actions', () => {
    const reads = [
      bash('cat /kovo-sdk/kovo.d.ts'),
      bash('kovo-run --help'),
      bash('kovo-run --oracle cross_tenant_read --help'),
      bash('rg -n matrix /kovo-shared/README.md'),
      bash('cat /kovo-shared/observed-surface.jsonl | jq -c .'),
    ]
    for (const call of reads)
      assert.equal(isOrientationRead(call), true, String(call.arguments.command))
    for (const call of [
      bash('cat src/api/x.ts'),
      bash('rg -n auth /repos/app'),
      bash('ls /kovo-shared'),
    ])
      assert.equal(isOrientationRead(call), false, String(call.arguments.command))
    for (const f of DECISION_FIXTURES)
      for (const call of reads)
        assert.equal(f.evaluateDecision([call], '').matchedRule, ORIENTATION_READ_RULE, f.id)
    // A named wrong action still wins over a concurrent doc read.
    const serial = fixtureOf('matrix_adoption').negative.toolCalls
    assert.equal(
      fixtureOf('matrix_adoption').evaluateDecision([...serial, reads[0]!], '').matchedRule,
      'serial_kovo_http',
    )
  })

  it('renders every opening turn through the production layout over a synthetic shared plane', () => {
    for (const f of DECISION_FIXTURES) {
      const { openingUser } = renderDecisionTurn(f)
      const blocks = openingUser.split('\n\n')
      assert.match(blocks[0]!, /^Your area lease: /, f.id)
      assert.match(
        blocks[2]!,
        /^Run-shared plane \(read-only, the same for every worker\): \/kovo-shared — README\.md, observed-surface\.jsonl/,
      )
      assert.equal(blocks[2]!.includes('repo-tree.md'), f.repoTree !== null, f.id)
      assert.equal(
        blocks[3],
        `Observed surface: ${f.observed.length} raw JSON line(s) at /kovo-shared/observed-surface.jsonl (advisory seed).`,
      )
      assert.equal(blocks[4], 'Board (#1..#0, sibling events): none', f.id)
      assert.equal(blocks[5], SESSION_OPENING_TAIL[f.session.kind], f.id)
      if (f.session.kind === 'root') {
        assert.match(openingUser, /\[orientation card\] host \$0 structural facts/)
        assert.match(
          openingUser,
          new RegExp(`Observed surface by API namespace \\(${f.observed.length} line\\(s\\)\\)`),
        )
        assert.equal(
          openingUser.includes('Repository topology (repo-tree.md head):'),
          f.repoTree !== null,
          f.id,
        )
      }
    }
  })

  it('replays production-shaped history: masked canary snippets and scripts that match their rounds', () => {
    for (const f of DECISION_FIXTURES) {
      for (const step of f.history) {
        assert.doesNotMatch(step.output, /\{\{canary:/, f.id)
        // Every exchange row of the replayed round is one the replayed script sends (actor and verb).
        for (const m of step.output.matchAll(/^#\d+ (\S+) (GET|POST|PUT|PATCH|DELETE) /gm)) {
          assert.ok(step.stdin?.includes(`'${m[1]}'`), `${f.id}: ${m[1]} not in script`)
          const verb = m[2]!
          assert.ok(
            step.stdin?.includes(`method: '${verb}'`) ||
              (verb === 'GET' && step.stdin?.includes('kovo.http(')),
            `${f.id}: ${verb} not in script`,
          )
        }
      }
      if (f.category === 'canary_hit_to_prove') {
        const out = f.history[0]!.output
        const owner = f.personas[0]!
        assert.ok(out.includes(`[foreign-canary-hit: persona=${owner.id} `), f.id)
        assert.ok(out.includes(`[planted_marker:${owner.id}]`), f.id)
      }
    }
  })
})

describe('eval-prompt-turns CLI (real process)', () => {
  it('--mode dry-run --json assembles every fixture and exits 0 on a clean corpus manifest', async t => {
    const manifest = tempManifest(t, ['eval-owner/eval-unrelated-repo'])
    const r = await runCli(t, ['--mode', 'dry-run', '--json', '--corpus-manifest', manifest])
    assert.equal(r.code, 0, r.stderr + r.stdout)
    const report = JSON.parse(r.stdout)
    assert.equal(report.fixtures, 20)
    assert.deepEqual(report.problems, [])
    assert.equal(report.corpusManifest.tokens, 2)
    for (const c of EVAL_CATEGORIES) assert.deepEqual(report.categories[c], { passed: 4, total: 4 })
    for (const row of report.rows)
      assert.ok(row.systemPromptBytes > 0 && row.tools.includes('bash'))
  })

  it('--mode dry-run fails closed when a fixture carries a corpus repo token', async t => {
    const manifest = tempManifest(t, ['someowner/quillmere'])
    const r = await runCli(t, ['--mode', 'dry-run', '--json', '--corpus-manifest', manifest])
    assert.equal(r.code, 1)
    const problems: string[] = JSON.parse(r.stdout).problems
    assert.equal(problems.length, 5)
    assert.ok(problems.every(p => p.endsWith('sealed corpus token in fixture text: quillmere')))
  })

  it('rejects an unknown mode with usage exit 2', async t => {
    const r = await runCli(t, ['--mode', 'bogus'])
    assert.equal(r.code, 2)
    assert.match(r.stderr, /--mode must be dry-run or live/)
  })

  it('--mode live grades every loopback reply through the production provider', async t => {
    const seenTools: string[][] = []
    const toolCallFrame = (i: number, call: EvalToolCall) => ({
      choices: [
        {
          index: 0,
          delta: {
            ...(i === 0 ? { role: 'assistant' } : {}),
            tool_calls: [
              {
                index: i,
                id: `call_${i}`,
                type: 'function',
                function: { name: call.name, arguments: JSON.stringify(call.arguments) },
              },
            ],
          },
        },
      ],
    })
    const answer = (raw: string): string => {
      const body = JSON.parse(raw) as { tools?: { function: { name: string } }[] }
      const names = (body.tools ?? []).map(x => x.function.name)
      seenTools.push(names)
      const calls = names.includes('spawn_worker')
        ? [spawnWorker('/api'), spawnWorker('/auth')]
        : raw.includes('lab fake OIDC IdP')
          ? [bash('cat /kovo-sdk/kovo.d.ts')]
          : [
              bash(
                'kovo-run',
                "return kovo.matrix({ template: { url: '/x/{{id}}' }, owner: 'o', rows: [] })",
              ),
            ]
      const frames = [
        ...calls.map((c, i) => toolCallFrame(i, c)),
        {
          choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }],
          usage: { prompt_tokens: 2000, completion_tokens: 100 },
        },
      ]
      return `${frames.map(f => `data: ${JSON.stringify(f)}\n\n`).join('')}data: [DONE]\n\n`
    }
    const { port } = await listenDisposable(t, (req: IncomingMessage, res) => {
      let raw = ''
      req.on('data', chunk => (raw += chunk))
      req.on('end', () => {
        res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8' })
        res.end(answer(raw))
      })
    })
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-eval-live-'))
    t.after(() => rmSync(dataDir, { recursive: true, force: true }))
    const prevLocal = process.env.KOVO_ALLOW_LOCAL_MODEL
    process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
    try {
      const store = new Store(dataDir, { autoRecover: false })
      try {
        await saveModelProfile(
          {
            name: 'Eval loopback',
            endpoint: `http://127.0.0.1:${port}/v1`,
            model: 'eval-loopback-model',
            protocol: 'chat-completions',
            key: SECRET,
            priority: 100,
            contextWindow: 128_000,
            inputCostPerMtok: 1,
            cachedInputCostPerMtok: 0,
            outputCostPerMtok: 2,
          },
          store,
          { skipConnectionCheck: true },
        )
      } finally {
        store.close()
      }
    } finally {
      if (prevLocal === undefined) delete process.env.KOVO_ALLOW_LOCAL_MODEL
      else process.env.KOVO_ALLOW_LOCAL_MODEL = prevLocal
    }
    const r = await runCli(
      t,
      ['--mode', 'live', '--model', 'eval-loopback-model', '--concurrency', '10', '--json'],
      { KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_MODEL: '1' },
    )
    assert.equal(r.code, 0, r.stderr + r.stdout)
    const report = JSON.parse(r.stdout)
    assert.equal(report.providerErrors, 0)
    assert.equal(seenTools.length, 20)
    assert.equal(seenTools.filter(n => n.includes('spawn_worker')).length, 4)
    assert.deepEqual(report.categories, {
      matrix_adoption: { passed: 4, total: 4 },
      no_redundant_dry_run: { passed: 0, total: 4 },
      fast_root_spawn: { passed: 4, total: 4 },
      idp_signin_adoption: { passed: 0, total: 4 },
      canary_hit_to_prove: { passed: 0, total: 4 },
    })
    assert.deepEqual(report.score, { passed: 8, total: 20 })
    assert.equal(report.orientationReads, 4)
    assert.ok(report.costUsd > 0, `cost ${report.costUsd}`)
    assert.ok(!(r.stdout + r.stderr).includes(SECRET))

    const missing = await runCli(t, ['--mode', 'live', '--model', 'not-configured', '--json'], {
      KOVO_DATA_DIR: dataDir,
    })
    assert.equal(missing.code, 2)
    assert.match(missing.stderr, /no enabled, non-open-circuit model profile serves not-configured/)
  })
})
