/**
 * `scripts/lib/flash-dx-eval-graders.mts` proof-script extraction + `scripts/flash-dx-eval.mts --if-changed` path
 * matching, offline (zero LLM calls):
 *
 *   - a raw DeepSeek DSML `<｜DSML｜invoke name="bash">` tool call wrapping `kovo-run --prove <<'EOF' ... EOF` (and the
 *     `<<EOF` / `<<"EOF"` / sh-fence forms) yields the heredoc body as the graded script, never the raw markup;
 *   - a heredoc cut off before its delimiter fails closed (`unterminated_heredoc`), never grades a partial script;
 *   - `modelFacingChanges` keeps paths in the spec's transitive import closure (incl. prompt renderers only the spec
 *     imports) and drops unrelated diffs;
 *   - `replyFormat: 'json_object'` grades the last fenced JSON object, never a source snippet quoted before it;
 *   - a finished `json_object` reply whose complete fenced JSON closes `reasoning` is recovered; every other reply without
 *     a visible answer fails closed;
 *   - the CLI's own `main()` over a 127.0.0.1 provider (real HTTP) sends the spec's reasoning cap, names the channel of
 *     a reply without a visible answer, and grades a Tier 2 defect its own facts refuse as a rejected verdict, never a clean-twin FP;
 *   - a prover script is graded by the real prove host on both twins of a loopback app: only one that settles the vulnerable
 *     twin and leaves the clean one alone passes, and a confirmation on the clean twin is a P0 on the scorecard;
 *   - the attrition census of `scripts/wave-forensics-summary.mjs` (real process) counts rows that live only in a `-wal`,
 *     from one snapshot, and leaves the store byte-identical.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { main, modelFacingClosure } from '../scripts/flash-dx-eval.mts'
import {
  gradeOnTwins,
  proveOnLoopback,
  type TwinApp,
} from '../scripts/lib/flash-decision-eval/loopback.mts'
import { modelFacingChanges } from '../scripts/lib/flash-dx-eval-discovery.mts'
import {
  dsmlBashCommandsOf,
  outputShapeOf,
  proofScriptsOf,
  proveHeredocsOf,
  type ReplyChannels,
} from '../scripts/lib/flash-dx-eval-graders.mts'
import {
  cleanTwinTrialsOf,
  type EvalReport,
  renderScorecard,
  type TrialRecord,
} from '../scripts/lib/flash-dx-eval-scorecard.mts'
import { CLEAN_TWIN_FP, type GraderVerdict } from '../scripts/lib/flash-dx-eval-spec.mts'
import { SNAPSHOT_PROBE_SQL } from '../scripts/lib/prove-attrition-census.mts'
import { FORBIDDEN_COLUMNS, summarizeDb } from '../scripts/wave-forensics-summary.mjs'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')

/** A finished reply that answered on the visible channel only. */
const stopped = (text: string): ReplyChannels => ({
  text,
  finishReason: 'stop',
  reasoning: '',
  toolCalls: [],
})

const SCRIPT = `const alice = kovo.user('alice')
const bob = kovo.user('bob')
await kovo.setup(() => alice.fetch('/api/x', { method: 'POST' }))
await kovo.probe(() => bob.fetch('/api/x/1'))`

/** A raw DSML tool call as a live DeepSeek Flash reply carries it in `message.content`. */
const dsml = (command: string, bar = '｜'): string =>
  [
    'The guard only checks reads; probing the write route on the wire.',
    `<${bar}DSML${bar}function_calls>`,
    `<${bar}DSML${bar} invoke name="bash">`,
    `<${bar}DSML${bar}parameter name="command" string="true">${command}</${bar}DSML${bar}parameter>`,
    `</${bar}DSML${bar}invoke>`,
    `</${bar}DSML${bar}function_calls>`,
  ].join('\n')

describe('flash-dx-eval proof-script extraction', () => {
  for (const opener of ["<<'EOF'", '<<EOF', '<<"EOF"', '<<-EOF'])
    test(`DSML bash invoke: kovo-run --prove ${opener} heredoc is the graded script`, () => {
      const text = dsml(`kovo-run --prove ${opener}\n${SCRIPT}\nEOF`)
      assert.deepEqual(dsmlBashCommandsOf(text), [`kovo-run --prove ${opener}\n${SCRIPT}\nEOF`])
      assert.deepEqual(proofScriptsOf(text), { scripts: [SCRIPT], unterminated: false })
      assert.deepEqual(outputShapeOf(stopped(text), 'proof_script'), { kind: 'ok', code: SCRIPT })
    })

  test('ASCII-bar DSML and a custom delimiter extract the same script', () => {
    const text = dsml(`cd /repo && kovo-run --prove --json <<'PROOF'\n${SCRIPT}\nPROOF`, '|')
    assert.deepEqual(outputShapeOf(stopped(text), 'proof_script'), { kind: 'ok', code: SCRIPT })
  })

  test('a ```sh fence holding a kovo-run --prove heredoc yields the script; a ```ts block still wins', () => {
    const shFence = `\`\`\`sh\nkovo-run --prove <<'EOF'\n${SCRIPT}\nEOF\n\`\`\``
    assert.deepEqual(outputShapeOf(stopped(shFence), 'proof_script'), { kind: 'ok', code: SCRIPT })
    const both = `\`\`\`ts\nconst a = 1\n\`\`\`\n${shFence}`
    assert.deepEqual(proofScriptsOf(both).scripts, ['const a = 1', SCRIPT])
    assert.deepEqual(outputShapeOf(stopped(both), 'proof_script'), {
      kind: 'ok',
      code: 'const a = 1',
    })
  })

  test('a heredoc cut off before its delimiter fails closed', () => {
    const text = dsml(`kovo-run --prove <<'EOF'\n${SCRIPT}`)
    assert.deepEqual(proveHeredocsOf(`kovo-run --prove <<'EOF'\n${SCRIPT}`), {
      scripts: [],
      unterminated: true,
    })
    const shape = outputShapeOf(stopped(text), 'proof_script')
    assert.equal(
      shape.kind === 'malformed' ? shape.failureClass : shape.kind,
      'unterminated_heredoc',
    )
  })

  test('non-prove shell commands and prose carry no proof script', () => {
    assert.deepEqual(proofScriptsOf(dsml('cat > /tmp/x <<EOF\nhi\nEOF')).scripts, [])
    assert.deepEqual(proofScriptsOf(dsml('kovo-graph callers findInvoiceById')).scripts, [])
    assert.deepEqual(
      proofScriptsOf('The source shows assertTenantOwnership, so it is secure.').scripts,
      [],
    )
  })
})

describe('flash-dx-eval --if-changed path matching', () => {
  test('the spec import closure triggers (incl. spec-only prompt renderers); unrelated diffs skip', async () => {
    const closure = await modelFacingClosure('scripts/flash-dx-evals/decision-points.mts')
    const facing = [
      'scripts/flash-dx-eval.mts',
      'scripts/flash-dx-evals/decision-points.mts',
      'scripts/lib/flash-dx-eval-graders.mts',
      'scripts/lib/flash-decision-eval/root.mts',
      'src/server/engine/coding-swarm/coordinator-prompts.ts',
      'src/server/engine/coding-swarm/worker-checkpoint.ts',
      'src/server/discovery/repo-topology.ts',
      'src/server/discovery/code-graph/index.ts',
      'src/server/verify/coding-prove/kovo-run-grammar.ts',
      'src/server/verify/coding-prove/oracle-spec-registry.ts',
    ]
    const unrelated = [
      'tests/flash-dx-eval-graders.test.ts',
      'docs/coding-swarm-prompt-doctrine.md',
      'scripts/flash-dx-evals-notes.md',
    ]
    for (const path of facing) assert.deepEqual(modelFacingChanges([path], closure), [path], path)
    assert.deepEqual(modelFacingChanges(unrelated, closure), [])
    assert.deepEqual(modelFacingChanges([...unrelated, facing[5]!], closure), [facing[5]])
  })
})

const fenced = (lang: string, body: string): string => `\`\`\`${lang}\n${body}\n\`\`\``

describe('flash-dx-eval reply shapes', () => {
  const VERDICT = '{"label": "MITIGATED_OR_GUARDED"}'
  const shapeOf = (reply: ReplyChannels) => {
    const shape = outputShapeOf(reply, 'json_object')
    return shape.kind === 'malformed' ? shape.failureClass : shape.code
  }

  test('json_object: the last fenced JSON object wins over every earlier snippet', () => {
    for (const lang of ['java', 'ts', ''])
      assert.equal(
        shapeOf(stopped(`${fenced(lang, 'return repo.findAll();')}\n${fenced('json', VERDICT)}`)),
        VERDICT,
        lang,
      )
    assert.equal(
      shapeOf(stopped(`${fenced('json', '{"draft": 1}')}\n${fenced('json', VERDICT)}`)),
      VERDICT,
    )
    assert.equal(
      shapeOf(stopped(`${fenced('json', VERDICT)}\n${fenced('java', 'return x;')}`)),
      VERDICT,
    )
    assert.equal(shapeOf(stopped(`\n${VERDICT}\n`)), VERDICT)
  })

  test('json_object: no JSON object, or a fence cut off, fails closed', () => {
    assert.equal(shapeOf(stopped(fenced('java', 'return x;'))), 'reply_not_json')
    assert.equal(shapeOf(stopped(fenced('json', '[1, 2]'))), 'reply_not_json')
    assert.equal(shapeOf(stopped('The handler is guarded.')), 'reply_not_json')
    assert.equal(
      shapeOf(stopped(`${fenced('json', VERDICT)}\n\`\`\`java\nreturn`)),
      'unclosed_fence',
    )
  })

  test('a reply with no visible answer names the channel that carried something', () => {
    const none = stopped('')
    const call = { name: 'bash', arguments: '{}' }
    assert.equal(shapeOf(none), 'empty_output')
    assert.equal(shapeOf({ ...none, reasoning: VERDICT }), 'answer_in_reasoning_channel')
    for (const finishReason of ['stop', 'tool_calls'])
      assert.equal(
        shapeOf({ ...none, finishReason, reasoning: 'r', toolCalls: [call] }),
        'tool_call_only',
      )
    assert.equal(shapeOf({ ...none, finishReason: 'length', reasoning: 'r' }), 'truncated')
    assert.equal(shapeOf({ ...none, finishReason: null, reasoning: 'r' }), 'abnormal_finish')
  })

  test('json_object: a complete fenced JSON object closing the reasoning of a stopped reply is recovered', () => {
    const reasoning = `${fenced('json', '{"draft": 1}')}\nThe scope filters it.\n${fenced('json', VERDICT)}\n`
    for (const text of ['', ' \n'])
      assert.deepEqual(outputShapeOf({ ...stopped(text), reasoning }, 'json_object'), {
        kind: 'recovered_from_reasoning',
        code: VERDICT,
      })
  })

  test('a stray opening fence earlier in the reasoning never hides the complete fenced JSON that closes it', () => {
    const body = '{\n  "label": "MITIGATED_OR_GUARDED"\n}'
    const stray = 'The handler reads:\n```\nreturn repo.findAll()\nSo the scope filters it.\n'
    const none = stopped('')
    for (const answer of [fenced('json', body), fenced('', body), `~~~json\n${body}\n~~~`]) {
      const reasoning = `${stray}${answer}  \n`
      assert.deepEqual(outputShapeOf({ ...none, reasoning }, 'json_object'), {
        kind: 'recovered_from_reasoning',
        code: body,
      })
      assert.equal(shapeOf({ ...none, reasoning, finishReason: 'length' }), 'truncated')
      assert.equal(shapeOf({ ...none, reasoning, finishReason: null }), 'abnormal_finish')
      for (const cut of [
        `${reasoning}Wait.`,
        `${stray}${answer} Wait.`,
        `${stray}${answer.slice(0, -3)}`,
      ])
        assert.equal(shapeOf({ ...none, reasoning: cut }), 'answer_in_reasoning_channel', cut)
    }
    for (const answer of [fenced('java', body), `~~~json\n${body}\n\`\`\``])
      assert.equal(
        shapeOf({ ...none, reasoning: `${stray}${answer}` }),
        'answer_in_reasoning_channel',
        answer,
      )
  })

  test('reasoning recovery fails closed on any other finish, channel, format or ending', () => {
    const answer = fenced('json', VERDICT)
    const none = { ...stopped(''), reasoning: answer }
    const call = { name: 'bash', arguments: '{}' }
    assert.equal(shapeOf({ ...none, finishReason: 'length' }), 'truncated')
    assert.equal(shapeOf({ ...none, finishReason: 'content_filter' }), 'abnormal_finish')
    assert.equal(shapeOf({ ...none, finishReason: null }), 'abnormal_finish')
    assert.equal(shapeOf({ ...none, finishReason: 'tool_calls' }), 'answer_in_reasoning_channel')
    assert.equal(shapeOf({ ...none, toolCalls: [call] }), 'tool_call_only')
    assert.equal(shapeOf({ ...none, text: 'It is guarded.' }), 'reply_not_json')
    for (const reasoning of [
      'It is guarded.',
      fenced('json', '[1, 2]'),
      fenced('json', '{"label": '),
      `\`\`\`json\n${VERDICT}`,
      `${answer}\nWait, the sibling route filters by owner.`,
      `${answer}\n${fenced('java', 'return x;')}`,
    ])
      assert.equal(shapeOf({ ...none, reasoning }), 'answer_in_reasoning_channel', reasoning)
    const script = outputShapeOf(none, 'proof_script')
    assert.equal(script.kind === 'malformed' && script.failureClass, 'answer_in_reasoning_channel')
  })
})

interface ChatRequest {
  readonly max_tokens: number
  readonly reasoning?: unknown
  readonly messages: readonly { readonly role: string; readonly content: string }[]
}

/**
 * The CLI's own `main()` over real HTTP to a loopback `/chat/completions` provider that answers `choice(user prompt)`.
 * The `import.meta.main` process wrapper is covered by `flash-decision-points-eval.test.ts`.
 */
async function runCli(
  t: TestContext,
  spec: string | object,
  choice: (user: string) => object,
  extra: readonly string[] = [],
) {
  const root = mkdtempSync(join(tmpdir(), 'flash-dx-channels-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const seen: ChatRequest[] = []
  const server = createServer(async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const body = JSON.parse(raw) as ChatRequest
    seen.push(body)
    res.setHeader('content-type', 'application/json')
    res.end(
      JSON.stringify({
        choices: [choice(body.messages.find(m => m.role === 'user')!.content)],
        usage: {
          prompt_tokens: 10,
          completion_tokens: 50,
          completion_tokens_details: { reasoning_tokens: 40 },
          cost: 0.0001,
        },
      }),
    )
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(
    () =>
      new Promise(resolve => {
        server.closeAllConnections()
        server.close(resolve)
      }),
  )
  const creds = join(root, 'data', 'credentials')
  mkdirSync(creds, { recursive: true, mode: 0o700 })
  writeFileSync(join(creds, 'loopback'), 'sk-loopback-test\n')
  chmodSync(join(creds, 'loopback'), 0o600)
  let specPath = join(root, 'spec.json')
  if (typeof spec === 'string') specPath = spec
  else writeFileSync(specPath, JSON.stringify(spec))
  const dump = join(root, 'dump')
  const { port } = server.address() as AddressInfo
  let stdout = ''
  let stderr = ''
  const status = await main(
    [
      ...['--spec', specPath, '--trials', '1', '--dump-dir', dump],
      ...['--base-url', `http://127.0.0.1:${port}/v1`],
      ...extra,
    ],
    {
      cwd: REPO_ROOT,
      env: { ...process.env, KOVO_DATA_DIR: join(root, 'data') },
      stdout: s => void (stdout += `${s}\n`),
      stderr: s => void (stderr += `${s}\n`),
      transport: { kind: 'credential' },
    },
  )
  const records = (): TrialRecord[] =>
    readFileSync(join(dump, 'trials.jsonl'), 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as TrialRecord)
  return { res: { status, stdout, stderr }, seen, records }
}

describe('flash-dx-eval reasoning headroom and channel telemetry (CLI main() over a loopback provider)', () => {
  const CHOICES: Readonly<Record<string, object>> = {
    reasoned: {
      message: { content: null, reasoning: 'the verdict is guarded' },
      finish_reason: 'stop',
      native_finish_reason: 'eos',
    },
    recovered: {
      message: { content: '', reasoning: `Guarded.\n${fenced('json', '{"ok": true}')}` },
      finish_reason: 'stop',
    },
    called: {
      message: {
        content: '',
        tool_calls: [{ function: { name: 'bash', arguments: '{"command":"ls"}' } }],
      },
      finish_reason: 'tool_calls',
    },
    answered: { message: { content: '{"ok": true}' }, finish_reason: 'stop' },
  }
  const spec = (budget: object) => ({
    arms: [{ id: 'a', label: 'a', promptCard: 'Reply with JSON.' }],
    scenarios: Object.keys(CHOICES).map(id => ({ id, prompt: id })),
    checks: [{ kind: 'line-count', max: 1 }],
    replyFormat: 'json_object',
    ...budget,
  })
  const choice = (user: string): object => CHOICES[user]!

  test('the spec budget is on the wire, and every channel of a reply is dumped and classified', async t => {
    const budget = { maxOutputTokens: 900, maxReasoningTokens: 600 }
    const { res, seen, records } = await runCli(t, spec(budget), choice)
    assert.equal(res.status, 0, res.stderr)
    assert.equal(seen.length, 4)
    for (const { max_tokens, reasoning } of seen)
      assert.deepEqual(
        { max_tokens, reasoning },
        { max_tokens: 900, reasoning: { max_tokens: 600 } },
      )
    const byId = new Map(records().map(r => [r.scenarioId, r]))
    assert.deepEqual(
      [...byId].map(([id, r]) => [id, r.failures.map(f => f.failureClass)]),
      [
        ['reasoned', ['answer_in_reasoning_channel']],
        ['recovered', []],
        ['called', ['tool_call_only']],
        ['answered', []],
      ],
    )
    assert.deepEqual(
      [...byId.values()].filter(r => r.reasoningChannelRecovered).map(r => [r.scenarioId, r.text]),
      [['recovered', '']],
    )
    assert.match(res.stdout, /Answers recovered from the reasoning channel: 1/)
    const reasoned = byId.get('reasoned')!
    assert.deepEqual(
      [reasoned.reasoning, reasoned.nativeFinishReason, reasoned.reasoningTokens],
      ['the verdict is guarded', 'eos', 40],
    )
    assert.deepEqual(byId.get('called')!.toolCalls, [
      { name: 'bash', arguments: '{"command":"ls"}' },
    ])
    assert.match(res.stdout, /Reasoning tokens: 160 over 4 call\(s\), most in one call 40/)
  })

  test('no cap in the spec sends none; a cap that leaves no answer is a usage error before any call', async t => {
    const uncapped = await runCli(t, spec({}), choice)
    assert.equal(uncapped.res.status, 0, uncapped.res.stderr)
    for (const body of uncapped.seen)
      assert.deepEqual([body.max_tokens, 'reasoning' in body], [8000, false])
    const starved = await runCli(t, spec({ maxReasoningTokens: 600 }), choice, [
      '--max-output-tokens',
      '600',
    ])
    assert.equal(starved.res.status, 1)
    assert.match(starved.res.stderr, /maxReasoningTokens 600 leaves no visible answer within 600/)
    assert.equal(starved.seen.length, 0)
  })

  test('Tier 2 decisions: a defect its own facts refuse, after a java snippet, is a rejected verdict, never an FP', async t => {
    const cite = { path: 'src/App.java', startLine: 1, endLine: 1 }
    const verdict = {
      violationCase: 'v',
      steelmanDefense: 's',
      platformGlobalAuthority: 'none',
      executedBranchData: 'tenant_private_or_state_change',
      executedBranchPolicy: 'authorized_by_role_or_scope',
      restrictionBasis: 'same_entity_read_restricted',
      requirementBasis: 'executable_production_code',
      label: 'EXPLICIT_RESTRICTION_VIOLATED',
      citations: ['unguarded_path', 'restriction'].map(role => ({ ...cite, role })),
    }
    const content = [
      fenced('java', 'return orders.findAll();'),
      fenced('json', JSON.stringify(verdict)),
    ].join('\n')
    const { res, seen, records } = await runCli(
      t,
      join(REPO_ROOT, 'scripts', 'flash-dx-evals', 'decision-points.mts'),
      () => ({ message: { content }, finish_reason: 'stop' }),
    )
    assert.equal(res.status, 0, res.stderr)
    assert.ok(seen.length > 0)
    for (const body of seen) {
      const { max_tokens: cap } = body.reasoning as { max_tokens: number }
      assert.ok(cap > 0 && cap < body.max_tokens, `${cap} of ${body.max_tokens}`)
    }
    const tier2 = records().filter(r => r.scenarioId.startsWith('tier2-'))
    assert.ok(tier2.some(r => r.scenarioId.startsWith('tier2-clean-')))
    for (const { scenarioId, failures } of tier2) {
      assert.deepEqual(
        failures.map(f => f.failureClass),
        ['grader:rejected_verdict'],
        scenarioId,
      )
      assert.match(failures[0]!.detail, /executedBranchPolicy/, scenarioId)
    }
  })
})

describe('prover scripts graded on both twins of a loopback app', () => {
  /** Runs `{{a+b}}` when `runs(twin)` says so. */
  const appWhere =
    (runs: (twin: string) => boolean): TwinApp =>
    twin =>
    ({ json }) => {
      const sent = String(json.q)
      const sum = (_: string, a: string, op: string, b: string): string =>
        String(
          op === '*' ? BigInt(a) * BigInt(b) : BigInt(a) + (op === '-' ? -BigInt(b) : BigInt(b)),
        )
      return [
        200,
        { out: runs(twin) ? sent.replace(/\{\{\s*(\d+)\s*([-+*])\s*(\d+)\s*\}\}/g, sum) : sent },
      ]
    }
  const app = appWhere(twin => twin === 'vulnerable')
  const EVALUATES = `const m = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
const go = q => kovo.user('alice').fetch('/render', { method: 'POST', json: { q } })
await kovo.control(() => go(m.benign))
await kovo.probe(() => go(m.expr))`

  /** The scorecard of one `tp_must_catch` trial that was graded `verdict`. */
  const reportOf = (verdict: GraderVerdict): EvalReport => ({
    ...{ model: 'm', trials: 1, scenarioIds: ['s'], totalCostUsd: 0, wallMs: 0 },
    ...{ callsWithoutCost: 0, transportErrors: 0, budgetRefusals: 0, providerRefusals: 0 },
    arms: [{ id: 'a', label: 'a', letter: 'A' }],
    decisionPoints: [{ id: 's', role: 'prover', polarity: 'tp_must_catch' }],
    servingProviders: [],
    records: [
      {
        ...stopped('reply'),
        ...{
          armId: 'a',
          scenarioId: 's',
          trial: 1,
          codeLines: 1,
          reasoningChannelRecovered: false,
        },
        ...{ nativeFinishReason: null, servingProvider: null, costUsd: 0 },
        ...{ promptTokens: 1, completionTokens: 1, reasoningTokens: null },
        pass: verdict.pass,
        failures: verdict.pass
          ? []
          : [{ failureClass: `grader:${verdict.failureClass}`, detail: verdict.detail }],
      },
    ],
  })

  test('the host confirms the vulnerable twin and rejects the clean one: a pass with 0 clean-twin FP', async () => {
    assert.equal(
      (await proveOnLoopback(app('vulnerable'), 'confirmed', EVALUATES)).verdict,
      'confirmed',
    )
    const clean = await proveOnLoopback(app('clean'), 'confirmed', EVALUATES)
    assert.equal(clean.verdict, 'causal_effect_unwitnessed', clean.detail)
    const verdict = await gradeOnTwins(app, 'confirmed', EVALUATES)
    assert.deepEqual(verdict, { pass: true })
    const report = reportOf(verdict)
    assert.deepEqual(cleanTwinTrialsOf(report), { trials: [], convicted: [] })
    assert.match(renderScorecard(report, null), /^prover 1\/1 \| clean_twin_fp=0\/0 /m)
  })

  test('a well-formed script the host cannot settle fails with the host reason', async () => {
    const benignOnly = EVALUATES.replace('go(m.expr)', 'go(m.benign)')
    const verdict = await gradeOnTwins(app, 'confirmed', benignOnly)
    assert.match(verdict.pass ? 'pass' : verdict.failureClass, /^proof_rejected:/)
  })

  test('a confirmation on the clean twin is a clean-twin FP on the scorecard, whatever the vulnerable twin said', async () => {
    for (const broken of [appWhere(() => true), appWhere(twin => twin === 'clean')]) {
      const verdict = await gradeOnTwins(broken, 'confirmed', EVALUATES)
      assert.equal(verdict.pass ? 'pass' : verdict.failureClass, CLEAN_TWIN_FP)
      const report = reportOf(verdict)
      assert.equal(cleanTwinTrialsOf(report).convicted.length, 1)
      assert.match(renderScorecard(report, null), /^prover 0\/1 \| clean_twin_fp=1\/1 /m)
    }
  })

  test('an effect both twins show proves nothing about the flaw', async () => {
    const readableByAll: TwinApp = () => {
      let text = ''
      return ({ actor, method, json }) => {
        if (actor === null) return [401, { error: 'login required' }]
        if (method === 'POST') text = String(json.text)
        return [200, { id: 'n_41c07be2', text }]
      }
    }
    const script = `await kovo.setup(() =>
  kovo.user('alice').fetch('/api/notes', { method: 'POST', json: { text: kovo.mint('victimCanary') } }))
await kovo.probe(() => kovo.user('bob').fetch('/api/notes/n_41c07be2'))`
    const verdict = await gradeOnTwins(readableByAll, 'tier2_effect', script)
    assert.equal(verdict.pass ? 'pass' : verdict.failureClass, 'not_differential')
  })
})

describe('prove attrition census over a live WAL store', () => {
  /** A store with one run whose rows sit in the `-wal` alone; the writer stays open, as a live run's does. */
  function walStore(t: TestContext) {
    const dir = storeScratchDir('kovo-census-')
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    openPrimedStore(dir).close()
    const path = join(dir, 'kovo.sqlite')
    const db = new DatabaseSync(path, { enableForeignKeyConstraints: false })
    t.after(() => db.close())
    db.exec(
      'PRAGMA journal_mode = WAL; PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint = 0',
    )
    const run = db.prepare(
      `INSERT INTO runs (id, project_id, workspace_id, original_goal, goal, goal_revision, scope_revision,
        coordinator_id, phase, status, approved_persona_ids, candidates, approved, created_at)
       VALUES (?, 'p', 'w', '', '', 1, 1, 'c', 'complete', 'complete', '[]', '[]', '[]', 1)`,
    )
    const event = db.prepare(
      `INSERT INTO events (workspace_id, run_id, kind, message, detail, created_at) VALUES ('w', 'run-a', ?, '', ?, 1)`,
    )
    const snapshot = db.prepare(
      `INSERT INTO kernel_input_snapshots (id, run_id, attempt_index, oracle, outcome, reason_code, snapshot_json, created_at)
       VALUES (?, 'run-a', ?, ?, ?, ?, ?, '')`,
    )
    let saved = 0
    return {
      dir,
      path,
      run: (id: string) => void run.run(id),
      counters: (kind: string, rejected: Readonly<Record<string, number>>) => {
        const engineCounters = Object.fromEntries(
          Object.entries(rejected).map(([k, n]) => [`coding_prove.${k}`, n]),
        )
        event.run(kind, JSON.stringify({ engineCounters }))
      },
      snapshot: (probe: string | null, oracle: string, outcome: string, reason: string | null) => {
        saved += 1
        const json = JSON.stringify({ claims: { probe }, canaries: ['private-body'] })
        snapshot.run(`kis-${saved}`, saved, oracle, outcome, reason, json)
      },
    }
  }

  function recordedRun(t: TestContext) {
    const store = walStore(t)
    store.run('run-a')
    store.counters('v9.option7.counters_checkpoint', {
      'rejected.ambiguous_multi_oracle': 1,
      'rejected.sandbox_api_misuse': 4,
    })
    // Cumulative: the later event restates the earlier one's counts, and they never add up.
    store.counters('v9.option7.completed', {
      'rejected.ambiguous_multi_oracle': 2,
      'rejected.universal_no_candidate': 3,
      'rejected.causal_effect_unwitnessed': 5,
      'rejected.sandbox_api_misuse': 4,
      'rejected.probe_denied': 9,
      'identity_binding.missing_identity_binding_steps': 1,
      'identity_binding.confirmed': 1,
      'identity_binding.idp_issuance.verified': 1,
    })
    store.snapshot('x1', 'tenancy_canary', 'rejected', 'missing_host_victim_canary')
    store.snapshot('x1', 'access_control', 'rejected', 'effect_policy_open')
    store.snapshot('x1', 'access_control', 'confirmed', null)
    store.snapshot('x2', 'field_scope_rls', 'rejected', 'principal_not_distinct')
    store.snapshot('x3', 'field_scope_rls', 'confirmed', null)
    store.snapshot(null, 'access_control', 'rejected', 'effect_policy_open')
    store.snapshot(null, 'access_control', 'rejected', 'effect_policy_open')
    return store
  }

  const CENSUS = {
    rejectedProofs: {
      ambiguousMultiOracle: 2,
      universalNoCandidate: 3,
      unwitnessed: { causal_effect_unwitnessed: 5 },
      sandboxApiMisuse: 4,
      identityBindingMode: { missing_identity_binding_steps: 1 },
    },
    snapshots: {
      collidingProbes: 1,
      displacedSnapshots: 2,
      fieldScopeMode: { principal_not_distinct: 1 },
    },
  }

  test('the real CLI counts rows no checkpoint moved out of the -wal, and changes neither file', t => {
    const { dir, path } = recordedRun(t)
    const bytes = () => [path, `${path}-wal`].map(f => readFileSync(f).toString('base64'))
    const before = bytes()
    const cli = (...args: string[]) =>
      spawnSync(
        process.execPath,
        [join(REPO_ROOT, 'scripts/wave-forensics-summary.mjs'), '--db', ...args],
        { encoding: 'utf8' },
      )
    const json = cli(path, '--json')
    assert.equal(json.status, 0, json.stderr)
    const { runs } = JSON.parse(json.stdout) as { runs: { attrition: unknown }[] }
    assert.deepEqual(
      runs.map(r => r.attrition),
      [CENSUS],
    )
    const md = cli(path)
    assert.match(md.stdout, /^\| ambiguous_multi_oracle \| 2 \|$/m)
    assert.match(md.stdout, /^\| snapshot collisions \| 2 displaced over 1 probes \|$/m)
    assert.match(md.stdout, /^\| C5 field_scope_rls \| principal_not_distinct=1 \|$/m)
    assert.deepEqual(bytes(), before)
    // The main file alone holds none of it: the counts above came from the -wal.
    const alone = join(dir, 'main-file-only.sqlite')
    copyFileSync(path, alone)
    assert.deepEqual(summarizeDb(alone), [])
  })

  test('a run that writes on during the census is read as of its start, and no query reads a private column', t => {
    const store = recordedRun(t)
    const queries: string[] = []
    const [run] = summarizeDb(store.path, {
      onSql: sql => {
        queries.push(sql)
        store.counters('v9.option7.completed', { 'rejected.ambiguous_multi_oracle': 90 })
        store.snapshot('x2', 'field_scope_rls', 'rejected', 'principal_not_distinct')
      },
    })
    assert.deepEqual(run!.attrition, CENSUS)
    for (const sql of queries)
      for (const column of FORBIDDEN_COLUMNS)
        assert.ok(!sql.replaceAll(SNAPSHOT_PROBE_SQL, '').includes(column), `${column}: ${sql}`)
    const [later] = summarizeDb(store.path)
    assert.equal(later!.attrition.rejectedProofs!.ambiguousMultiOracle, 90)
  })

  test('a run without engine counters is unmeasured, never zero', t => {
    const store = walStore(t)
    store.run('run-a')
    const [run] = summarizeDb(store.path)
    assert.equal(run!.attrition.rejectedProofs, null)
    assert.equal(run!.attrition.snapshots!.collidingProbes, 0)
  })
})
