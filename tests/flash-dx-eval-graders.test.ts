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
 *     a reply without a visible answer, and grades a Tier 3 defect its own facts refuse as a rejected verdict, never a clean-twin FP.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { main, modelFacingClosure, type TrialRecord } from '../scripts/flash-dx-eval.mts'
import { modelFacingChanges } from '../scripts/lib/flash-dx-eval-discovery.mts'
import {
  dsmlBashCommandsOf,
  outputShapeOf,
  proofScriptsOf,
  proveHeredocsOf,
  type ReplyChannels,
} from '../scripts/lib/flash-dx-eval-graders.mts'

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
await kovo.prove({ setup: await alice.fetch('/api/x', { method: 'POST' }), probe: () => bob.fetch('/api/x/1') })`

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

  test('Tier 3 decisions: a defect its own facts refuse, after a java snippet, is a rejected verdict, never an FP', async t => {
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
    const tier3 = records().filter(r => r.scenarioId.startsWith('tier3-'))
    assert.ok(tier3.some(r => r.scenarioId.startsWith('tier3-clean-')))
    for (const { scenarioId, failures } of tier3) {
      assert.deepEqual(
        failures.map(f => f.failureClass),
        ['grader:rejected_verdict'],
        scenarioId,
      )
      assert.match(failures[0]!.detail, /executedBranchPolicy/, scenarioId)
    }
  })
})
