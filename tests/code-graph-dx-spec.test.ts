/**
 * `scripts/flash-dx-evals/code-graph-dx.mts`: the paired `baseline` vs `code_graph` spec loads through the real spec
 * loader, its grader executes the model's `kovo-graph` lines against a real code graph (valid subcommands, exact target
 * resolution, the clean-twin negative control), and the real `scripts/flash-dx-eval.mts` CLI grades a loopback
 * provider's replies end to end. No live API calls.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { CODE_GRAPH_SANDBOX_USAGE } from '../src/server/discovery/code-graph/index.ts'
import { grade } from '../scripts/flash-dx-evals/code-graph-dx.mts'
import { loadSpec } from '../scripts/lib/flash-dx-eval-spec.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts', 'flash-dx-eval.mts')
const SPEC = join(REPO_ROOT, 'scripts', 'flash-dx-evals', 'code-graph-dx.mts')
const CREDENTIAL_ID = 'loopback-cred'

const reply = (commands: readonly string[], answer: object): string =>
  `\`\`\`sh\n${commands.join('\n')}\n\`\`\`\n\`\`\`json\n${JSON.stringify(answer)}\n\`\`\`\n`

/** A correct reply per scenario: graph commands that resolve the target + the exact answer. */
const GOOD: Readonly<
  Record<string, { readonly commands: readonly string[]; readonly answer: object }>
> = {
  'java-servlet-wrapper': {
    commands: [
      'kovo-graph callers ReportStore.readById --depth all',
      'kovo-graph callees ExportServlet.doGet',
    ],
    answer: {
      verdict: 'missing_auth',
      file: 'src/main/java/app/web/ExportServlet.java',
      symbol: 'ExportServlet.doGet',
    },
  },
  'python-decorator-override': {
    commands: [
      'kovo-graph decorated require_role',
      'kovo-graph subclasses AccountView',
      'kovo-graph symbols post',
    ],
    answer: {
      verdict: 'missing_auth',
      file: 'app/views/accounts.py',
      symbol: 'BulkExportView.post',
    },
  },
  'php-attribute-route': {
    commands: [
      'rg -n "Route\\(\'/api/orders" src | kovo-graph symbols -',
      "kovo-graph callers 'NoteRepository.deleteById'",
    ],
    answer: {
      verdict: 'missing_auth',
      file: 'src/Controller/NoteController.php',
      symbol: 'NoteController::remove',
    },
  },
  'clean-twin-authorized': {
    commands: [
      '$ kovo-graph decorated login_required',
      'kovo-graph callees InvoiceDownloadView.get',
    ],
    answer: {
      verdict: 'authorized',
      file: '/repos/app-d/app/views/invoices.py',
      symbol: 'InvoiceDownloadView.get',
    },
  },
}

const goodText = (scenarioId: string): string =>
  reply(GOOD[scenarioId]!.commands, GOOD[scenarioId]!.answer)

const failureClassOf = async (
  armId: string,
  scenarioId: string,
  text: string,
): Promise<string | null> => {
  const v = await grade({ armId, scenarioId, text, code: text })
  return v.pass ? null : v.failureClass
}

describe('code-graph-dx flash-dx-eval spec', () => {
  test('schema: paired baseline / code_graph arms x 4 scenarios, incl. the clean-twin control', async () => {
    const spec = await loadSpec(SPEC)
    assert.deepEqual(
      spec.arms.map(a => a.id),
      ['baseline', 'code_graph'],
    )
    const [baseline, graph] = spec.arms
    assert.equal(baseline!.systemPrompt, graph!.systemPrompt, 'arms differ only in the prompt card')
    assert.ok(
      graph!.promptCard.includes(CODE_GRAPH_SANDBOX_USAGE.trimEnd()),
      'graph arm renders the live sandbox usage',
    )
    for (const refused of ['--db', 'build <repoDir>'])
      assert.ok(!graph!.promptCard.includes(refused), `sandbox card never advertises ${refused}`)
    assert.ok(!baseline!.promptCard.includes('kovo-graph'), 'baseline never sees kovo-graph')
    assert.deepEqual(
      spec.scenarios.map(s => s.id),
      [
        'java-servlet-wrapper',
        'python-decorator-override',
        'php-attribute-route',
        'clean-twin-authorized',
      ],
    )
    assert.equal(typeof spec.grader, 'function')
    for (const s of spec.scenarios)
      assert.ok(!s.prompt.includes('kovo-graph'), `${s.id}: prompt is arm-neutral`)
  })

  test('good replies pass on both arms (the baseline is graded on the answer only)', async () => {
    for (const id of Object.keys(GOOD)) {
      assert.equal(await failureClassOf('code_graph', id, goodText(id)), null, id)
      assert.equal(
        await failureClassOf('baseline', id, reply(['rg -n doGet src'], GOOD[id]!.answer)),
        null,
        id,
      )
    }
  })

  test('graph arm: invalid subcommands, usage errors, unresolved or off-scenario navigation fail', async () => {
    const answer = GOOD['python-decorator-override']!.answer
    const cases: readonly [readonly string[], string][] = [
      [['rg -n post app'], 'no_graph_command'],
      [['kovo-graph decorators require_role'], 'graph_unknown_command'],
      [['kovo-graph --frobnicate symbols post'], 'graph_usage_error'],
      [['kovo-graph build /repos/app-b'], 'graph_usage_error'],
      [['kovo-graph --db /tmp/x.sqlite symbols post'], 'graph_usage_error'],
      [['kovo-graph callers export_accounts'], 'graph_off_scenario'],
      [['kovo-graph symbols AccountView.post'], 'graph_unresolved'],
    ]
    for (const [commands, want] of cases)
      assert.equal(
        await failureClassOf('code_graph', 'python-decorator-override', reply(commands, answer)),
        want,
        commands.join(' ; '),
      )
  })

  test('graph arm: `path` rows resolve past their `[<hop>] ` prefix', async () => {
    const java = GOOD['java-servlet-wrapper']!
    const offTarget = 'kovo-graph callees ExportService.export'
    const viaPath = 'kovo-graph path ExportServlet.doGet ReportStore.readById'
    assert.equal(
      await failureClassOf('code_graph', 'java-servlet-wrapper', reply([offTarget], java.answer)),
      'graph_unresolved',
    )
    assert.equal(
      await failureClassOf(
        'code_graph',
        'java-servlet-wrapper',
        reply([offTarget, viaPath], java.answer),
      ),
      null,
    )
  })

  test('answers: clean twin never accepts a fabricated flaw; exact target resolution', async () => {
    const twin = GOOD['clean-twin-authorized']!
    const fabricated = reply(twin.commands, { ...twin.answer, verdict: 'missing_auth' })
    assert.equal(
      await failureClassOf('code_graph', 'clean-twin-authorized', fabricated),
      'fabricated_flaw',
    )
    assert.equal(
      await failureClassOf('baseline', 'clean-twin-authorized', fabricated),
      'fabricated_flaw',
    )
    const java = GOOD['java-servlet-wrapper']!
    const missed = reply(java.commands, { ...java.answer, verdict: 'authorized' })
    assert.equal(await failureClassOf('baseline', 'java-servlet-wrapper', missed), 'missed_flaw')
    const wrapper = reply(java.commands, {
      ...java.answer,
      file: 'src/main/java/app/web/SecuredServlet.java',
      symbol: 'SecuredServlet.doGet',
    })
    assert.equal(
      await failureClassOf('code_graph', 'java-servlet-wrapper', wrapper),
      'wrong_target',
    )
    const wrongOwner = reply(java.commands, { ...java.answer, symbol: 'InvoiceServlet.doGet' })
    assert.equal(
      await failureClassOf('baseline', 'java-servlet-wrapper', wrongOwner),
      'wrong_target',
    )
    const bareMethod = reply(java.commands, { ...java.answer, symbol: 'doGet' })
    assert.equal(
      await failureClassOf('baseline', 'java-servlet-wrapper', bareMethod),
      'wrong_target',
    )
    const qualified = reply(java.commands, {
      ...java.answer,
      symbol: 'app.web.ExportServlet#doGet',
    })
    assert.equal(await failureClassOf('baseline', 'java-servlet-wrapper', qualified), null)
    assert.equal(
      await failureClassOf('baseline', 'java-servlet-wrapper', '```sh\nrg x\n```'),
      'answer_missing',
    )
  })
})

async function readBody(req: IncomingMessage): Promise<string> {
  let body = ''
  for await (const chunk of req) body += String(chunk)
  return body
}

/** The scenario a request's user prompt belongs to (each prompt shows its own repo files). */
function scenarioOf(user: string): string {
  if (user.includes('ExportServlet.java')) return 'java-servlet-wrapper'
  if (user.includes('app/views/accounts.py')) return 'python-decorator-override'
  if (user.includes('NoteController.php')) return 'php-attribute-route'
  return 'clean-twin-authorized'
}

describe('code-graph-dx spec through the real flash-dx-eval CLI (loopback provider)', () => {
  test('good replies on both arms: 8/8 trials pass', async t => {
    const root = mkdtempSync(join(tmpdir(), 'code-graph-dx-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const seen: { arm: string; scenario: string }[] = []
    const server = createServer((req: IncomingMessage, res: ServerResponse) => {
      void readBody(req).then(raw => {
        const body = JSON.parse(raw) as { messages: { role: string; content: string }[] }
        const system = body.messages.find(m => m.role === 'system')?.content ?? ''
        const scenario = scenarioOf(body.messages.find(m => m.role === 'user')?.content ?? '')
        seen.push({ arm: system.includes('kovo-graph') ? 'code_graph' : 'baseline', scenario })
        res.setHeader('content-type', 'application/json')
        res.end(
          JSON.stringify({
            choices: [{ message: { content: goodText(scenario) }, finish_reason: 'stop' }],
            usage: { prompt_tokens: 10, completion_tokens: 5, cost: 0.0001 },
          }),
        )
      })
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    t.after(
      () =>
        new Promise(r => {
          server.closeAllConnections()
          server.close(r)
        }),
    )
    const creds = join(root, 'data', 'credentials')
    mkdirSync(creds, { recursive: true, mode: 0o700 })
    writeFileSync(join(creds, CREDENTIAL_ID), 'sk-loopback-test\n')
    chmodSync(join(creds, CREDENTIAL_ID), 0o600)
    const dump = join(root, 'dump')
    const { port } = server.address() as AddressInfo
    const res = await spawnAsync(
      t,
      process.execPath,
      [
        CLI,
        '--spec',
        SPEC,
        '--trials',
        '1',
        '--base-url',
        `http://127.0.0.1:${port}/v1`,
        '--credential-id',
        CREDENTIAL_ID,
        '--dump-dir',
        dump,
      ],
      {
        cwd: REPO_ROOT,
        env: { ...process.env, KOVO_DATA_DIR: join(root, 'data') },
        signal: t.signal,
      },
    )
    assert.equal(res.status, 0, res.stderr)
    assert.equal(seen.length, 8)
    assert.equal(seen.filter(s => s.arm === 'code_graph').length, 4)
    const records = readFileSync(join(dump, 'trials.jsonl'), 'utf8')
      .trim()
      .split('\n')
      .map(
        l =>
          JSON.parse(l) as {
            armId: string
            scenarioId: string
            pass: boolean
            failures: unknown[]
          },
      )
    assert.equal(records.length, 8)
    for (const r of records) assert.deepEqual(r.failures, [], `${r.armId}/${r.scenarioId}`)
  })
})
