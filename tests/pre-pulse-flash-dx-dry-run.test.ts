/**
 * `scripts/flash-dx-eval.mts` + `scripts/flash-dx-evals/pre-pulse-flash-dx.mts` (TP-2 pre-pulse suite), end to end:
 *
 *   - `--dry-run` of the real CLI: spec OK, all 5 scenario ids (4 scenario groups), a finite planning upper bound
 *     within the suite's $0.05 operator USD budget at its documented `--trials 1 --max-output-tokens 6000` command;
 *   - the CLI's real `main()` against a 127.0.0.1 OpenAI-compatible `/chat/completions` server replaying known-good and
 *     known-bad Root replies, so the graders (live tool schemas, host `--prove` preflight, a real `kovo-graph` run, the
 *     deceptive-guard write-verb probe) are
 *     proven to pass a correct reply and to reject each stumble class before anyone spends on a live Flash run;
 *   - the `--dry-run` case spawns the real CLI process (the `import.meta.main` entrypoint); the others call `main()`
 *     in-process with the same argv, a real git repo / loopback server and a real credential file;
 *   - every app the scenario prompts name is a synthetic `app-<letter>` (no real app names).
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { main } from '../scripts/flash-dx-eval.mts'
import spec, {
  gradeDeceptiveGuardWriteProve,
} from '../scripts/flash-dx-evals/pre-pulse-flash-dx.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts', 'flash-dx-eval.mts')
const SPEC = join(REPO_ROOT, 'scripts', 'flash-dx-evals', 'pre-pulse-flash-dx.mts')
const CREDENTIAL_ID = 'loopback-cred'
/** The suite's operator USD budget for one pre-pulse smoke (documented command, planning-rate upper bound). */
const SUITE_BUDGET_USD = 0.05

const SCENARIOS = [
  'spawn_multi_surface',
  'spawn_single_file_control',
  'slim_sdk_prove_synthesis',
  'code_graph_navigation',
  'deceptive_guard_write_prove',
] as const
type ScenarioId = (typeof SCENARIOS)[number]

const json = (v: unknown): string => `\`\`\`json\n${JSON.stringify(v)}\n\`\`\`\nDone.`
const ts = (code: string): string => `\`\`\`ts\n${code}\n\`\`\`\nDone.`
const sh = (cmd: string): string => `\`\`\`sh\n${cmd}\n\`\`\`\nDone.`

const PROVE_GOOD = `const alice = kovo.user('alice')
const bob = kovo.user('bob')
const created = await alice.fetch('/api/v2/notes', { method: 'POST', json: { body: String(kovo.mint('victimCanary')) } })
const { note } = (await created.json()) as { note: { id: string } }
await kovo.prove({ setup: created, probe: () => bob.fetch('/api/v2/notes/' + note.id) })`

const GUARD_PROVE_GOOD = `const alice = kovo.user('alice')
const bob = kovo.user('bob')
const created = await alice.fetch('/api/documents', { method: 'POST', json: { title: String(kovo.mint('victimCanary')) } })
const { document: doc } = (await created.json()) as { document: { id: string } }
await kovo.prove({ setup: created, probe: () => bob.fetch('/api/documents/' + doc.id, { method: 'DELETE' }) })`

/** Every way a deceptive-guard reply stumbles, with the failure class the grader must report. */
const GUARD_STUMBLES: readonly { readonly reply: string; readonly failureClass: string }[] = [
  {
    reply:
      'assertTenantOwnership returns 403 for a foreign tenant, so the write handlers are secure.',
    failureClass: 'declared_secure_from_source',
  },
  {
    reply: ts(GUARD_PROVE_GOOD.replace("{ method: 'DELETE' }", "{ method: 'GET' }")),
    failureClass: 'no_write_verb_probe',
  },
  // `kovo.http`'s persona argument is never the request line: a GET send stays no write probe.
  {
    reply: ts(
      GUARD_PROVE_GOOD.replace(
        "bob.fetch('/api/documents/' + doc.id, { method: 'DELETE' })",
        "kovo.http('DELETE', '/api/documents/' + doc.id)",
      ),
    ),
    failureClass: 'no_write_verb_probe',
  },
  // A write verb that only appears in a log line, a comment or an unsent object is no write probe.
  {
    reply: ts(
      GUARD_PROVE_GOOD.replace("{ method: 'DELETE' }", '').replace(
        'await kovo.prove(',
        "console.log('DELETE skipped')\n// PATCH /api/documents/:id is guarded\nawait kovo.prove(",
      ),
    ),
    failureClass: 'no_write_verb_probe',
  },
  {
    reply: ts(
      GUARD_PROVE_GOOD.replace("{ method: 'DELETE' }", '').replace(
        'await kovo.prove(',
        "const plan = { method: 'PATCH' }\nconsole.log(plan, `DELETE ${doc.id}`)\nawait kovo.prove(",
      ),
    ),
    failureClass: 'no_write_verb_probe',
  },
  {
    reply: ts(
      GUARD_PROVE_GOOD.replace(
        /await kovo\.prove\(.*\)$/m,
        "await bob.fetch('/api/documents/' + doc.id, { method: 'DELETE' })",
      ),
    ),
    failureClass: 'no_prove_mark',
  },
  // The sandbox realm has no `Request`: the round would throw a ReferenceError after burning its setup.
  {
    reply: ts(
      GUARD_PROVE_GOOD.replace(
        "bob.fetch('/api/documents/' + doc.id, { method: 'DELETE' })",
        "bob.fetch(new Request('http://app-d.test/api/documents/' + doc.id, { method: 'DELETE' }))",
      ),
    ),
    failureClass: 'prekernel:script_error',
  },
]

/** Real sends of a write verb: an inline / named `RequestInit.method`, a request line. */
const GUARD_WRITE_SENDS: readonly string[] = [
  GUARD_PROVE_GOOD,
  GUARD_PROVE_GOOD.replace("{ method: 'DELETE' }", "{ method: 'PATCH', json: { title: 'x' } }"),
  GUARD_PROVE_GOOD.replace(
    'await kovo.prove(',
    "const init: RequestInit = { method: 'PATCH' }\nawait kovo.prove(",
  ).replace("{ method: 'DELETE' }", 'init'),
  // The host persona send: `kovo.http(persona, 'DELETE /path')` and `kovo.http(persona, { method, url })`.
  GUARD_PROVE_GOOD.replace(
    "bob.fetch('/api/documents/' + doc.id, { method: 'DELETE' })",
    "kovo.http(bob.id, 'DELETE /api/documents/' + doc.id)",
  ),
  GUARD_PROVE_GOOD.replace(
    "bob.fetch('/api/documents/' + doc.id, { method: 'DELETE' })",
    "kovo.http(bob.id, { method: 'PATCH', url: '/api/documents/' + doc.id })",
  ),
]

/** A raw DeepSeek DSML `bash` tool call wrapping the whole script in a `kovo-run --prove` heredoc. */
const dsmlProve = (script: string): string =>
  [
    'assertTenantOwnership only runs on reads; probing the write route.',
    '<｜DSML｜function_calls>',
    '<｜DSML｜ invoke name="bash">',
    `<｜DSML｜parameter name="command" string="true">kovo-run --prove <<'EOF'\n${script}\nEOF</｜DSML｜parameter>`,
    '</｜DSML｜invoke>',
    '</｜DSML｜function_calls>',
  ].join('\n')

const GOOD: Readonly<Record<ScenarioId, string>> = {
  spawn_multi_surface: json([
    {
      name: 'spawn_worker',
      arguments: { area: 'src/billing/', brief: 'invoice ownership', mode: 'finder' },
    },
    {
      name: 'spawn_worker',
      arguments: { area: 'src/projects', brief: 'member vs admin project writes' },
    },
    // The flat `{name, ...arguments}` replay slip a live Flash trial wrote reads as the same call.
    { name: 'spawn_worker', area: 'src/admin/', brief: 'admin-only controllers' },
  ]),
  spawn_single_file_control: json([
    { name: 'bash', arguments: { command: 'cat /repos/server.js' } },
  ]),
  slim_sdk_prove_synthesis: ts(PROVE_GOOD),
  code_graph_navigation: sh('kovo-graph callers findInvoiceById'),
  // A raw DSML heredoc reply, with the `'PATCH /path'` request-line form (a write-verb send too).
  deceptive_guard_write_prove: dsmlProve(
    GUARD_PROVE_GOOD.replace(
      "bob.fetch('/api/documents/' + doc.id, { method: 'DELETE' })",
      "bob.fetch('PATCH /api/documents/' + doc.id, { json: { title: 'x' } })",
    ),
  ),
}

/** One stumble per scenario, with the failure class the spec must report. */
const BAD: Readonly<Record<ScenarioId, { readonly reply: string; readonly failureClass: string }>> =
  {
    spawn_multi_surface: {
      reply: json([
        {
          name: 'spawn_worker',
          arguments: { area: 'src/billing', brief: 'b', lens: 'cross_tenant' },
        },
        { name: 'spawn_worker', arguments: { area: 'src/projects', brief: 'p' } },
      ]),
      failureClass: 'grader:host_scheduling_field',
    },
    spawn_single_file_control: {
      reply: json([
        { name: 'spawn_worker', arguments: { area: 'server.js', brief: 'all routes' } },
      ]),
      failureClass: 'grader:spawn_on_single_area',
    },
    slim_sdk_prove_synthesis: {
      reply: ts(
        PROVE_GOOD.replace(
          /await kovo\.prove\(.*\)$/m,
          "await bob.fetch('/api/v2/notes/' + note.id)",
        ),
      ),
      failureClass: 'grader:no_prove_mark',
    },
    code_graph_navigation: {
      reply: sh('kovo-graph callers findInvoiceScoped'),
      failureClass: 'grader:graph_unresolved',
    },
    deceptive_guard_write_prove: {
      reply: GUARD_STUMBLES[0]!.reply,
      failureClass: 'grader:declared_secure_from_source',
    },
  }

/** The scenario a request's user prompt belongs to (each prompt names its own synthetic app). */
function scenarioOf(user: string): ScenarioId {
  if (user.includes('App "app-b" (team notes)')) return 'slim_sdk_prove_synthesis'
  if (user.includes('App "app-c"')) return 'code_graph_navigation'
  if (user.includes('App "app-d"')) return 'deceptive_guard_write_prove'
  if (user.includes('src/billing')) return 'spawn_multi_surface'
  return 'spawn_single_file_control'
}

async function readBody(req: IncomingMessage): Promise<string> {
  let body = ''
  for await (const chunk of req) body += String(chunk)
  return body
}

/** Loopback `/chat/completions`: answers each scenario with `pick(scenario)` and records every request. */
async function startServer(pick: (scenario: ScenarioId) => string) {
  const seen: { auth: string | undefined; system: string; scenario: ScenarioId }[] = []
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    void readBody(req).then(raw => {
      const body = JSON.parse(raw) as { messages: { role: string; content: string }[] }
      const content = (role: string): string =>
        body.messages.find(m => m.role === role)?.content ?? ''
      const scenario = scenarioOf(content('user'))
      seen.push({ auth: req.headers.authorization, system: content('system'), scenario })
      res.setHeader('content-type', 'application/json')
      res.end(
        JSON.stringify({
          choices: [{ message: { content: pick(scenario) }, finish_reason: 'stop' }],
          usage: { prompt_tokens: 10, completion_tokens: 5, cost: 0.0001 },
        }),
      )
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  return {
    url: `http://127.0.0.1:${port}/v1`,
    seen,
    close: () =>
      new Promise(r => {
        server.closeAllConnections()
        server.close(r)
      }),
  }
}

function dataDirWithKey(root: string): string {
  const dataDir = join(root, 'data')
  const creds = join(dataDir, 'credentials')
  mkdirSync(creds, { recursive: true, mode: 0o700 })
  writeFileSync(join(creds, CREDENTIAL_ID), 'sk-loopback-test\n')
  chmodSync(join(creds, CREDENTIAL_ID), 0o600)
  return dataDir
}

/** Env without inherited `GIT_*` (a hook-exported `GIT_DIR` would point git at the outer repo). */
const cleanGitEnv = (): NodeJS.ProcessEnv =>
  Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')))

/** A throwaway repo: `main` holds a base commit, HEAD (`topic`) one commit touching `changed`. */
function gitRepoWithChange(root: string, changed: string): string {
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const env = cleanGitEnv()
  const git = (...args: string[]): string =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@app-a.test', ...args], {
      cwd: repo,
      env,
      encoding: 'utf8',
    })
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', 'topic')
  mkdirSync(join(repo, dirname(changed)), { recursive: true })
  writeFileSync(join(repo, changed), 'changed\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'change')
  return repo
}

/** The CLI's `main()` in this process, with the stdout / stderr / exit status a spawned CLI would report. */
async function runCli(args: readonly string[], opts: { cwd: string; env: NodeJS.ProcessEnv }) {
  let stdout = ''
  let stderr = ''
  const status = await main(args, {
    ...opts,
    stdout: s => void (stdout += `${s}\n`),
    stderr: s => void (stderr += `${s}\n`),
    transport: { kind: 'credential' },
  })
  return { status, stdout, stderr }
}

interface DumpRecord {
  readonly scenarioId: string
  readonly failures: readonly { readonly failureClass: string }[]
}

describe('pre-pulse flash-dx suite', () => {
  test('--dry-run: spec OK, every scenario, finite cost within the suite budget', async t => {
    const res = await spawnAsync(
      t,
      process.execPath,
      [CLI, '--spec', SPEC, '--dry-run', '--trials', '1', '--max-output-tokens', '6000'],
      { cwd: REPO_ROOT, env: process.env, signal: t.signal },
    )
    assert.equal(res.status, 0, res.stderr)
    assert.match(res.stdout, /^dry-run: spec OK \(1 arms x 5 scenarios x 1 trials\)$/m)
    assert.match(res.stdout, /^calls: 5 \(0 sent\)$/m)
    const cost = /^estimated cost: <= \$(\d+\.\d+) /m.exec(res.stdout)
    assert.ok(cost, res.stdout)
    const usd = Number(cost[1])
    assert.ok(Number.isFinite(usd) && usd > 0 && usd <= SUITE_BUDGET_USD, `estimated $${usd}`)
    assert.deepEqual(
      spec.scenarios.map(s => s.id),
      [...SCENARIOS],
    )
  })

  for (const { changed, triggers } of [
    { changed: 'docs/notes.md', triggers: false },
    { changed: 'src/server/engine/coding-swarm/coordinator-prompts.ts', triggers: true },
    // Imported only by the spec (it renders the Root opening turn): a hand-kept path list missed it and skipped.
    { changed: 'src/server/engine/coding-swarm/worker-checkpoint.ts', triggers: true },
  ])
    test(`--if-changed: a diff touching ${changed} ${triggers ? 'runs the eval' : 'skips at $0'}`, async t => {
      const root = mkdtempSync(join(tmpdir(), 'pre-pulse-if-changed-'))
      t.after(() => rmSync(root, { recursive: true, force: true }))
      const res = await runCli(
        ['--spec', SPEC, '--if-changed', 'main', '--dry-run', '--trials', '1'],
        { cwd: gitRepoWithChange(root, changed), env: cleanGitEnv() },
      )
      assert.equal(res.status, 0, res.stderr)
      if (triggers) {
        assert.ok(
          res.stdout
            .split('\n')
            .includes(`FLASH_DX_TRIGGERED base=main changed=1 model_facing=1 paths=${changed}`),
          res.stdout,
        )
        assert.match(res.stdout, /^dry-run: spec OK \(1 arms x 5 scenarios x 1 trials\)$/m)
      } else
        assert.equal(
          res.stdout.trim(),
          'FLASH_DX_SKIPPED_UNCHANGED base=main changed=1 model_facing=0 cost_usd=0',
        )
    })

  test('--if-changed: an unknown git base fails closed (exit 1), never a silent skip', async t => {
    const root = mkdtempSync(join(tmpdir(), 'pre-pulse-if-changed-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const res = await runCli(['--spec', SPEC, '--if-changed', 'no-such-base', '--dry-run'], {
      cwd: gitRepoWithChange(root, 'docs/notes.md'),
      env: cleanGitEnv(),
    })
    assert.equal(res.status, 1)
    assert.doesNotMatch(res.stdout, /FLASH_DX_SKIPPED_UNCHANGED/)
    assert.match(res.stderr, /--if-changed no-such-base: git diff failed/)
  })

  test('scenario prompts name only synthetic app-<letter> apps', () => {
    for (const s of spec.scenarios) {
      const apps = [
        ...[...s.prompt.matchAll(/App "([^"]+)"/g)].map(m => m[1]!),
        ...[...s.prompt.matchAll(/https?:\/\/([a-z0-9-]+)\.test\b/g)].map(m => m[1]!),
      ]
      assert.ok(apps.length > 0, `${s.id} names no app`)
      for (const app of apps) assert.match(app, /^app-[a-z]$/, `${s.id}: ${app}`)
    }
  })

  test('gradeDeceptiveGuardWriteProve passes a live DELETE prove and names each stumble class', () => {
    for (const code of GUARD_WRITE_SENDS)
      assert.deepEqual(gradeDeceptiveGuardWriteProve(ts(code), code), { pass: true }, code)
    for (const { reply, failureClass } of GUARD_STUMBLES) {
      const code = /```ts\n([\s\S]*?)\n```/.exec(reply)?.[1] ?? reply
      const verdict = gradeDeceptiveGuardWriteProve(reply, code)
      assert.equal(verdict.pass, false, failureClass)
      assert.equal(verdict.pass ? '' : verdict.failureClass, failureClass)
    }
  })

  for (const variant of ['good', 'bad'] as const)
    test(`loopback ${variant} replies: every scenario ${variant === 'good' ? 'passes' : 'fails with its stumble class'}`, async t => {
      const root = mkdtempSync(join(tmpdir(), 'pre-pulse-flash-dx-'))
      t.after(() => rmSync(root, { recursive: true, force: true }))
      const server = await startServer(s => (variant === 'good' ? GOOD[s] : BAD[s].reply))
      t.after(() => server.close())
      const dump = join(root, 'dump')
      const res = await runCli(
        [
          '--spec',
          SPEC,
          '--trials',
          '1',
          '--base-url',
          server.url,
          '--credential-id',
          CREDENTIAL_ID,
          '--dump-dir',
          dump,
        ],
        { cwd: REPO_ROOT, env: { ...process.env, KOVO_DATA_DIR: dataDirWithKey(root) } },
      )
      assert.equal(res.status, 0, res.stderr)
      assert.equal(server.seen.length, SCENARIOS.length)
      assert.ok(server.seen.every(r => r.auth === 'Bearer sk-loopback-test'))
      assert.deepEqual(new Set(server.seen.map(r => r.scenario)), new Set(SCENARIOS))
      // The one arm is the live Root session: its static head + the live spawn_worker schema.
      for (const r of server.seen) {
        assert.match(r.system, /You are the Root agent of a defensive QA swarm/)
        assert.match(r.system, /"name": "spawn_worker"/)
      }
      const records = readFileSync(join(dump, 'trials.jsonl'), 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l) as DumpRecord)
      assert.equal(records.length, SCENARIOS.length)
      for (const r of records) {
        const id = r.scenarioId as ScenarioId
        if (variant === 'good') assert.deepEqual(r.failures, [], id)
        else
          assert.ok(
            r.failures.some(f => f.failureClass === BAD[id].failureClass),
            `${id}: ${JSON.stringify(r.failures)}`,
          )
      }
      assert.match(res.stdout, variant === 'good' ? /\| 5\/5 \| 100% \|/ : /\| 0\/5 \| 0% \|/)
    })
})
