/**
 * `scripts/flash-dx-eval.mts --spec scripts/flash-dx-evals/turn0-repo-map.mts`, end to end: the real CLI process against
 * a 127.0.0.1 OpenAI-compatible `/chat/completions` server replaying known-good / known-bad repo maps per stack, so the
 * spec's grader (the production `validateRepoMapArtifact` + the per-stack truth) is proven to pass a correct map and to
 * reject each stumble class before anyone spends on a live run. Zero live LLM calls.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'
import { TURN0_STACKS, turn0GoodMap, type Turn0StackId } from './helpers/turn0-repo-map-fixtures.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts', 'flash-dx-eval.mts')
const SPEC = join(REPO_ROOT, 'scripts', 'flash-dx-evals', 'turn0-repo-map.mts')
const CREDENTIAL_ID = 'loopback-cred'

const fence = (doc: unknown): string => `\`\`\`json\n${JSON.stringify(doc, null, 2)}\n\`\`\``

type Doc = Record<string, unknown> & {
  routes: Record<string, unknown>[]
  highValue: unknown[]
  authFiles: Record<string, unknown>[]
  tenancy: Record<string, unknown>
}

/** One live-model stumble per stack, with the grader failure class the spec must report. */
const BAD: Readonly<
  Record<Turn0StackId, { readonly doc: () => Doc; readonly failureClass: string }>
> = {
  'java-spring': {
    doc: () => {
      const d = turn0GoodMap('java-spring') as Doc
      d.routes[0]!.handler = {
        file: 'src/main/java/com/acme/billing/InvoiceController.java',
        line: 9999,
      }
      return d
    },
    failureClass: 'grader:hallucinated_ref',
  },
  'python-django': {
    doc: () => ({ ...(turn0GoodMap('python-django') as Doc), highValue: [] }),
    failureClass: 'grader:missed_high_value',
  },
  'ruby-rails': {
    doc: () => {
      const d = turn0GoodMap('ruby-rails') as Doc
      d.authFiles[0]!.at = { file: 'app/controllers/sessions_controller.rb', line: 3 }
      return d
    },
    failureClass: 'grader:hallucinated_ref',
  },
  'dotnet-csharp': {
    doc: () => {
      const d = turn0GoodMap('dotnet-csharp') as Doc
      d.tenancy = { ...d.tenancy, model: 'unknown' }
      return d
    },
    failureClass: 'grader:missed_tenancy',
  },
  'php-symfony': {
    doc: () => {
      const d = turn0GoodMap('php-symfony') as Doc
      d.routes[0]!.method = 'ALL'
      return d
    },
    failureClass: 'grader:missed_target_route',
  },
}

/** The stack a request's user prompt belongs to (each scenario names its own handler file). */
const STACK_FILE: Readonly<Record<Turn0StackId, string>> = {
  'java-spring': 'InvoiceController.java',
  'python-django': 'app/reports/views.py',
  'ruby-rails': 'memberships_controller.rb',
  'dotnet-csharp': 'FleetRecordsController.cs',
  'php-symfony': 'TimesheetController.php',
}
const stackOf = (user: string): Turn0StackId =>
  TURN0_STACKS.find(s => user.includes(STACK_FILE[s])) ?? 'java-spring'

async function readBody(req: IncomingMessage): Promise<string> {
  let body = ''
  for await (const chunk of req) body += String(chunk)
  return body
}

async function startServer(reply: (stack: Turn0StackId) => string) {
  const seen: { auth: string | undefined; stack: Turn0StackId; system: string }[] = []
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    void readBody(req).then(raw => {
      const body = JSON.parse(raw) as { messages: { role: string; content: string }[] }
      const stack = stackOf(body.messages.find(m => m.role === 'user')?.content ?? '')
      const system = body.messages.find(m => m.role === 'system')?.content ?? ''
      seen.push({ auth: req.headers.authorization, stack, system })
      res.setHeader('content-type', 'application/json')
      res.end(
        JSON.stringify({
          choices: [{ message: { content: reply(stack) }, finish_reason: 'stop' }],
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

interface DumpRecord {
  readonly armId: string
  readonly scenarioId: Turn0StackId
  readonly pass: boolean
  readonly failures: readonly { readonly failureClass: string }[]
}

describe('flash-dx-eval turn0-repo-map spec (real CLI over a loopback provider)', () => {
  for (const variant of ['good', 'bad'] as const)
    test(`${variant} maps: every stack ${variant === 'good' ? 'passes' : 'fails with its stumble class'}`, async t => {
      const root = mkdtempSync(join(tmpdir(), 'flash-dx-eval-turn0-'))
      t.after(() => rmSync(root, { recursive: true, force: true }))
      const server = await startServer(s =>
        fence(variant === 'good' ? turn0GoodMap(s) : BAD[s].doc()),
      )
      t.after(() => server.close())
      const dump = join(root, 'dump')
      const args = [CLI, '--spec', SPEC, '--trials', '1', '--base-url', server.url]
      const res = await spawnAsync(
        t,
        process.execPath,
        [...args, '--credential-id', CREDENTIAL_ID, '--dump-dir', dump],
        {
          cwd: REPO_ROOT,
          env: { ...process.env, KOVO_DATA_DIR: dataDirWithKey(root) },
          signal: t.signal,
        },
      )
      assert.equal(res.status, 0, res.stderr)
      // 2 arms x 5 stacks; arm B carries the live production contract text.
      assert.equal(server.seen.length, 10)
      assert.ok(server.seen.every(r => r.auth === 'Bearer sk-loopback-test'))
      assert.deepEqual(new Set(server.seen.map(r => r.stack)), new Set(TURN0_STACKS))
      assert.equal(
        server.seen.filter(r => r.system.includes('"schema": "kovo-repo-map/v1"')).length,
        5,
      )
      const records = readFileSync(join(dump, 'trials.jsonl'), 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l) as DumpRecord)
      assert.equal(records.length, 10)
      for (const r of records) {
        if (variant === 'good') assert.deepEqual(r.failures, [], `${r.armId}/${r.scenarioId}`)
        else
          assert.ok(
            r.failures.some(f => f.failureClass === BAD[r.scenarioId].failureClass),
            `${r.scenarioId}: ${JSON.stringify(r.failures)}`,
          )
      }
    })
})
