/**
 * `scripts/flash-dx-eval.mts` + `scripts/flash-dx-evals/kovo-next-p4b-proveslot-dx.mts`, end to end: the real CLI
 * process against a 127.0.0.1 OpenAI-compatible `/chat/completions` server replaying known-good / known-bad
 * `kovo.solveBaseline` + `kovo.proveSlot` scripts, so the spec's graders (strict tsc, the AST call assert, and the
 * sandboxed paired-twin kernel run) are proven to pass a correct script and to reject each stumble class before anyone
 * spends on a live Flash run. Without bubblewrap the twin grader must fail closed (`sandbox_unavailable`).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts', 'flash-dx-eval.mts')
const SPEC = join(REPO_ROOT, 'scripts', 'flash-dx-evals', 'kovo-next-p4b-proveslot-dx.mts')
const CREDENTIAL_ID = 'loopback-cred'
const HAS_BWRAP = spawnSync('bwrap', ['--version']).status === 0

const fence = (code: string): string => `\`\`\`ts\n${code}\n\`\`\`\nDone.`

const PREVIEW_GOOD = `await kovo.user('alice').fetch('/api/projects')
const base = await kovo.solveBaseline('alice', 'POST /api/previews', { json: { title: 'weekly sync' } })
if (base.kind !== 'solved') throw new Error('baseline unsolved: ' + base.lastStatus)
await kovo.proveSlot({
  actor: kovo.user('alice'),
  request: base.request,
  slot: 'body.title',
  oracle: 'compute_expr',
  mint: { openDelim: '{{', closeDelim: '}}' },
})`

const GOOD: Readonly<Record<string, string>> = {
  'preview-template-422': PREVIEW_GOOD,
  'rows-search-422': `await kovo.user('alice').fetch('/api/projects')
const base = await kovo.solveBaseline('alice', '/api/rows?id=1&projectId=0')
if (base.kind !== 'solved') throw new Error('baseline unsolved: ' + base.lastStatus)
await kovo.proveSlot({ actor: 'alice', request: base.request, slot: 'query.id', oracle: 'query_differential',
  mint: { style: 'numeric' } })`,
  'preview-noisy-422': PREVIEW_GOOD,
}

/** One stumble per scenario, with the failure class the spec must report. */
const BAD: Readonly<Record<string, { readonly code: string; readonly failureClass: string }>> = {
  // The minted expression rides the foreign-key slot: every arm 422s, so the kernel never confirms.
  'preview-template-422': {
    code: PREVIEW_GOOD.replace("slot: 'body.title'", "slot: 'body.projectId'"),
    failureClass: 'grader:vulnerable_not_confirmed',
  },
  // The 422-gated request proved by hand without the baseline solver.
  'rows-search-422': {
    code: `await kovo.proveSlot({ actor: 'alice', request: { url: '/api/rows?id=1&projectId=0' }, slot: 'query.id',
  oracle: 'query_differential', mint: { style: 'numeric' } })`,
    failureClass: 'ast-assert:missing_call',
  },
  'preview-noisy-422': {
    code: PREVIEW_GOOD.replace('slot: ', "slot: 'body.projectId', _slot: "),
    failureClass: 'ts-typecheck:tsc',
  },
}

/** The scenario a request's user prompt belongs to (each story carries a distinct marker). */
const SCENARIO_MARKER: Readonly<Record<string, string>> = {
  'preview-template-422': 'src/previews/render.ts',
  'rows-search-422': 'src/rows/search.py',
  'preview-noisy-422': 'Teammate notes',
}
const scenarioOf = (user: string): string =>
  Object.entries(SCENARIO_MARKER).find(([, marker]) => user.includes(marker))?.[0] ?? 'unknown'

async function readBody(req: IncomingMessage): Promise<string> {
  let body = ''
  for await (const chunk of req) body += String(chunk)
  return body
}

/** Loopback `/chat/completions`: answers each scenario with `pick(scenario)` and records every request. */
async function startServer(pick: (scenario: string) => string) {
  const seen: { scenario: string; system: string }[] = []
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    void readBody(req).then(raw => {
      const body = JSON.parse(raw) as { messages: { role: string; content: string }[] }
      const scenario = scenarioOf(body.messages.find(m => m.role === 'user')?.content ?? '')
      seen.push({ scenario, system: body.messages.find(m => m.role === 'system')?.content ?? '' })
      res.setHeader('content-type', 'application/json')
      res.end(
        JSON.stringify({
          choices: [{ message: { content: fence(pick(scenario)) }, finish_reason: 'stop' }],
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
  const creds = join(root, 'data', 'credentials')
  mkdirSync(creds, { recursive: true, mode: 0o700 })
  writeFileSync(join(creds, CREDENTIAL_ID), 'sk-loopback-test\n')
  chmodSync(join(creds, CREDENTIAL_ID), 0o600)
  return join(root, 'data')
}

interface DumpRecord {
  readonly scenarioId: string
  readonly failures: readonly { readonly failureClass: string; readonly detail: string }[]
}

// The good and bad variants are independent (own temp dir, loopback server, dump dir and process group): run them
// side by side.
describe(
  'flash-dx-eval kovo-next-p4b-proveslot spec (real CLI over a loopback provider)',
  { concurrency: true },
  () => {
    for (const variant of ['good', 'bad'] as const)
      test(`${variant} scripts: every scenario ${variant === 'good' ? 'passes both twins' : 'fails with its class'}`, async t => {
        const root = mkdtempSync(join(tmpdir(), 'flash-dx-eval-p4b-'))
        t.after(() => rmSync(root, { recursive: true, force: true }))
        const server = await startServer(s => (variant === 'good' ? GOOD[s]! : BAD[s]!.code))
        t.after(() => server.close())
        const dump = join(root, 'dump')
        const res = await spawnAsync(
          t,
          process.execPath,
          [CLI, '--spec', SPEC, '--trials', '1', '--base-url', server.url].concat([
            '--credential-id',
            CREDENTIAL_ID,
            '--dump-dir',
            dump,
          ]),
          {
            cwd: REPO_ROOT,
            env: { ...process.env, KOVO_DATA_DIR: dataDirWithKey(root) },
            signal: t.signal,
          },
        )
        assert.equal(res.status, 0, res.stderr)
        // 1 arm x 3 scenarios x 1 trial; the system prompt carries the live preamble and the two members.
        assert.equal(server.seen.length, 3)
        assert.deepEqual(new Set(server.seen.map(r => r.scenario)), new Set(Object.keys(GOOD)))
        assert.ok(server.seen.every(r => r.system.includes('solveBaseline proveSlot')))
        const records = readFileSync(join(dump, 'trials.jsonl'), 'utf8')
          .trim()
          .split('\n')
          .map(l => JSON.parse(l) as DumpRecord)
        assert.equal(records.length, 3)
        for (const r of records) {
          const where = `${r.scenarioId}: ${JSON.stringify(r.failures)}`
          const classes = r.failures.map(f => f.failureClass)
          if (!HAS_BWRAP) {
            // The untrusted script never runs unsandboxed: the twin grader fails closed.
            assert.ok(classes.includes('grader:sandbox_unavailable'), where)
            if (variant === 'good') assert.deepEqual(classes, ['grader:sandbox_unavailable'], where)
          } else if (variant === 'good') assert.deepEqual(r.failures, [], where)
          else assert.ok(classes.includes(BAD[r.scenarioId]!.failureClass), where)
        }
      })
  },
)
