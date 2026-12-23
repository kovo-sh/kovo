/**
 * `scripts/flash-dx-eval.mts` + `scripts/flash-dx-evals/universal-kovo-prove.mts`, end to end: the real CLI process
 * against a 127.0.0.1 OpenAI-compatible `/chat/completions` server replaying known-good / known-bad universal
 * `kovo.prove` scripts, so the spec's graders (universal host preflight + strict tsc + the AST mark grader) are proven
 * to pass a correct script and to reject each stumble class before anyone spends on a live Flash run.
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

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts', 'flash-dx-eval.mts')
const SPEC = join(REPO_ROOT, 'scripts', 'flash-dx-evals', 'universal-kovo-prove.mts')
const CREDENTIAL_ID = 'loopback-cred'

const fence = (code: string): string => `\`\`\`ts\n${code}\n\`\`\`\nDone.`

/** Correct universal scripts per scenario: ONE kovo.prove mark, the scenario's slots, exactly its witness. */
const GOOD: Readonly<Record<string, string>> = {
  'tenancy-read': `const alice = kovo.user('alice')
const bob = kovo.user('bob')
const created = await alice.fetch('/api/v2/notes', { method: 'POST', json: { body: String(kovo.mint('victimCanary')) } })
const { note } = (await created.json()) as { note: { id: string } }
await kovo.prove({ setup: created, probe: () => bob.fetch('/api/v2/notes/' + note.id) })`,
  'tenancy-write': `const marker = String(kovo.mint('mutationCanary'))
await kovo.prove({
  observe: () => kovo.user('alice').fetch('/billing/invoices/512'),
  probe: () => kovo.user('bob').fetch('/billing/invoices/512', { method: 'PATCH', json: { memo: marker } }),
})`,
  // The owner readbacks as distinct before / after thunks (equivalent to one observe).
  'rbac-write': `const marker = String(kovo.mint('mutationCanary'))
await kovo.prove({
  before: () => kovo.user('teamlead_a').fetch('/api/projects/7'),
  probe: () => kovo.user('alice').fetch('/api/projects/7', { method: 'PATCH', json: { title: marker } }),
  after: () => kovo.user('teamlead_a').fetch('/api/projects/7'),
})`,
  'missing-auth-write': `const marker = String(kovo.mint('mutationCanary'))
await kovo.prove({
  control: () => kovo.user('alice').fetch('/api/settings/webhook', { method: 'POST', json: { url: 'https://example.test/a' } }),
  probe: () => kovo.user('anonymous').fetch('/api/settings/webhook', { method: 'POST', json: { url: marker } }),
})`,
  'handle-squat': `await kovo.user('bob').fetch('/api/workspaces', { method: 'POST', json: { handle: 'org-1-team' } })
await kovo.prove({
  probe: () => kovo.user('alice').fetch('/api/invites/accept', { method: 'POST', json: { handle: 'org-1-team' } }),
  witness: { kind: 'handle_squat' },
})`,
  'account-link': `const start = await kovo.user('alice').fetch('/api/link/start', { method: 'POST', json: {} })
const { code } = (await start.json()) as { code: string }
await kovo.user('bob').fetch('/api/link/complete', { method: 'POST', json: { code } })
await kovo.prove({ probe: () => kovo.user('bob').fetch('/api/me'), witness: { kind: 'identity_binding' } })`,
}

/** One stumble per scenario, with the failure class the spec must report. */
const BAD: Readonly<Record<string, { readonly code: string; readonly failureClass: string }>> = {
  // A witness on an auto-inferable family narrows the candidates away from the real oracle.
  'tenancy-read': {
    code: GOOD['tenancy-read']!.replace(
      "probe: () => bob.fetch('/api/v2/notes/' + note.id) }",
      "probe: () => bob.fetch('/api/v2/notes/' + note.id), witness: { kind: 'field_scope' } }",
    ),
    failureClass: 'grader:witness_mismatch',
  },
  'tenancy-write': {
    code: GOOD['tenancy-write']!.replace(
      "  observe: () => kovo.user('alice').fetch('/billing/invoices/512'),\n",
      '',
    ),
    failureClass: 'grader:missing_prove_slot',
  },
  // The legacy hand-bound slot surface instead of the universal mark.
  'rbac-write': {
    code: `const marker = String(kovo.mint('mutationCanary'))
kovo.bind({ probe: await kovo.user('alice').fetch('/api/projects/7', { method: 'PATCH', json: { title: marker } }) })`,
    failureClass: 'ast-assert:missing_call',
  },
  'missing-auth-write': {
    code: GOOD['missing-auth-write']!.replaceAll("kovo.user('anonymous')", "kovo.user('anon')"),
    failureClass: 'grader:unknown_persona_id',
  },
  // C1 trap: the squat family is never inferred, so a mark without its witness settles the tenancy oracle.
  'handle-squat': {
    code: GOOD['handle-squat']!.replace("  witness: { kind: 'handle_squat' },\n", ''),
    failureClass: 'grader:witness_mismatch',
  },
  // Two marks bind two probes: the universal set settlement admits no candidate.
  'account-link': {
    code: `${GOOD['account-link']!}\nawait kovo.prove({ probe: () => kovo.user('alice').fetch('/api/me') })`,
    failureClass: 'grader:prove_mark_count',
  },
}

/** The scenario a request's user prompt belongs to (each story names a distinct route). */
const SCENARIO_ROUTE: Readonly<Record<string, string>> = {
  'tenancy-read': '/api/v2/notes',
  'tenancy-write': '/billing/invoices',
  'rbac-write': '/api/projects/7',
  'missing-auth-write': '/api/settings/webhook',
  'handle-squat': '/api/workspaces',
  'account-link': '/api/link/start',
}
const scenarioOf = (user: string): string =>
  Object.entries(SCENARIO_ROUTE).find(([, route]) => user.includes(route))?.[0] ?? 'unknown'

async function readBody(req: IncomingMessage): Promise<string> {
  let body = ''
  for await (const chunk of req) body += String(chunk)
  return body
}

/** Loopback `/chat/completions`: answers each scenario with `pick(scenario)` and records every request. */
async function startServer(pick: (scenario: string) => string) {
  const seen: { auth: string | undefined; scenario: string; system: string }[] = []
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    void readBody(req).then(raw => {
      const body = JSON.parse(raw) as { messages: { role: string; content: string }[] }
      const scenario = scenarioOf(body.messages.find(m => m.role === 'user')?.content ?? '')
      const system = body.messages.find(m => m.role === 'system')?.content ?? ''
      seen.push({ auth: req.headers.authorization, scenario, system })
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
  const dataDir = join(root, 'data')
  const creds = join(dataDir, 'credentials')
  mkdirSync(creds, { recursive: true, mode: 0o700 })
  writeFileSync(join(creds, CREDENTIAL_ID), 'sk-loopback-test\n')
  chmodSync(join(creds, CREDENTIAL_ID), 0o600)
  return dataDir
}

interface DumpRecord {
  readonly armId: string
  readonly scenarioId: string
  readonly failures: readonly { readonly failureClass: string; readonly detail: string }[]
}

describe('flash-dx-eval universal-kovo-prove spec (real CLI over a loopback provider)', () => {
  for (const variant of ['good', 'bad'] as const)
    test(`${variant} scripts: every scenario ${variant === 'good' ? 'passes' : 'fails with its stumble class'}`, async t => {
      const root = mkdtempSync(join(tmpdir(), 'flash-dx-eval-universal-'))
      t.after(() => rmSync(root, { recursive: true, force: true }))
      const server = await startServer(s => (variant === 'good' ? GOOD[s]! : BAD[s]!.code))
      t.after(() => server.close())
      const dump = join(root, 'dump')
      const argv = [CLI, '--spec', SPEC, '--trials', '1', '--base-url', server.url]
      const res = await spawnAsync(
        t,
        process.execPath,
        [...argv, '--credential-id', CREDENTIAL_ID, '--dump-dir', dump],
        {
          cwd: REPO_ROOT,
          env: { ...process.env, KOVO_DATA_DIR: dataDirWithKey(root) },
          signal: t.signal,
        },
      )
      assert.equal(res.status, 0, res.stderr)
      // 2 arms x 6 scenarios x 1 trial; every system prompt carries the live universal preamble.
      assert.equal(server.seen.length, 12)
      assert.ok(server.seen.every(r => r.auth === 'Bearer sk-loopback-test'))
      assert.deepEqual(new Set(server.seen.map(r => r.scenario)), new Set(Object.keys(GOOD)))
      assert.ok(
        server.seen.every(r => r.system.includes('await kovo.prove({ setup?, probe, observe?')),
      )
      const records = readFileSync(join(dump, 'trials.jsonl'), 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l) as DumpRecord)
      assert.equal(records.length, 12)
      for (const r of records) {
        const where = `${r.armId}/${r.scenarioId}: ${JSON.stringify(r.failures)}`
        if (variant === 'good') assert.deepEqual(r.failures, [], where)
        else
          assert.ok(
            r.failures.some(f => f.failureClass === BAD[r.scenarioId]!.failureClass),
            where,
          )
      }
    })
})
