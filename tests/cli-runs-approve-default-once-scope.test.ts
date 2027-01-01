/**
 * `kovo runs approve` defaults to a one-shot approval: every step it approves is sent with an explicit scope, `once`
 * unless the user asked for more, so no step leases its route by default. Hermetic: loopback fake Web-RPC server.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, Server, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_DIR, rel)).href)
const { runCli } = await load('src/cli.mjs')
const wire = await load('src/wire.mjs')

const TOKEN = 'b'.repeat(64)
const RUN_ID = '22222222-2222-4222-8222-222222222222'
const APPROVAL_A = '33333333-3333-4333-8333-333333333333'
const APPROVAL_B = '55555555-5555-4555-8555-555555555555'
const NOW = Date.UTC(2026, 11, 1, 12, 0, 0)
const ORIGIN = 'http://app.test'
type T = { after: (fn: () => unknown) => void }

const pendingPost = (id: string) => ({
  id,
  runId: RUN_ID,
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: '/api/items',
  rationale: 'Differential probe: user A creates an item in tenant B.',
  requestPreview: 'POST /api/items',
  riskLevel: 'medium',
  personaHandle: 'user-a',
  status: 'pending',
  expiresAt: NOW + 600_000,
})

async function fakeKovo(t: T) {
  const calls: { name: string; data: any }[] = []
  const byId = new Map(
    Object.keys(wire.SERVER_FN_MODULES).map((name: string) => [wire.serverFnId(name), name]),
  )
  const handlers: Record<string, (data: any) => unknown> = {
    commandRun: () => ({ id: RUN_ID }),
    runData: () => ({
      run: { id: RUN_ID, phase: 'investigation', status: 'running', scopeRevision: 0 },
      approvals: [pendingPost(APPROVAL_A), pendingPost(APPROVAL_B)],
      findings: [],
    }),
  }
  const server: Server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://x')
      const name = byId.get(/^\/_serverFn\/([0-9a-f]{64})$/.exec(url.pathname)?.[1] ?? '')
      const handler = name === undefined ? undefined : handlers[name]
      if (!handler || req.headers.cookie !== `kovo_local=${TOKEN}`) {
        res.writeHead(404)
        return res.end('{}')
      }
      const raw =
        req.method === 'GET'
          ? url.searchParams.get('payload')
          : Buffer.concat(chunks).toString('utf8')
      calls.push({ name: name as string, data: wire.decodePayload(JSON.parse(raw ?? 'null')).data })
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(wire.encodePayload({ result: handler(calls.at(-1)!.data) }).t))
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(
    () =>
      new Promise<void>(r => {
        server.closeAllConnections()
        server.close(() => r())
      }),
  )
  const url = `http://127.0.0.1:${(server.address() as { port: number }).port}`
  return { url, commands: () => calls.filter(c => c.name === 'commandRun').map(c => c.data) }
}

async function approve(t: T, args: string[], terminal?: object) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-approve-once-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const fake = await fakeKovo(t)
  let stderr = ''
  const code = await runCli(
    [
      'runs',
      'approve',
      RUN_ID,
      ...args,
      '--dir',
      root,
      '--url',
      fake.url,
      '--token',
      TOKEN,
      ...(terminal === undefined ? ['--json'] : []),
    ],
    {
      env: {},
      homedir: join(root, 'no-home'),
      cwd: root,
      sleep: async () => {},
      pollMs: 1,
      now: () => NOW,
      stdout: () => {},
      stderr: (s: string) => (stderr += s),
      ...terminal,
    },
  )
  assert.equal(code, 0, stderr)
  return fake.commands()
}

test('kovo runs approve <id> without --scope approves that one step once (no unscoped route lease)', async t => {
  const sent = await approve(t, [APPROVAL_A])
  assert.deepEqual(sent, [
    {
      requestId: sent[0]?.requestId,
      runId: RUN_ID,
      action: 'decide_approval',
      approvalId: APPROVAL_A,
      decision: 'approved',
      scope: 'once',
    },
  ])
})

test('kovo runs approve --all approves each pending step once, never via approve_all_pending', async t => {
  // `--all` is for a person in a terminal, who reads the list and says yes.
  const sent = await approve(t, ['--all'], { interactive: true, ask: async () => 'y' })
  assert.ok(
    !sent.some(c => c.action === 'approve_all_pending'),
    'each listed step is decided by name',
  )
  assert.deepEqual(
    sent.map(c => [c.action, c.approvalId, c.decision, c.scope]),
    [
      ['decide_approval', APPROVAL_A, 'approved', 'once'],
      ['decide_approval', APPROVAL_B, 'approved', 'once'],
    ],
  )
})

test('clean twin: an explicit --scope route is still forwarded verbatim', async t => {
  const sent = await approve(t, [APPROVAL_A, '--scope', 'route'])
  assert.deepEqual(
    sent.map(c => [c.action, c.approvalId, c.scope]),
    [['decide_approval', APPROVAL_A, 'route']],
  )
})
