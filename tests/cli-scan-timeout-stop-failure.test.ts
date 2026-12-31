/**
 * `kovo scan --timeout` reaching its deadline sends `commandRun` stop. When that stop request fails (the server is
 * busy, restarting, or refuses it), the CLI must not report `run <id> was stopped`: the run is still spending budget.
 * Hermetic: loopback fake Web-RPC server, temp dirs, virtual clock jumped past the deadline once scope is approved.
 * The clean twin (stop succeeds) keeps reporting the run as stopped.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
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
const { labProjectName } = await load('src/lab-boot.mjs')

const TOKEN = 'a'.repeat(64)
const PROJECT_ID = '11111111-1111-4111-8111-111111111111'
const RUN_ID = '22222222-2222-4222-8222-222222222222'
const ASSET_ID = '66666666-6666-4666-8666-666666666666'
const NOW = Date.UTC(2026, 11, 1, 12, 0, 0)
const ORIGIN = 'http://app.test'
type T = { after: (fn: () => unknown) => void }

/** A fake Kovo whose run keeps running after scope; `stopRefused` makes the stop command answer HTTP 500. */
async function fakeKovo(t: T, stopRefused: boolean) {
  const actions: string[] = []
  const state = { scoped: false }
  const byId = new Map(
    Object.keys(wire.SERVER_FN_MODULES).map((name: string) => [wire.serverFnId(name), name]),
  )
  const base = { id: RUN_ID, projectId: PROJECT_ID, scopeRevision: 0, budgetUsd: 25, spentUsd: 3 }
  const server: Server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://x')
      const name = byId.get(/^\/_serverFn\/([0-9a-f]{64})$/.exec(url.pathname)?.[1] ?? '')
      if (name === undefined || req.headers.cookie !== `kovo_local=${TOKEN}`) {
        res.writeHead(404)
        return res.end('{}')
      }
      const raw =
        req.method === 'GET'
          ? url.searchParams.get('payload')
          : Buffer.concat(chunks).toString('utf8')
      const data = wire.decodePayload(JSON.parse(raw ?? 'null')).data
      let result: unknown
      if (name === 'projectData') result = { assets: [{ origin: ORIGIN, thirdParty: false }] }
      else if (name === 'createRun') result = { id: RUN_ID }
      else if (name === 'commandRun') {
        actions.push(data.action)
        if (data.action === 'scope') state.scoped = true
        if (data.action === 'stop' && stopRefused) {
          res.writeHead(500, { 'content-type': 'text/plain' })
          return res.end('server restarting')
        }
        result = { id: RUN_ID }
      } else if (name === 'runData') {
        result = state.scoped
          ? {
              run: { ...base, phase: 'investigation', status: 'running' },
              approvals: [],
              findings: [],
            }
          : {
              run: {
                ...base,
                phase: 'review',
                status: 'waiting',
                candidates: [{ id: ASSET_ID, origin: ORIGIN }],
              },
              approvals: [],
            }
      } else {
        res.writeHead(404)
        return res.end('{}')
      }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(wire.encodePayload({ result }).t))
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
  return { url: `http://127.0.0.1:${(server.address() as { port: number }).port}`, actions, state }
}

function labHome(t: T) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-scan-timeout-stop-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const home = join(root, 'home')
  mkdirSync(join(repo, '.git'), { recursive: true })
  mkdirSync(join(home, 'labs'), { recursive: true })
  writeFileSync(
    join(home, 'labs', `${labProjectName(repo)}.json`),
    JSON.stringify({ projectId: PROJECT_ID, origin: ORIGIN }),
  )
  return { repo, home }
}

async function scanUntilTimeout(t: T, stopRefused: boolean) {
  const { repo, home } = labHome(t)
  const fake = await fakeKovo(t, stopRefused)
  let stdout = ''
  let stderr = ''
  const code = await runCli(
    [
      'scan',
      '--origin',
      ORIGIN,
      '--budget',
      'standard',
      '--timeout',
      '10',
      '--dir',
      home,
      '--url',
      fake.url,
      '--token',
      TOKEN,
      '--json',
    ],
    {
      env: {},
      homedir: join(repo, 'no-home'),
      cwd: repo,
      sleep: async () => {},
      pollMs: 1,
      // Virtual clock: once scope is approved, time is past the 10 s deadline.
      now: () => (fake.state.scoped ? NOW + 60_000 : NOW),
      stdout: (s: string) => (stdout += s),
      stderr: (s: string) => (stderr += s),
    },
  )
  return { code, env: JSON.parse(stdout), stderr, actions: fake.actions }
}

test('kovo scan --timeout: a refused stop request is not reported as "run was stopped"', async t => {
  const r = await scanUntilTimeout(t, true)
  assert.ok(r.actions.includes('stop'), 'the timeout sent a stop request')
  assert.notEqual(r.code, 0, r.stderr)
  const text = JSON.stringify(r.env)
  assert.doesNotMatch(
    text,
    new RegExp(`run ${RUN_ID} was stopped`),
    `the stop request failed, yet the CLI claims the run was stopped: ${r.env.data?.message ?? text}`,
  )
})

test('kovo scan --timeout (clean twin): an accepted stop request is reported as stopped', async t => {
  const r = await scanUntilTimeout(t, false)
  assert.ok(r.actions.includes('stop'), 'the timeout sent a stop request')
  assert.notEqual(r.code, 0, r.stderr)
  assert.match(JSON.stringify(r.env), new RegExp(`run ${RUN_ID} was stopped`))
})
