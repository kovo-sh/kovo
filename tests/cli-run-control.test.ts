/**
 * Controlling a run from the CLI (hermetic: loopback fake Web-RPC server, temp dirs):
 *   - `kovo scan` stops waiting with `needs_human` (exit 3) the moment the run holds on a spent budget, naming
 *     the exact next commands, and leaves the held run waiting;
 *   - `kovo scan` answers at its next look about a run that was stopped, failed or paused before its scope was approved;
 *   - `kovo runs stop|pause|resume|budget` drive the lifecycle and `raise_budget` commands;
 *   - the first scan of a project names its budget: an agent that gives none gets a question, and nothing starts;
 *   - every answer about a scan at work says that only `kovo runs stop` ends it, also the one of a wait that is cut off;
 *   - `kovo runs inspect` reports the hold, the requests Kovo approved itself and the next commands.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, Server, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { startForTest } from './helpers/spawn-async.ts'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_DIR, rel)).href)
const { runCli } = await load('src/cli.mjs')
const wire = await load('src/wire.mjs')
const { labProjectName } = await load('src/lab-boot.mjs')
const { tellCutOff } = await load('src/run-stop.mjs')

const KOVO = join(PKG_DIR, 'bin', 'kovo.mjs')
const TOKEN = 'a'.repeat(64)
const PROJECT_ID = '11111111-1111-4111-8111-111111111111'
const RUN_ID = '22222222-2222-4222-8222-222222222222'
const APPROVAL_A = '33333333-3333-4333-8333-333333333333'
const APPROVAL_B = '55555555-5555-4555-8555-555555555555'
const ASSET_ID = '66666666-6666-4666-8666-666666666666'
const NOW = Date.UTC(2026, 11, 1, 12, 0, 0)
const ORIGIN = 'http://app.test'
type T = { after: (fn: () => unknown) => void }
type Call = { name: string; data: any }

const approval = (id: string, extra: Record<string, unknown> = {}) => ({
  id,
  runId: RUN_ID,
  origin: ORIGIN,
  method: 'DELETE',
  pathAndQuery: '/api/items/7',
  riskLevel: 'high',
  personaHandle: 'user-a',
  status: 'approved',
  decidedBy: 'auto-review:judge',
  ...extra,
})

type State = {
  run: Record<string, unknown>
  approvals: unknown[]
  findings?: unknown[]
  /** The server takes some time to end a run. */
  endsLate?: boolean
  /** It makes links to the dashboard; else none can be made. */
  makesLinks?: boolean
  /** The runs the project has had. */
  before?: unknown[]
  /** How the run is before its scope is approved, one look after the other; the last one stays. */
  unscoped?: { phase: string; status: string }[]
}

/** A fake Kovo whose run is `state` once scope is approved (discovery lands in review first). */
async function fakeKovo(t: T, state: State) {
  const calls: Call[] = []
  let scoped = false
  const byId = new Map(
    Object.keys(wire.SERVER_FN_MODULES).map((name: string) => [wire.serverFnId(name), name]),
  )
  const base = { id: RUN_ID, projectId: PROJECT_ID, scopeRevision: 0, budgetUsd: 25, spentUsd: 3 }
  const handlers: Record<string, (data: any) => unknown> = {
    projectData: () => ({
      assets: [{ origin: ORIGIN, thirdParty: false }],
      runs: state.before ?? [],
    }),
    createRun: () => ({ id: RUN_ID }),
    exportSarifAction: () => ({ filename: 'a.sarif', content: '{"version":"2.1.0","runs":[]}' }),
    commandRun: (data: { action: string }) => {
      if (data.action === 'scope') scoped = true
      if (data.action === 'stop' && !state.endsLate) state.run = { ...state.run, status: 'stopped' }
      return { id: RUN_ID }
    },
    runData: () =>
      scoped
        ? {
            run: { ...base, ...state.run },
            approvals: state.approvals,
            findings: state.findings ?? [],
          }
        : {
            run: {
              ...base,
              phase: 'review',
              status: 'waiting',
              candidates: [{ id: ASSET_ID, origin: ORIGIN }],
              ...(state.unscoped?.length === 1 ? state.unscoped[0] : state.unscoped?.shift()),
            },
            approvals: [],
          },
  }
  const server: Server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://x')
      if (state.makesLinks && url.pathname === '/_kovo/auth/pairing-link') {
        const link = { url: `http://${req.headers.host}/?bootstrap=once`, expiresAt: null }
        res.writeHead(200, { 'content-type': 'application/json' })
        return res.end(JSON.stringify(link))
      }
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
      const data = wire.decodePayload(JSON.parse(raw ?? 'null')).data
      calls.push({ name: name as string, data })
      let answer: object
      try {
        answer = { result: handler(data) }
      } catch (error) {
        answer = { error: { message: (error as Error).message } }
      }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(wire.encodePayload(answer).t))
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
  const commands = () => calls.filter(c => c.name === 'commandRun').map(c => c.data)
  return { url, calls, commands, markScoped: () => (scoped = true) }
}

/** A Kovo home whose lab registered PROJECT_ID for `repo`, so the scan targets the local lab. */
function labHome(t: T) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-run-control-'))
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

async function cli(
  argv: string[],
  cwd: string,
  env: Record<string, string> = {},
  overrides: object = {},
) {
  let stdout = ''
  let stderr = ''
  const code = await runCli(argv, {
    env,
    homedir: join(cwd, 'no-home'),
    cwd,
    sleep: async () => {},
    pollMs: 1,
    now: () => NOW,
    stdout: (s: string) => (stdout += s),
    stderr: (s: string) => (stderr += s),
    ...overrides,
  })
  return { code, stdout, stderr }
}

async function runs(t: T, state: State) {
  const { repo, home } = labHome(t)
  const fake = await fakeKovo(t, state)
  fake.markScoped()
  const conn = ['--dir', home, '--url', fake.url, '--token', TOKEN]
  const call = async (...argv: string[]) => {
    const r = await cli(['runs', ...argv, ...conn, '--json'], repo)
    assert.equal(r.stdout.trim().split('\n').length, 1, 'exactly one envelope on stdout')
    return { code: r.code, env: JSON.parse(r.stdout) }
  }
  return { fake, call }
}

const commandsOf = (env: { remediation: { command: string }[] }) =>
  env.remediation.map(r => r.command)

const SCAN = ['scan', '--origin', ORIGIN]
/** What an answer about a scan at work says. */
const WAITS =
  `Run \`kovo wait ${RUN_ID} --json\`, in the background if your tool can do that and tells you when it ends (Claude Code: ` +
  '`run_in_background`): it ends when the scan is over or asks the user. If your tool comes back while it still runs, do not end ' +
  'your turn: wait on it again, until it ends.'
const AT_WORK = { phase: 'investigation', status: 'running' }

test('the first scan of a project asks one yes-or-no question, and starts nothing before the yes', async t => {
  const { repo, home } = labHome(t)
  const state: State = { run: AT_WORK, approvals: [] }
  const fake = await fakeKovo(t, state)
  const at = ['--dir', home, '--url', fake.url]
  const typed = ['scan', '--project', PROJECT_ID, '--goal', "the user's notes", ...at, '--no-wait']
  const scan = async (more: string[], env = {}) => {
    const r = await cli([...typed, '--token', TOKEN, ...more], repo, env)
    const started = fake.calls.filter(c => c.name === 'createRun').map(c => c.data.budgetUsd)
    fake.calls.length = 0
    return { ...r, started }
  }

  const question = (sum: string) =>
    `Kovo is ready for the first scan of this app. It spends at most ${sum} on the AI model. It runs for up to 25 minutes, ` +
    'and then Kovo checks what it found, which can take as long again. Shall I start it?'
  const again = `kovo scan --project ${PROJECT_ID} --goal 'the user'\\''s notes' ${at.join(' ')}`
  // Without an amount the default; an amount the user has named before is in the question and in the command for yes.
  for (const [named, sum, usd] of [
    [[], '$25', '25'],
    [['--budget-usd', '7.5'], '$7.50', '7.5'],
    [['--budget-usd', '10.004'], '$10.004', '10.004'],
    [['--budget', 'deep'], '$50', '50'],
  ] as const) {
    const asked = await scan([...named, '--json'])
    assert.deepEqual([asked.code, asked.started], [3, []])
    const env = JSON.parse(asked.stdout)
    assert.equal(env.status, 'needs_human')
    assert.equal(env.data.question, question(sum))
    assert.match(
      env.data.message,
      /^No scan has started\. .*word for word, .*only yes and no.*On a no, run nothing/,
    )
    assert.doesNotMatch(asked.stdout, /\bquick\b|\bdeep\b/)
    assert.deepEqual(
      commandsOf(env),
      [usd, "'<amount>'"].map(n => `${again} --budget-usd ${n} --yes --no-wait --json`),
    )
    const said = env.remediation.map((r: { message: string }) => r.message)
    assert.match(said[0], /^If the user says yes, with your --token again/)
    assert.ok(!asked.stdout.includes(TOKEN), 'the token is a secret')
  }

  // The yes is in the command, also with an amount named as the answer; a build and a person in a terminal are not asked, and
  // neither is a later scan.
  assert.deepEqual((await scan(['--budget-usd', '25', '--yes', '--json'])).started, [25])
  assert.deepEqual((await scan(['--budget-usd', '40', '--yes', '--json'])).started, [40])
  assert.deepEqual((await scan(['--json'], { CI: 'true' })).started, [25])
  assert.deepEqual((await scan([])).started, [25])
  state.before = [{ id: RUN_ID, status: 'complete' }]
  const later = await scan(['--json'])
  assert.deepEqual([later.code, later.started], [0, [25]])
  const { message } = JSON.parse(later.stdout).data
  assert.ok(message.includes(`${WAITS} When the user says stop, run `), message)
  assert.ok(
    message.includes(
      `When the user says stop, run \`kovo runs stop ${RUN_ID} --json\` at once: ending the wait does not end the scan, ` +
        'which goes on spending.',
    ),
    message,
  )
})

const NO_SIGNALS = {
  skip: process.platform === 'win32' && 'Windows ends a process without a signal',
}
test('a wait that is cut off says that the scan goes on and what ends it', NO_SIGNALS, async t => {
  const { repo, home } = labHome(t)
  const fake = await fakeKovo(t, { run: AT_WORK, approvals: [] })
  fake.markScoped()
  const args = ['wait', RUN_ID, '--dir', home, '--url', fake.url, '--json']
  const env = { ...process.env, KOVO_TOKEN: TOKEN }
  const { child, output } = startForTest(t, process.execPath, [KOVO, ...args], { cwd: repo, env })
  const ended = new Promise(done => child.on('close', code => done(code)))
  while (!fake.calls.some(c => c.name === 'runData')) await new Promise(r => setTimeout(r, 20))
  child.kill('SIGTERM')
  assert.equal(await ended, 9, output())
  const answer = JSON.parse(output())
  assert.deepEqual([answer.status, answer.exitCode], ['interrupted', 9])
  assert.match(
    answer.data.message,
    /^This wait was interrupted, but no scan was\. When the user says stop, run /,
  )
  assert.deepEqual(commandsOf(answer), [
    `kovo runs stop ${RUN_ID} --json`,
    `kovo wait ${RUN_ID} --json`,
  ])
  assert.deepEqual(fake.commands(), [], 'the scan itself is left alone')

  const lines: string[] = []
  assert.equal(tellCutOff({ err: (line: string) => lines.push(line) }, null, [RUN_ID]), null)
  const line = `The scan ${RUN_ID} goes on, and spends money. To stop it: kovo runs stop ${RUN_ID}`
  assert.deepEqual(lines, [line])
  assert.equal(tellCutOff({}, null, []), null, 'without a scan there is nothing to say')
})

test('kovo runs stop ends the spending, and says so with what was found until then', async t => {
  const projection = { disposition: 'confirmed', effectiveSeverity: 'high', excludedReason: null }
  const finding = { id: 'f1', title: 'A note of another user', status: 'confirmed', projection }
  const { fake, call } = await runs(t, {
    ...{ run: AT_WORK, approvals: [], findings: [finding] },
    makesLinks: true,
  })
  const { code, env } = await call('stop', RUN_ID)
  assert.equal(code, 0)
  assert.deepEqual(
    fake.commands().map(c => c.action),
    ['stop'],
  )
  // As at the end of a scan: the last overview, and the link as the last words.
  const { url } = env.data.dashboardLink
  assert.equal(url, `${fake.url}/runs/${RUN_ID}?bootstrap=once`)
  const { message } = env.data
  const starts =
    'The scan has ended and spends nothing more. It spent $3.00. Found until then, and kept: 1 verified finding(s).'
  const ends = ` Run ${RUN_ID} is stopped (phase investigation). Open the full results: ${url} (this link works once).`
  assert.ok(message.startsWith(starts) && message.endsWith(ends), message)
  assert.match(env.data.overview, /^Kovo scan 22222222 {2}stopped\n[^]*Money spent +\S+ \$3\.00/)
  assert.equal(env.data.overviewNote, 'Agent: copy data.overview into your reply now.')
  assert.deepEqual([env.data.status, env.data.run.spentUsd], ['stopped', 3])
  assert.equal(env.data.run.verifiedFindings[0].title, finding.title)

  const slow = await runs(t, { run: AT_WORK, approvals: [], endsLate: true, makesLinks: true })
  const { data } = (await slow.call('stop', RUN_ID)).env
  assert.match(data.message, /^Kovo has not ended the scan yet: look again\./)
  const link = ` ${WAITS} Open this scan in the dashboard: ${data.dashboardLink.url} (this link works once).`
  assert.ok(data.message.endsWith(link), data.message)
})

test('kovo scan ends a budget-paused run with needs_human naming kovo runs budget --resume', async t => {
  const { repo, home } = labHome(t)
  const fake = await fakeKovo(t, {
    run: { phase: 'investigation', status: 'budget_paused', spentUsd: 25 },
    approvals: [],
  })
  const r = await cli(
    [...SCAN, '--yes', '--dir', home, '--url', fake.url, '--token', TOKEN, '--json'],
    repo,
  )
  assert.equal(r.code, 3, r.stderr)
  const env = JSON.parse(r.stdout)
  assert.deepEqual(env.data.hold, { kind: 'budget_paused', budgetUsd: 25, spentUsd: 25 })
  assert.match(env.data.message, /spent its \$25 budget/)
  assert.deepEqual(commandsOf(env), [
    `kovo runs budget ${RUN_ID} --budget-usd 50 --resume --json`,
    `kovo runs stop ${RUN_ID} --json`,
  ])
  assert.ok(
    !fake.commands().some(c => c.action === 'stop'),
    'a held run is left waiting, never stopped',
  )
})

test('kovo scan answers at its next look about a run that ended or was paused before its scope was approved', async t => {
  const { repo, home } = labHome(t)
  const ENDS = {
    stopped: [1, 'error', /did not complete \(status stopped\)/],
    failed: [1, 'error', /did not complete \(status failed\)/],
    paused: [3, 'needs_human', /is paused\. Ask the user whether to resume or stop it\./],
  } as const
  for (const [status, [code, answer, says]] of Object.entries(ENDS))
    for (const more of [[], ['--no-wait']]) {
      const unscoped = [
        { phase: 'discovery', status: 'running' },
        { phase: 'review', status },
      ]
      const fake = await fakeKovo(t, { run: AT_WORK, approvals: [], unscoped })
      const at = ['--dir', home, '--url', fake.url, '--token', TOKEN, '--json']
      let waits = 0
      const sleep = async () => assert.ok(++waits < 5, 'it goes on waiting')
      const r = await cli([...SCAN, '--yes', ...more, ...at], repo, {}, { sleep })
      const env = JSON.parse(r.stdout)
      assert.deepEqual([r.code, env.status, waits], [code, answer, 1], r.stdout)
      assert.match(env.data.message, says)
      assert.deepEqual(fake.commands(), [], 'nothing was approved')
    }
})

test('kovo runs stop / pause / resume / budget drive the run lifecycle', async t => {
  const { fake, call } = await runs(t, {
    run: { phase: 'investigation', status: 'paused' },
    approvals: [],
  })
  for (const action of ['stop', 'pause', 'resume']) {
    const r = await call(action, RUN_ID)
    assert.equal(r.code, 0, action)
    assert.equal(r.env.command, `runs ${action}`)
    assert.equal(fake.commands().at(-1).action, action)
  }
  const raised = await call('budget', RUN_ID, '--budget-usd', '60', '--resume')
  assert.equal(raised.code, 0)
  assert.deepEqual(
    {
      action: fake.commands().at(-1).action,
      budgetUsd: fake.commands().at(-1).budgetUsd,
      resume: fake.commands().at(-1).resume,
    },
    { action: 'raise_budget', budgetUsd: 60, resume: true },
  )
  const missing = await call('budget', RUN_ID)
  assert.equal(missing.code, 8)
})

test('kovo runs resume on a spent budget points at kovo runs budget instead of calling resume', async t => {
  const { fake, call } = await runs(t, {
    run: { phase: 'investigation', status: 'budget_paused', spentUsd: 25 },
    approvals: [],
  })
  const r = await call('resume', RUN_ID)
  assert.equal(r.code, 1)
  assert.deepEqual(commandsOf(r.env), [
    `kovo runs budget ${RUN_ID} --budget-usd 50 --resume --json`,
  ])
  assert.deepEqual(fake.commands(), [])
})

test('kovo runs inspect reports the hold and next commands', async t => {
  const state: State = { run: { phase: 'investigation', status: 'paused' }, approvals: [] }
  const { call } = await runs(t, state)
  const held = await call('inspect', RUN_ID)
  assert.equal(held.code, 0)
  assert.deepEqual(held.env.data.hold, { kind: 'paused' })
  assert.deepEqual(
    held.env.data.nextCommands.map((c: { command: string }) => c.command),
    [`kovo runs resume ${RUN_ID}`, `kovo runs stop ${RUN_ID}`],
  )
  assert.deepEqual(held.env.data.autoApproved, [])
  assert.ok(!('dashboardLink' in held.env.data), 'a paused run gets no link')
  assert.doesNotMatch(held.env.data.message, /Open the full results|kovo login/)

  state.run = { phase: 'investigation', status: 'running' }
  const working = await call('inspect', RUN_ID)
  assert.equal(working.code, 0)
  assert.deepEqual(working.env.data.hold, { kind: 'none' })
  assert.deepEqual(
    working.env.data.nextCommands.map((c: { command: string }) => c.command),
    [`kovo wait ${RUN_ID}`, `kovo runs stop ${RUN_ID}`],
  )
  assert.ok(!('dashboardLink' in working.env.data), 'a run still at work gets no link')
  assert.doesNotMatch(working.env.data.message, /Open the full results|kovo login/)
})

test('kovo runs inspect lists the requests Kovo approved itself with decidedBy and risk', async t => {
  const judged = approval(APPROVAL_B, {
    method: 'POST',
    pathAndQuery: '/api/notes?draft=1&token=benignCanaryBearer123456',
    status: 'approved',
    decidedBy: 'auto-review:judge',
    riskLevel: 'low',
    policyNote: 'Bounded in-app test note.',
    decidedAt: NOW,
  })
  const { call } = await runs(t, {
    run: { phase: 'complete', status: 'complete' },
    approvals: [
      judged,
      approval(APPROVAL_A, { status: 'approved', decidedBy: 'operator' }),
      approval('77777777-7777-4777-8777-777777777777', {
        status: 'denied',
        decidedBy: 'auto-review:judge',
      }),
    ],
  })
  const r = await call('inspect', RUN_ID)
  assert.equal(r.code, 0)
  const auto = r.env.data.autoApproved
  assert.equal(auto.length, 1, 'only auto-approved rows: never the operator decisions or denials')
  assert.equal(auto[0].id, APPROVAL_B)
  assert.equal(auto[0].decidedBy, 'auto-review:judge')
  assert.equal(auto[0].riskLevel, 'low')
  assert.equal(auto[0].reason, 'Bounded in-app test note.')
  assert.equal(auto[0].decidedAt, new Date(NOW).toISOString())
  assert.ok(!JSON.stringify(auto).includes('benignCanaryBearer123456'), 'the URL is redacted')
  assert.match(r.env.data.message, /Kovo approved 1 request\(s\) itself/)
})

test('kovo runs inspect of an ended run points at kovo runs export', async t => {
  const { call } = await runs(t, {
    run: { phase: 'complete', status: 'complete' },
    approvals: [approval(APPROVAL_A)],
  })
  const done = await call('inspect', RUN_ID)
  assert.deepEqual(done.env.data.hold, { kind: 'none' })
  assert.deepEqual(commandsOf(done.env), [`kovo runs export ${RUN_ID} --json`])

  // This server makes no link: the rest of the answer stands, and names the command that makes one, never the bare address.
  const stopped = await call('stop', RUN_ID)
  for (const { code, env } of [done, stopped]) {
    assert.equal(code, 0)
    assert.equal(env.data.dashboardLink, null)
    const command = `Open the full results: run \`kovo login --run ${RUN_ID}\` for a link (none could be made now: `
    assert.ok(env.data.message.includes(command), env.data.message)
    assert.ok(!JSON.stringify(env).includes(`/runs/${RUN_ID}`))
  }
})
