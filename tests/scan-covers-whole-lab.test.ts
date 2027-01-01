/**
 * A scan of a lab covers every address that the lab's project approves, whichever of them `--origin` names, and says which it leaves
 * out. Two real labs are registered as `kovo lab boot` does it (the app, its Supabase gateway, a second address), and the real CLI
 * scans them over a loopback server that holds the real store, its inventory and its recommendation. No Docker, model or network.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { and, desc, eq, inArray, lt, sql } from 'drizzle-orm'
import * as domain from '../src/domain.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import { personasRpc } from '../src/server/app/rpc/personas.ts'
import { projectsRpc } from '../src/server/app/rpc/projects.ts'
import { buildBoundedRunProjection } from '../src/server/app/rpc/run-projection.ts'
import { runPrimaryOriginOf } from '../src/server/orchestration/run-egress-seal.ts'
import * as tables from '../src/server/storage/schema.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { storeLegacyLabScope } from './helpers/legacy-lab-scope.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { withEnv } from './helpers/with-env.ts'
import { placeRun } from './helpers/place-run.ts'

const load = (name: string): Promise<any> => import(`../packages/cli/src/${name}` as string)
const { runCli } = await load('cli.mjs')
const { labHost, labProjectName } = await load('lab-engine.mjs')
const { writeLabRecord } = await load('lab-record.mjs')
const { registerLabProject } = await load('lab-register.mjs')
const wire = await load('wire.mjs')

const DEPS = {
  ...{ tables, and, desc, eq, inArray, lt, sql },
}
const SARIF = JSON.stringify({ version: '2.1.0', runs: [{ results: [] }] })

async function world(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const root = mkdtempSync(join(tmpdir(), 'kovo-whole-lab-'))
  const [home, data] = [join(root, 'home'), join(root, 'data')]
  mkdirSync(join(home, 'labs'), { recursive: true })
  mkdirSync(data)
  const db = openPrimedStore(data)
  t.after(() => {
    db.close()
    rmSync(root, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const ctx = createActionContext({ store: () => db })
  const runData = (runId: string) => buildBoundedRunProjection(db, runId, DEPS)
  const handlers: Record<string, (data: any) => unknown> = {
    workspaceData: () => projectsRpc.workspaceData(ctx),
    projectData: input => projectsRpc.projectData(ctx, input),
    createProject: input => projectsRpc.createProject(ctx, domain.newProject.parse(input)),
    addProjectAsset: input => projectsRpc.addProjectAsset(ctx, domain.projectAsset.parse(input)),
    registerLabGateway: input =>
      personasRpc.registerLabGateway(ctx, domain.registerLabGatewaySchema.parse(input)),
    createRun: input => {
      const { id } = db.createRun(domain.newRun.parse(input))
      db.command({ requestId: randomUUID(), runId: id, action: 'discover', consent: true })
      return { id }
    },
    commandRun: input => db.command(domain.runCommand.parse(input), true),
    runData: ({ runId }) => runData(runId),
    exportSarifAction: () => ({ filename: 'kovo.sarif', content: SARIF }),
  }
  const rpc = async (name: string, input: unknown) => handlers[name]!(input)
  const names = new Map(
    Object.keys(wire.SERVER_FN_MODULES).map(name => [wire.serverFnId(name), name]),
  )
  const { origin: url } = await listenDisposable(t, async (req, res) => {
    let body = ''
    for await (const chunk of req) body += chunk
    const at = new URL(req.url!, 'http://x')
    const handler = handlers[names.get(at.pathname.split('/').at(-1)!) ?? '']
    if (handler === undefined) return void res.writeHead(404).end('{}')
    const payload = JSON.parse(body || at.searchParams.get('payload') || 'null')
    const input = payload === null ? undefined : wire.decodePayload(payload).data
    try {
      // As over the wire: `undefined` members are not sent.
      const result = JSON.parse(JSON.stringify(await handler(input)))
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(wire.encodePayload({ result }).t))
    } catch (error) {
      // As the server answers a refusal: HTTP 500 with the message in an error node.
      const s = { message: { t: 1, s: (error as Error).message } }
      const v = [{ t: 25, i: 1, s, c: '$TSR/Error' }]
      res.writeHead(500, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ t: 10, i: 0, p: { k: ['error'], v }, o: 0 }))
    }
  })

  /** What `kovo lab boot` leaves behind for an app in this folder, with a Supabase gateway. */
  const boot = async (folder: string) => {
    const repo = join(root, folder)
    mkdirSync(repo, { recursive: true })
    const project: string = labProjectName(repo)
    const at = (service: string, port: number) =>
      `http://${labHost({ project, form: 'plain' }, service)}:${port}`
    const [app, gateway] = [at('web', 3000), at('supabase', 8000)]
    const registered = await registerLabProject(rpc, null, app, folder, {
      ...{ kind: 'gateway', origin: gateway, publicHeaders: [] },
      ...{ tokens: { kind: 'as_sent' }, calledAs: { kind: 'itself' } },
    })
    assert.equal(registered.kind, 'registered', JSON.stringify(registered))
    const { projectId } = registered as { projectId: string }
    writeLabRecord(home, project, {
      ...{ projectId, origin: app, restore: null, hostPorts: [] },
    })
    const add = (origin: string, thirdParty = false) =>
      rpc('addProjectAsset', {
        ...{ requestId: randomUUID(), projectId, origin, source: 'kovo lab address', thirdParty },
      })
    /** A public address that an older Kovo saved in the project; no call would save it today. */
    const stored = (origin: string, thirdParty = false) => {
      db.projectsRepo.saveCandidate(projectId, { origin, source: 'kovo lab address', thirdParty })
      if (!thirdParty) storeLegacyLabScope(db, projectId, origin)
    }
    return { repo, projectId, app, gateway, at, add, stored }
  }

  const cli = async (cwd: string, ...argv: string[]) => {
    let stdout = ''
    const code = await runCli([...argv, '--json'], {
      env: { KOVO_HOME: home, KOVO_URL: url, KOVO_TOKEN: 'a'.repeat(64) },
      ...{ homedir: root, cwd, platform: 'linux', sleep: async () => {}, pollMs: 1 },
      runner: async () => ({ code: 127, stdout: '', stderr: 'no such program' }),
      ...{ stdout: (s: string) => (stdout += s), stderr: () => {} },
    })
    const answer = JSON.parse(stdout)
    assert.equal(code, answer.exitCode)
    return answer
  }
  /** Start a scan from a folder; `approved`: what the server approved for its run. */
  const scan = async (cwd: string, ...argv: string[]) => {
    const answer = await cli(cwd, 'scan', '--no-wait', '--budget', 'quick', ...argv)
    const { runId } = answer.data
    if (answer.status !== 'ok') return { ...answer, runId, approved: [] }
    const run = db.run(runId)
    const approved = run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin)
    return { ...answer, runId, approved: approved.sort() }
  }
  const originFlags = (...origins: string[]) => origins.flatMap(origin => ['--origin', origin])
  return { root, db, rpc, boot, cli, scan, originFlags }
}

test('--origin of the app, of the gateway, of both and none: each scan of a lab has the same scope', async t => {
  const w = await world(t)
  const lab = await w.boot('app-a')
  const other = await w.boot('app-b')
  const whole = [lab.app, lab.gateway].sort()
  for (const named of [[], [lab.app], [lab.gateway], [lab.app, lab.gateway]]) {
    // Without `--origin` the folder says which lab; with it, any folder does.
    const { approved, data, runId } = await w.scan(
      named.length === 0 ? lab.repo : w.root,
      ...w.originFlags(...named),
    )
    assert.deepEqual(approved, whole, `--origin ${named.join(' ')}`)
    assert.equal(data.projectId, lab.projectId)
    assert.deepEqual(data.target, {
      kind: 'local_lab',
      covers: [lab.app, lab.gateway],
      notCovered: [],
    })
    assert.doesNotMatch(data.message, /Not covered/)
    // The gateway's name sorts first; the target of the run is the app all the same.
    assert.equal(runPrimaryOriginOf(w.db.run(runId)), lab.app)
  }
  assert.deepEqual((await w.scan(other.repo)).approved, [other.app, other.gateway].sort())
})

test('a second address, by a boot or by hand, is covered with and without --origin', async t => {
  const w = await world(t)
  const lab = await w.boot('app-a')
  await lab.add(lab.at('api', 3001))
  await lab.add('http://search:7700')
  const whole = [lab.app, lab.gateway, lab.at('api', 3001), 'http://search:7700'].sort()
  for (const named of [[], [lab.app], [lab.at('api', 3001)]])
    assert.deepEqual((await w.scan(lab.repo, ...w.originFlags(...named))).approved, whole)
})

test('the answer and the report name what a scan leaves out, each with its reason', async t => {
  const w = await world(t)
  const lab = await w.boot('app-a')
  const other = await w.boot('app-b')
  lab.stored('https://cdn.example.com', true)
  // An older Kovo added the address of a second lab when both were named.
  await lab.add(other.app)
  await lab.add(lab.at('admin', 9000))
  const { assets } = (await w.rpc('projectData', { projectId: lab.projectId })) as any
  w.db.updateProjectAssetScope({
    ...{ requestId: randomUUID(), projectId: lab.projectId, approveInDefaultScope: false },
    assetId: assets.find((a: any) => a.origin === lab.at('admin', 9000)).id,
  })
  const target = {
    kind: 'local_lab',
    covers: [lab.app, lab.gateway],
    notCovered: [
      { origin: lab.at('admin', 9000), reason: "it is not approved in the project's inventory" },
      { origin: other.app, reason: 'it belongs to the lab of another app' },
      { origin: 'https://cdn.example.com', reason: 'the project has it as a third-party service' },
    ],
  }
  const started = await w.scan(lab.repo, '--origin', lab.app)
  assert.deepEqual(started.approved, [lab.app, lab.gateway].sort())
  assert.deepEqual(started.data.target, target)
  const said = target.notCovered.map(({ origin, reason }) => `${origin} (${reason})`)
  assert.ok(started.data.message.includes(`Not covered by this scan: ${said.join(', ')}.`))

  placeRun(w.db, started.runId, { status: 'complete', phase: 'complete' })
  const ended = await w.cli(lab.repo, 'wait', started.runId)
  assert.deepEqual(ended.data.target, target)
  assert.ok(ended.data.message.includes(`Not covered by this scan: ${said.join(', ')}.`))

  await w.cli(lab.repo, 'runs', 'export', started.runId, '--repo', lab.repo)
  const dir = join(lab.repo, '.kovo', 'runs', started.runId)
  const report = readFileSync(join(dir, 'report.md'), 'utf8')
  assert.ok(report.includes(`- **Addresses covered:** ${target.covers.join(', ')}\n`))
  const notTested = report.slice(report.indexOf('\n## Not tested\n'))
  assert.ok(notTested.includes(said.map(line => `- ${line}\n`).join('')), report)
  const { covers, notCovered } = target
  assert.deepEqual(JSON.parse(readFileSync(join(dir, 'run.json'), 'utf8')).addresses, {
    ...{ covers, notCovered },
  })
})

test('a live address that an older Kovo saved in a lab project needs permission, and a yes still does not scan it', async t => {
  const w = await world(t)
  const lab = await w.boot('app-a')
  const live = 'https://staging.example.com'
  await assert.rejects(lab.add(live), /Enter an allowed local-lab/, 'no call saves it today')
  lab.stored(live)
  const ways = [[], [lab.app], [lab.gateway]]
  for (const named of ways) {
    const asked = await w.scan(lab.repo, ...w.originFlags(...named))
    assert.equal(asked.status, 'needs_human', asked.data.message)
    assert.equal(asked.data.target.origin, live)
  }
  const runsOf = async (): Promise<{ id: string }[]> =>
    ((await w.rpc('projectData', { projectId: lab.projectId })) as any).runs
  assert.deepEqual(await runsOf(), [], 'nothing starts before the answer')

  const confirm = ['--environment', 'staging', '--owner-confirmed', '--approvals', 'review']
  assert.equal((await w.cli(lab.repo, 'target', 'confirm', live, ...confirm)).status, 'ok')
  // The yes lets the scan ask the server, which takes no public address as the target of a lab: the run ends with nothing approved.
  const liveAlone = ['--project', lab.projectId, '--origin', live]
  for (const argv of [...ways.map(named => w.originFlags(...named)), liveAlone]) {
    const before = new Set((await runsOf()).map(run => run.id))
    const refused = await w.scan(lab.repo, ...argv)
    assert.equal(refused.status, 'error', argv.join(' '))
    assert.match(refused.data.message, /Enter an allowed local-lab HTTP\/HTTPS origin/)
    const made = (await runsOf()).filter(run => !before.has(run.id))
    assert.equal(made.length, 1)
    const run = w.db.run(made[0]!.id)
    assert.deepEqual(run.approved, [], argv.join(' '))
    assert.equal(run.status, 'stopped')
    assert.equal(run.approvalPolicy, 'strict', 'the policy the user picked for it')
  }
})

test('a second lab, or a name that the project does not have, starts nothing and adds nothing', async t => {
  const w = await world(t)
  const lab = await w.boot('app-a')
  const other = await w.boot('app-b')
  const refused = async (why: RegExp, command: string, ...argv: string[]) => {
    const { status, data, remediation } = await w.scan(lab.repo, ...argv)
    assert.equal(status, 'usage', data.message)
    assert.match(data.message, why)
    assert.equal(remediation[0].command, command)
  }
  const both = /Scan one lab at a time/
  const first = `kovo scan --origin ${lab.app} --json`
  await refused(both, first, ...w.originFlags(lab.app, other.app))
  await refused(both, first, ...w.originFlags(lab.gateway, other.gateway))
  await refused(both, first, '--project', lab.projectId, '--origin', other.gateway)
  const db = lab.at('db', 5432)
  await refused(/not in the project of this lab/, `kovo lab address ${db} --json`, '--origin', db)
  const { assets, runs } = (await w.rpc('projectData', { projectId: lab.projectId })) as any
  assert.deepEqual(assets.map((a: any) => a.origin).sort(), [lab.app, lab.gateway].sort())
  assert.deepEqual(runs, [])
})
