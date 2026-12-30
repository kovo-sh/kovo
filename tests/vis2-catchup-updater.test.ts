/**
 * The devbox viewer's updater, run as the real program against a git repository, a runs folder and a live socket of its
 * own. Only the package download (`npm`), the service manager (`systemctl`) and `ssh` are stand-ins on PATH: a worker is a
 * home folder here, and the one place with an `npm`. The checkout the updater runs from has no packages.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { request } from 'node:http'
import { tmpdir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test, type TestContext } from 'node:test'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO = resolve(import.meta.dirname, '..')
const DEPLOY = 'tools/run-viewer/deploy'
const HOST = 'viewer.tailnet.example'
const WORKER = 'builder-1'

/**
 * A viewer in one file. `MODE`: `ok`; `500` fails to list runs; `bad_run` fails to open one; `other_pages` has pages of another commit; `down` works on the updater's
 * socket but not as the service.
 */
const server = (mode: string) => `
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { parseArgs } from 'node:util'
import '../../src/server/observability/used.ts'
import type { Unused } from '../../src/types-only.ts'
const MODE: string = '${mode}'
const string = { type: 'string' } as const
const { values } = parseArgs({ options: { roots: string, socket: string, auth: string, 'allowed-hosts': string } })
if (MODE === 'down' && values['allowed-hosts'] === '${HOST}') throw new Error('does not come up')
const { commit } = JSON.parse(readFileSync(import.meta.dirname + '/release.json', 'utf8'))
const page = readFileSync(import.meta.dirname + '/dist/index.html', 'utf8')
const built = JSON.parse(readFileSync(import.meta.dirname + '/dist/viewer-build.json', 'utf8')).commit
const viewerCommit = MODE === 'other_pages' ? 'another commit' : built
createServer(({ url }, response) => {
  const status = (MODE === '500' && url === '/api/runs') || (MODE === 'bad_run' && url === '/api/runs/r1') ? 500 : 200
  const runs = [{ runId: 'r1', state: { kind: 'open', running: false } }]
  response.writeHead(status, { 'x-kovo-viewer-commit': commit })
  response.end(url === '/' ? page : JSON.stringify(url === '/api/runs' ? { runs, viewerCommit } : { kind: 'open' }))
}).listen(values.socket, () => console.log('Run viewer: up'))
process.on('SIGTERM', () => process.exit(0))
`
const FAKE_VITE = `
import { existsSync, mkdirSync, writeFileSync } from 'node:fs'
if (existsSync('tools/run-viewer/ui/broken.ts')) {
  console.error('\\u001b[31mbroken.ts: Unexpected token\\u001b[0m NO_COLOR=' + process.env.NO_COLOR)
  process.exit(1)
}
mkdirSync('tools/run-viewer/dist')
const commit = process.env.KOVO_RUN_VIEWER_COMMIT
writeFileSync('tools/run-viewer/dist/index.html', '<title>pages</title>')
writeFileSync('tools/run-viewer/dist/viewer-build.json', JSON.stringify({ commit }))
writeFileSync('tools/run-viewer/ui-modules.json', JSON.stringify(['src/components/shared-part.ts']))
`

/** Loaded into the updater: notes each request made with `node:http` or `fetch`, wherever it goes. */
const RECORDER = (file: string) => `
import { appendFileSync } from 'node:fs'
import { subscribe } from 'node:diagnostics_channel'
for (const channel of ['http.client.request.start', 'undici:request:create'])
  subscribe(channel, ({ request }) => appendFileSync(${JSON.stringify(file)}, request.method + '\\n'))
`

function command(file: string, args: readonly string[], cwd: string): string {
  const { status, stdout, stderr } = spawnSync(file, args, { cwd, encoding: 'utf8' })
  assert.equal(status, 0, `${file} ${args.join(' ')}: ${stderr}`)
  return stdout.trim()
}

type Files = Readonly<Record<string, string | null>>

/** A repository with a main branch, a checkout of it that holds the real updater, a worker, and the stand-ins. */
function devbox(t: TestContext, { npm }: { npm: string }) {
  const home = mkdtempSync(join(tmpdir(), 'kvu-'))
  const [origin, checkout, app, runs, bin] = ['origin', 'checkout', 'app', 'runs', 'bin'].map(
    name => join(home, name),
  ) as [string, string, string, string, string]
  const socket = join(home, 'live.sock')
  const pidFile = join(home, 'pid')
  const restarts = join(home, 'restarts')
  for (const dir of [origin, runs, bin]) mkdirSync(dir)
  const git = (...args: string[]) => command('git', args, origin)
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 'test')
  git('config', 'user.email', 'test@team.example')

  const script = (name: string, body: string) => {
    writeFileSync(join(bin, name), `#!/usr/bin/env bash\nset -eu\n${body}\n`)
    chmodSync(join(bin, name), 0o755)
  }
  script('npm', 'echo "npm must not run on the devbox" >&2; exit 1')
  const worker = join(home, WORKER)
  mkdirSync(join(worker, 'bin'), { recursive: true })
  writeFileSync(join(worker, 'bin/npm'), `#!/usr/bin/env bash\nset -eu\n${npm}\n`, { mode: 0o755 })
  script(
    'ssh',
    `while [[ "$1" == -o ]]; do shift 2; done
[[ -d "${home}/$1/bin" ]] || { echo "no route to $1" >&2; exit 255; }
export HOME="${home}/$1" PATH="${home}/$1/bin:$PATH"
shift
cd "$HOME" && exec sh -c "$*"`,
  )
  script(
    'systemctl',
    `echo "$*" >>"${restarts}"
[[ ! -e "${home}/denied" ]] || { echo 'Access denied' >&2; exit 1; }
if [[ -s "${pidFile}" ]]; then kill "$(<"${pidFile}")" 2>/dev/null || true; fi
rm -f "${socket}"
cd "${app}/current"
"${process.execPath}" tools/run-viewer/server.mts --roots "${runs}" --socket "${socket}" --auth none \\
  --allowed-hosts ${HOST} >/dev/null 2>&1 &
echo $! >"${pidFile}"`,
  )
  const recorder = join(home, 'recorder.mjs')
  const requests = join(home, 'requests')
  writeFileSync(recorder, RECORDER(requests))
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    PATH: `${bin}:${process.env.PATH}`,
    KOVO_TMPDIR: home,
  }
  t.after(() => {
    if (existsSync(pidFile))
      try {
        process.kill(Number(readFileSync(pidFile, 'utf8')))
      } catch (error) {
        assert.equal((error as NodeJS.ErrnoException).code, 'ESRCH')
      }
    rmSync(home, { recursive: true, force: true })
  })

  /** Null deletes a file. */
  const commit = (files: Files): string => {
    for (const [path, text] of Object.entries(files)) {
      const file = join(origin, path)
      mkdirSync(dirname(file), { recursive: true })
      if (text === null) rmSync(file)
      else writeFileSync(file, text)
    }
    git('add', '-A')
    git('commit', '-qm', 'change')
    return git('rev-parse', 'HEAD')
  }
  return {
    ...{ home, origin, checkout, app, runs, worker, commit },
    /** The checkout the updater runs from; it stays at its commit, as the updater must not depend on it. */
    clone() {
      command('git', ['clone', '-q', origin, checkout], home)
      for (const path of ['tools/run-viewer', 'scripts/lib', 'src/shared', 'src/step-status.ts'])
        cpSync(join(REPO, path), join(checkout, path), { recursive: true })
      assert.equal(existsSync(join(checkout, 'node_modules')), false)
    },
    async update(extra: readonly string[] = []) {
      const args = ['--app', app, '--roots', runs, '--auth', 'none', '--live', `unix:${socket}`]
      const { child } = spawnDisposable(
        t,
        process.execPath,
        [
          ...['--import', recorder],
          join(checkout, DEPLOY, 'update-devbox.mts'),
          ...[...args, '--live-host', HOST, '--live-wait-seconds', '4'],
          ...['--build-workers', WORKER, '--remote-repo', REPO, '--build-dir', '~/build'],
          ...extra,
        ],
        { env, stdio: ['ignore', 'pipe', 'pipe'] },
      )
      assert.ok(child.stdout && child.stderr)
      let output = ''
      for (const stream of [child.stdout, child.stderr])
        stream.setEncoding('utf8').on('data', chunk => (output += chunk))
      const [code] = await once(child, 'close')
      return { code, output }
    },
    /** As the operator does once the first release is there. */
    startService: () => assert.equal(spawnSync(join(bin, 'systemctl'), ['start']).status, 0),
    denyRestarts: (isDenied: boolean) =>
      isDenied ? writeFileSync(join(home, 'denied'), '') : rmSync(join(home, 'denied')),
    restarts: () => readFileSync(restarts, 'utf8').trim().split('\n').length,
    pid: () => readFileSync(pidFile, 'utf8'),
    link: (name: string) =>
      existsSync(join(app, name)) ? basename(readlinkSync(join(app, name))) : null,
    status: () => JSON.parse(readFileSync(join(app, 'status.json'), 'utf8')),
    /** The method of every HTTP request the updater itself has made so far. */
    requests: () => readFileSync(requests, 'utf8').trim().split('\n'),
    async ask(path: string) {
      const response = await new Promise<import('node:http').IncomingMessage>((done, fail) => {
        request({ socketPath: socket, path, headers: { host: HOST }, agent: false }, done)
          .on('error', fail)
          .end()
      })
      let text = ''
      for await (const chunk of response.setEncoding('utf8')) text += String(chunk)
      return { code: response.statusCode, commit: response.headers['x-kovo-viewer-commit'], text }
    },
  }
}
type Devbox = ReturnType<typeof devbox>

/** The live viewer's server and its pages are both from `commit`. */
async function assertLive(box: Devbox, commit: string) {
  const deadline = Date.now() + 10_000
  while (!existsSync(join(box.home, 'live.sock')) && Date.now() < deadline)
    await new Promise(done => setTimeout(done, 20))
  const page = await box.ask('/')
  assert.deepEqual([page.code, page.commit], [200, commit])
  assert.match(page.text, /<title>/)
  const list = await box.ask('/api/runs')
  assert.equal(list.code, 200)
  assert.equal(JSON.parse(list.text).viewerCommit, commit, 'the pages are from the same commit')
}

/** A devbox whose viewer runs the first commit of a small repository. */
async function running(t: TestContext) {
  const box = devbox(t, {
    npm: `mkdir -p node_modules/vite/bin; cat >node_modules/vite/bin/vite.js <<'JS'\n${FAKE_VITE}\nJS
echo '{"type":"module"}' >node_modules/vite/package.json`,
  })
  const first = box.commit({
    'package.json': '{"type":"module"}',
    'package-lock.json': '{}',
    'tsconfig.json': '{}',
    'README.md': 'readme',
    'tools/run-viewer/server.mts': server('ok'),
    'src/server/observability/used.ts': "import '../../shared/deep.ts'",
    'src/shared/deep.ts': 'export {}',
    'src/types-only.ts': 'export type Unused = 1',
    'src/components/shared-part.ts': 'export {}',
    'src/server/unrelated.ts': 'export {}',
    'tests/some.test.ts': 'export {}',
  })
  box.clone()
  const { code, output } = await box.update()
  assert.equal(code, 0, output)
  assert.equal(box.link('current'), first)
  box.startService()
  await assertLive(box, first)
  return { box, first }
}

// Each has a devbox of its own, and mostly waits for other processes.
describe('the devbox viewer updater', { concurrency: 4 }, () => {
  test('a change to anything the viewer is made of is released, and nothing else is', async t => {
    const { box, first } = await running(t)
    let current = first
    const noop = async (files: Files) => {
      const main = box.commit(files)
      const before = [box.pid(), box.restarts()]
      const { code, output } = await box.update()
      assert.equal(code, 0, output)
      const { state, main: seen, running: kept } = box.status()
      assert.deepEqual([state, seen, kept], ['up_to_date', main, current])
      assert.deepEqual([box.pid(), box.restarts(), box.link('current')], [...before, current])
      assert.deepEqual(readdirSync(join(box.app, 'releases')).includes(main), false)
    }
    const releases = async (files: Files) => {
      const main = box.commit(files)
      const { code, output } = await box.update()
      assert.equal(code, 0, `${Object.keys(files).join()}: ${output}`)
      assert.equal(box.status().state, 'updated')
      assert.deepEqual([box.link('current'), box.link('previous')], [main, current])
      await assertLive(box, main)
      // Only the release in use and the one before it stay.
      assert.deepEqual(readdirSync(join(box.app, 'releases')).sort(), [main, current].sort())
      current = main
    }
    await noop({ 'README.md': 'new', 'src/server/unrelated.ts': 'export const a = 1' })
    await noop({
      'tests/some.test.ts': 'export const a = 1',
      'src/types-only.ts': 'export type Unused = 2',
    })
    await releases({ 'tools/run-viewer/ui/page.tsx': 'export {}' })
    await releases({ 'src/server/observability/new.ts': 'export {}' })
    await releases({ 'src/server/session-query/new.ts': 'export {}' })
    await releases({ 'src/components/shared-part.ts': 'export const a = 1' })
    await releases({ 'src/shared/deep.ts': 'export const a = 1' })
    await releases({ 'package-lock.json': '{"changed":true}' })
    assert.equal(readdirSync(join(box.app, 'packages')).length, 2)
    // Gone counts as changed.
    await releases({ 'src/shared/deep.ts': null, 'src/server/observability/used.ts': 'export {}' })
    assert.equal(readdirSync(join(box.app, 'packages')).length, 1)
    await noop({ 'src/shared/deep.ts': 'export {}' })
  })

  test('the first worker that can be reached builds, and its packages are fetched once for each lock file', async t => {
    const { box, first } = await running(t)
    const built = () => readdirSync(join(box.worker, 'build/releases'))
    assert.deepEqual(built(), [first])
    const [packages] = readdirSync(join(box.app, 'packages'))
    const { ino } = statSync(join(box.app, 'packages', packages!))

    const next = box.commit({ 'tools/run-viewer/ui/page.tsx': 'export {}' })
    const none = await box.update(['--build-workers', 'away-1,away-2'])
    assert.equal(none.code, 1)
    assert.match(none.output, /No worker could be reached[^]*away-1: no route[^]*away-2: no route/)
    assert.deepEqual([box.status().stage, box.link('current')], ['build', first])

    const { code, output } = await box.update(['--build-workers', `away-1,${WORKER}`])
    assert.equal(code, 0, output)
    await assertLive(box, next)
    assert.deepEqual(built(), [next], 'the worker keeps its last build only')
    assert.equal(statSync(join(box.app, 'packages', packages!)).ino, ino)
    assert.deepEqual(
      readdirSync(box.app).filter(name => name.startsWith('.')),
      [],
    )
  })

  test('a worker that does not say what it built, or names another commit, changes nothing', async t => {
    const { box, first } = await running(t)
    box.commit({ 'tools/run-viewer/ui/page.tsx': 'export {}' })
    const repo = join(box.home, 'old')
    mkdirSync(join(repo, DEPLOY), { recursive: true })
    const packages = 'a'.repeat(64)
    for (const [program, reason] of [
      ['', /did not say what it made; its checkout may be too old/],
      [`console.log('${JSON.stringify({ commit: first, packages })}')`, /it built [0-9a-f]+, not/],
      [
        `console.log(JSON.stringify({ commit: process.argv.at(-1), packages: '../../x' }))`,
        /its answer\.packages is not of the form/,
      ],
    ] as const) {
      writeFileSync(join(repo, DEPLOY, 'build-release.ts'), program)
      const { code, output } = await box.update(['--worker-repo', `${WORKER}=${repo}`])
      assert.equal(code, 1)
      assert.match(output, reason)
      assert.deepEqual([box.status().stage, box.link('current')], ['build', first])
    }
    for (const wrong of [
      ['--build-workers', '-oProxyCommand=x'],
      ['--build-workers='],
      ['--build-dir', '$(id)'],
      ['--remote-repo', 'a b'],
      ['--worker-repo', 'w1'],
    ])
      assert.equal((await box.update(wrong)).code, 2, wrong.join(' '))
  })

  test('each update writes who may open the known vulnerabilities, or takes the list away', async t => {
    const { box } = await running(t)
    const file = join(box.home, 'ips.json')
    const list = ['--allowed-client-ips-file', file, '--workers', 'w1']
    const program = (name: string, body: string) =>
      writeFileSync(join(box.home, 'bin', name), `#!/usr/bin/env bash\n${body}\n`, { mode: 0o755 })
    const Peer = { a: { TailscaleIPs: ['100.64.0.7'], Tags: ['tag:employee'] } }
    const status = JSON.stringify({ Self: { TailscaleIPs: ['100.64.0.9'] }, Peer })
    program('tailscale', `echo '${status}'`)
    program('ssh', 'echo 0.000; exit 28')
    assert.equal((await box.update(list)).code, 0)
    assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')).ips, ['100.64.0.7'])

    const Tags = ['tag:employee', 'tag:kovo-worker']
    const both = { ...Peer, b: { TailscaleIPs: ['100.64.0.8'], Tags } }
    const mixed = JSON.stringify({ Self: { TailscaleIPs: ['100.64.0.9'] }, Peer: both })
    program('tailscale', `echo '${mixed}'`)
    assert.equal((await box.update(list)).code, 0)
    assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')).ips, ['100.64.0.7'])

    program('ssh', 'echo 0.012')
    const { code, output } = await box.update(list)
    assert.equal(code, 0)
    assert.match(output, /closed to everyone: w1 can connect to the viewer/)
    assert.equal(existsSync(file), false)

    for (const wrong of [
      list.slice(0, 2),
      list.slice(2),
      [...list.slice(0, 3), '-oProxyCommand=x'],
    ])
      assert.notEqual((await box.update(wrong)).code, 0, wrong.join(' '))
  })

  test('a release that cannot be built or fails its check never touches the running viewer', async t => {
    const { box, first } = await running(t)
    const pid = box.pid()
    const restarts = box.restarts()
    const cases: readonly (readonly [Files, string, RegExp])[] = [
      [{ 'tools/run-viewer/ui/broken.ts': '(' }, 'build', /broken\.ts: Unexpected token/],
      [
        { 'tools/run-viewer/ui/broken.ts': null, 'tools/run-viewer/server.mts': server('500') },
        ...(['smoke', /\/api\/runs was answered with 500/] as const),
      ],
      [
        { 'tools/run-viewer/server.mts': server('bad_run') },
        ...(['smoke', /\/api\/runs\/r1 was answered with 500/] as const),
      ],
      [
        { 'tools/run-viewer/server.mts': server('other_pages') },
        ...(['smoke', /The pages were built from another commit, not/] as const),
      ],
      [
        { 'tools/run-viewer/server.mts': "throw new Error('will not start')" },
        ...(['smoke', /stopped by itself \(exit code 1\)[^]*will not start/] as const),
      ],
    ]
    for (const [files, stage, reason] of cases) {
      const main = box.commit(files)
      const { code, output } = await box.update()
      assert.equal(code, 1, output)
      assert.match(output, reason)
      const status = box.status()
      assert.match(status.error, reason)
      assert.deepEqual(
        [status.state, status.stage, status.main, status.running, status.isViewerDown],
        ['failed', stage, main, first, false],
      )
      assert.deepEqual([box.link('current'), box.link('fallback')], [first, null])
      assert.deepEqual([box.pid(), box.restarts()], [pid, restarts])
      await assertLive(box, first)
      assert.deepEqual(
        readdirSync(box.home).filter(name => name.startsWith('viewer-check-')),
        [],
      )
    }
    const fixed = box.commit({ 'tools/run-viewer/server.mts': `${server('ok')}// fixed` })
    assert.equal((await box.update()).code, 0)
    await assertLive(box, fixed)
  })

  test('a release that does not come up as the service is taken back, and not tried again as it is', async t => {
    const { box, first } = await running(t)
    const bad = box.commit({ 'tools/run-viewer/server.mts': server('down') })
    assert.equal((await box.update()).code, 1)
    assert.deepEqual([box.status().stage, box.status().isViewerDown], ['live', false])
    assert.deepEqual([box.link('current'), box.link('rejected')], [first, bad])
    await assertLive(box, first)

    const restarts = box.restarts()
    box.commit({ 'README.md': 'still broken' })
    const again = await box.update()
    assert.equal(again.code, 1)
    assert.match(again.output, /nothing in it has changed since/)
    assert.equal(box.restarts(), restarts)

    // Taken back on main, there is nothing to change to.
    box.commit({ 'tools/run-viewer/server.mts': server('ok') })
    assert.equal((await box.update()).code, 0)
    assert.deepEqual([box.status().state, box.restarts()], ['up_to_date', restarts])

    const fixed = box.commit({ 'tools/run-viewer/server.mts': `${server('ok')}// fixed` })
    assert.equal((await box.update()).code, 0)
    assert.equal(box.link('rejected'), null)
    await assertLive(box, fixed)
  })

  test('a restart that is not allowed leaves the old release running, and is tried again', async t => {
    const { box, first } = await running(t)
    const pid = box.pid()
    box.denyRestarts(true)
    const next = box.commit({ 'tools/run-viewer/ui/page.tsx': 'export {}' })
    const { code, output } = await box.update()
    assert.equal(code, 1)
    assert.match(output, /could not be restarted:[^]*Access denied/)
    assert.deepEqual([box.link('current'), box.link('rejected'), box.pid()], [first, null, pid])
    await assertLive(box, first)
    box.denyRestarts(false)
    assert.equal((await box.update()).code, 0)
    await assertLive(box, next)
  })

  test('an update that was cut short after the switch is put right by the next one', async t => {
    const { box, first } = await running(t)
    const bad = box.commit({ 'tools/run-viewer/server.mts': server('down') })
    assert.equal((await box.update()).code, 1)
    // As if the machine had stopped between the switch and the way back.
    for (const [name, commit] of [
      ['current', bad],
      ['fallback', first],
    ] as const) {
      rmSync(join(box.app, name), { force: true })
      symlinkSync(join('releases', commit), join(box.app, name))
    }
    process.kill(Number(box.pid()))
    assert.equal((await box.update()).code, 1) // main is still the rejected release
    assert.deepEqual([box.link('current'), box.link('fallback')], [first, null])
    assert.equal(box.status().isViewerDown, false)
    await assertLive(box, first)
  })

  test('status.json has the whole error in plain text', async t => {
    const { box } = await running(t)
    const a = box.commit({ 'tools/run-viewer/ui/broken.ts': '(' })
    assert.equal((await box.update()).code, 1)
    const { error, main } = box.status()
    assert.equal(main, a)
    assert.match(error, /broken\.ts: Unexpected token NO_COLOR=1/)
    assert.ok(!error.includes('\u001b'), error)

    box.commit({
      'tools/run-viewer/ui/broken.ts': null,
      'tools/run-viewer/server.mts': `throw new Error('${'x'.repeat(5_000)}')`,
    })
    assert.equal((await box.update()).code, 1)
    assert.equal(box.status().stage, 'smoke')
    assert.ok(box.status().error.includes('x'.repeat(5_000)))
  })

  test('a viewer that goes down is reported as down until an update brings it back', async t => {
    const { box } = await running(t)
    box.denyRestarts(true)
    const next = box.commit({ 'tools/run-viewer/ui/page.tsx': 'export {}' })
    assert.equal((await box.update()).code, 1)
    assert.deepEqual([box.status().stage, box.status().isViewerDown], ['live', false])

    process.kill(Number(box.pid()))
    for (let i = 0; i < 2; i++) {
      assert.equal((await box.update()).code, 1)
      assert.deepEqual([box.status().stage, box.status().isViewerDown], ['live', true])
    }

    box.denyRestarts(false)
    assert.equal((await box.update()).code, 0)
    assert.equal(box.status().state, 'updated')
    await assertLive(box, next)
  })

  test('the time of the first failed fetch is kept until a fetch works, and nothing is posted', async t => {
    const { box } = await running(t)
    const notice = join(box.app, 'failure-notice.json')
    const state = () => JSON.parse(readFileSync(notice, 'utf8'))
    const away = `${box.origin}-away`
    const failFetch = async () => {
      if (existsSync(box.origin)) renameSync(box.origin, away)
      const { code, output } = await box.update()
      assert.equal(code, 1, output)
      assert.deepEqual([box.status().stage, box.status().main], ['fetch', null])
    }
    assert.equal(existsSync(notice), false)

    const before = Date.now()
    await failFetch()
    const first = state()
    assert.deepEqual(Object.keys(first), ['firstFetchFailureAt'])
    const at = Date.parse(first.firstFetchFailureAt)
    assert.ok(before <= at && at <= Date.now(), first.firstFetchFailureAt)
    await failFetch()
    assert.deepEqual(state(), first)
    // However long it goes on.
    const long = { firstFetchFailureAt: new Date(Date.now() - 61 * 60_000).toISOString() }
    writeFileSync(notice, JSON.stringify(long))
    await failFetch()
    assert.deepEqual(state(), long)

    renameSync(away, box.origin)
    assert.equal((await box.update()).code, 0)
    assert.deepEqual([box.status().state, existsSync(notice)], ['up_to_date', false])

    // What an older updater left there gives way to the time.
    writeFileSync(notice, JSON.stringify({ notifiedAt: 'x', main: null, isViewerDown: false }))
    await failFetch()
    assert.deepEqual(Object.keys(state()), ['firstFetchFailureAt'])

    // A build that fails had a fetch that worked, so the time starts anew.
    renameSync(away, box.origin)
    box.commit({ 'tools/run-viewer/ui/broken.ts': '(' })
    assert.equal((await box.update()).code, 1)
    assert.deepEqual([box.status().stage, existsSync(notice)], ['build', false])

    // The first release was checked over HTTP, so the requests were seen.
    assert.deepEqual([...new Set(box.requests())], ['GET'])
  })

  test('a viewer that is down is no mere failed fetch, even when the fetch fails too', async t => {
    const { box, first } = await running(t)
    // As an update leaves it that was cut short after the switch.
    symlinkSync(join('releases', first), join(box.app, 'fallback'))
    box.denyRestarts(true)
    process.kill(Number(box.pid()))
    renameSync(box.origin, `${box.origin}-away`)
    assert.equal((await box.update()).code, 1)
    assert.deepEqual([box.status().stage, box.status().isViewerDown], ['fetch', true])
    assert.equal(existsSync(join(box.app, 'failure-notice.json')), false)
  })

  test('one update at a time', async t => {
    const { box } = await running(t)
    using lock = new DatabaseSync(join(box.app, 'lock.sqlite'))
    lock.exec('BEGIN EXCLUSIVE')
    box.commit({ 'tools/run-viewer/ui/page.tsx': 'export {}' })
    const { code, output } = await box.update()
    assert.deepEqual([code, output], [0, 'Another update is under way.\n'])
  })

  test('the real viewer is built, checked with a collected run and served from one commit', async t => {
    const box = devbox(t, { npm: `ln -s "${join(REPO, 'node_modules')}" node_modules` })
    // This checkout as it is now, but for what no viewer needs.
    const files = command(
      'git',
      ['ls-files', '-co', '--exclude-standard', '--', '.', ':!tests'],
      REPO,
    )
    for (const path of files.split('\n'))
      if (existsSync(join(REPO, path)) && !path.includes('node_modules'))
        cpSync(join(REPO, path), join(box.origin, path))
    const first = box.commit({})
    box.clone()
    const runId = '0b2f7a52-6b0e-4d0e-9a38-1f0f3a1c2d4e'
    mkdirSync(join(box.runs, 'cell'))
    using db = new DatabaseSync(join(box.runs, 'cell', 'kovo.sqlite'))
    db.exec(`CREATE TABLE runs (id TEXT, project_id TEXT, status TEXT, created_at INTEGER);
    CREATE TABLE events (id INTEGER, run_id TEXT, kind TEXT, detail TEXT);
    CREATE TABLE assignments (run_id TEXT, session_id TEXT);
    INSERT INTO runs VALUES ('${runId}', 'p', 'completed', 1)`)
    const { code, output } = await box.update()
    assert.equal(code, 0, output)
    box.startService()
    await assertLive(box, first)
    const { runs } = JSON.parse((await box.ask('/api/runs')).text)
    assert.deepEqual(
      runs.map((run: { runId: string }) => run.runId),
      [runId],
    )
    const { inputs } = JSON.parse(
      readFileSync(join(box.app, 'current/tools/run-viewer/release.json'), 'utf8'),
    ) as { inputs: string[] }
    for (const path of [
      'tools/run-viewer/server/app.ts', // the server
      'src/server/observability/step-record.ts', // what it imports
      'src/components/run/format.ts', // the pages
      'src/styles/tokens.css', // a style sheet another one imports
    ])
      assert.ok(inputs.includes(path), path)
    assert.ok(!inputs.some(path => path.startsWith('..') || path.includes('node_modules')))
  })

  test('the installer sets the updater apart from the viewer', t => {
    const home = mkdtempSync(join(tmpdir(), 'kvu-'))
    t.after(() => rmSync(home, { recursive: true, force: true }))
    const env: NodeJS.ProcessEnv = { ...process.env, HOME: home }
    delete env.XDG_CONFIG_HOME
    const auth = ['--auth', 'none', '--allowed-hosts', `${HOST}:4180,devbox`]
    const { status, stdout, stderr } = spawnSync(
      'bash',
      [join(REPO, DEPLOY, 'install-devbox.sh'), '--roots', '~/runs', '--dry-run', ...auth],
      { encoding: 'utf8', env },
    )
    assert.equal(status, 0, stderr)
    const units = new Map(
      stdout.split(/^--- /m).map(part => [basename(part.split('\n')[0]!), part] as const),
    )
    const app = join(home, '.local/share/kovo-run-viewer/app')
    const viewer = units.get('kovo-run-viewer-devbox.service')!.split('\n')
    assert.ok(viewer.includes(`WorkingDirectory=${app}/current`))
    assert.deepEqual(
      viewer.filter(line => /^(Bind|ReadWrite)/.test(line)).map(line => line.split('=')[0]),
      ['BindReadOnlyPaths', 'BindReadOnlyPaths', 'BindReadOnlyPaths'],
    )
    assert.ok(viewer.includes(`BindReadOnlyPaths=${app}`))
    assert.ok(!viewer.includes(`BindReadOnlyPaths=${REPO}`))
    const updater = units.get('kovo-run-viewer-update.service')!
    assert.ok(updater.includes(`--live "unix:/run/kovo-run-viewer/viewer.sock"`), updater)
    assert.ok(updater.includes(`--live-host "${HOST}:4180"`), updater)
    assert.match(updater, /--build-workers "kovo-worker-0,.*" --remote-repo "~\/guardian"$/m)
    const rule = units.get('49-kovo-run-viewer-update.rules')!
    assert.match(rule, /action\.lookup\('verb'\) === 'restart'/)
    assert.match(rule, /action\.lookup\('unit'\) === 'kovo-run-viewer-devbox\.service'/)
    assert.match(stdout, /^ {2}systemctl --user enable --now kovo-run-viewer-update\.timer$/m)
  })
})
