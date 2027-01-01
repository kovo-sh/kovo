/**
 * A devbox with the viewer's updater, for tests/vis2-catchup-*.test.ts: the real program against a git repository, a runs
 * folder and a live socket of its own. Only the package download (`npm`), the service manager (`systemctl`) and `ssh` are
 * stand-ins on PATH: a worker is a home folder here, and the one place with an `npm`. The checkout the updater runs from
 * has no packages.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readlinkSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { request } from 'node:http'
import { tmpdir } from 'node:os'
import { basename, dirname, join, relative, resolve } from 'node:path'
import { after, type TestContext } from 'node:test'
import { spawnDisposable } from './disposable.ts'
import { fakeBashTool } from './fake-tool.ts'

export const REPO = resolve(import.meta.dirname, '../..')
export const DEPLOY = 'tools/run-viewer/deploy'
export const HOST = 'viewer.tailnet.example'
export const WORKER = 'builder-1'

/**
 * A viewer in one file. `MODE`: `ok`; `500` fails to list runs; `bad_run` fails to open one; `other_pages` has pages of
 * another commit; `down` works on the updater's socket but not as the service.
 */
export const server = (mode: string) => `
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

export function command(file: string, args: readonly string[], cwd: string): string {
  const { status, stdout, stderr } = spawnSync(file, args, { cwd, encoding: 'utf8' })
  assert.equal(status, 0, `${file} ${args.join(' ')}: ${stderr}`)
  return stdout.trim()
}

export type Files = Readonly<Record<string, string | null>>

/** The updater and every file it imports, by their paths in this repository. */
const updaterFiles = (() => {
  let files: readonly string[] | null = null
  return () => {
    if (files) return files
    const seen = new Set<string>()
    const open = [join(REPO, DEPLOY, 'update-devbox.mts')]
    for (let file = open.pop(); file !== undefined; file = open.pop()) {
      if (seen.has(file)) continue
      seen.add(file)
      const names = readFileSync(file, 'utf8').matchAll(/\bfrom ['"](\.[^'"]+)['"]/g)
      for (const [, name] of names) open.push(join(dirname(file), name!))
    }
    files = [...seen].map(file => relative(REPO, file))
    return files
  }
})()

/** An empty home for a devbox; it goes with the test, and the viewer too. */
function newHome(t: TestContext): string {
  const home = mkdtempSync(join(tmpdir(), 'kvu-'))
  t.after(() => {
    const pidFile = join(home, 'pid')
    if (existsSync(pidFile))
      try {
        process.kill(Number(readFileSync(pidFile, 'utf8')))
      } catch (error) {
        assert.equal((error as NodeJS.ErrnoException).code, 'ESRCH')
      }
    rmSync(home, { recursive: true, force: true })
  })
  return home
}

/**
 * In `home`, a repository with a main branch, a checkout of it that holds the real updater, a worker, and the stand-ins.
 * `isNew` false: the folders are there already, copied from another home.
 */
function devboxIn(
  t: TestContext,
  home: string,
  { npm, isNew = true }: { npm: string; isNew?: boolean },
) {
  const [origin, checkout, app, runs, bin] = ['origin', 'checkout', 'app', 'runs', 'bin'].map(
    name => join(home, name),
  ) as [string, string, string, string, string]
  const socket = join(home, 'live.sock')
  const pidFile = join(home, 'pid')
  const restarts = join(home, 'restarts')
  if (isNew) for (const dir of [origin, runs, bin]) mkdirSync(dir)
  const git = (...args: string[]) => command('git', args, origin)
  if (isNew) {
    git('init', '-q', '--template=', '-b', 'main')
    git('config', 'user.name', 'test')
    git('config', 'user.email', 'test@team.example')
    // No process per commit that looks whether to pack the repository, and none that does.
    git('config', 'maintenance.auto', 'false')
  }

  const script = (name: string, body: string) => fakeBashTool(join(bin, name), `set -eu\n${body}\n`)
  script('npm', 'echo "npm must not run on the devbox" >&2; exit 1')
  const worker = join(home, WORKER)
  mkdirSync(join(worker, 'bin'), { recursive: true })
  fakeBashTool(join(worker, 'bin/npm'), `set -eu\n${npm}\n`)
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
    /** The checkout the updater runs from. It holds the updater alone, as the updater must not depend on the rest. */
    clone() {
      const quick = ['--template=', '--no-checkout', '-c', 'maintenance.auto=false']
      command('git', ['clone', '-q', ...quick, origin, checkout], home)
      for (const path of updaterFiles()) cpSync(join(REPO, path), join(checkout, path))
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
type Devbox = ReturnType<typeof devboxIn>

export const devbox = (t: TestContext, { npm }: { npm: string }): Devbox =>
  devboxIn(t, newHome(t), { npm })

/** The live viewer's server and its pages are both from `commit`. */
export async function assertLive(box: Devbox, commit: string) {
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

const SMALL_NPM = `mkdir -p node_modules/vite/bin; cat >node_modules/vite/bin/vite.js <<'JS'\n${FAKE_VITE}\nJS
echo '{"type":"module"}' >node_modules/vite/package.json`

const releasedHomes: string[] = []
after(() => releasedHomes.forEach(home => rmSync(home, { recursive: true, force: true })))

/** The home of a devbox that has the first release of a small repository, which no service runs yet. */
async function release(t: TestContext) {
  const home = mkdtempSync(join(tmpdir(), 'kvu-'))
  releasedHomes.push(home)
  const box = devboxIn(t, home, { npm: SMALL_NPM })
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
  return { home, first }
}
let released: ReturnType<typeof release> | null = null

/** A devbox whose viewer runs the first commit of a small repository. Each gets a copy of the same first release. */
export async function running(t: TestContext) {
  const { home: made, first } = await (released ??= release(t))
  const home = newHome(t)
  cpSync(made, home, { recursive: true, verbatimSymlinks: true })
  const box = devboxIn(t, home, { npm: SMALL_NPM, isNew: false })
  const config = join(box.checkout, '.git/config')
  const text = readFileSync(config, 'utf8')
  assert.ok(text.includes(made), 'the checkout names its origin')
  writeFileSync(config, text.replaceAll(made, home))
  box.startService()
  await assertLive(box, first)
  return { box, first }
}
