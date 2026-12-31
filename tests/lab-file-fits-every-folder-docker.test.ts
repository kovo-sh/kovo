/**
 * The same `.kovo/` in two folders, with the real boot on a real engine and its Compose (`packages/cli/src/lab-own-names.mjs`):
 *
 * - with Kovo's variables the copy boots unchanged beside the first one, and each app says its own addresses at its own address;
 * - with the address of the first folder written into it the copy starts nothing, and Kovo names the place.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails when there is no engine. The containers run on the image of Kovo's own
 * lab helpers; a container with a data volume stands in for Kovo's server.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { cpSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { strangerOwned } from './helpers/owner-labels.ts'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const cli = (file: string) => import(pathToFileURL(join(SRC, file)).href)
const { labAlias, labBoot, labDown, labProjectName }: any = await cli('lab-boot.mjs')
const { GATE_IMAGE }: any = await cli('node-image.mjs')

const skip = process.env['KOVO_REQUIRE_DOCKER_TESTS'] !== '1' && 'set KOVO_REQUIRE_DOCKER_TESTS=1'
const SHOWN = '.kovo/lab.compose.yml'
type Options = { input?: Buffer; env?: Record<string, string> }

const execFileAsync = promisify(execFile)
/** One docker command run to its end, whatever its exit code. */
async function docker(args: string[], { input, env = {} }: Options = {}) {
  const running = execFileAsync('docker', args, {
    maxBuffer: Infinity,
    env: { ...process.env, ...env },
  })
  running.child.stdin?.on('error', () => {}).end(input)
  return running.then(
    ({ stdout, stderr }) => ({ code: 0, stdout, stderr }),
    error => ({ code: Number(error.code) || 1, stdout: error.stdout, stderr: error.stderr }),
  )
}
async function ask(...args: string[]): Promise<string> {
  const res = await docker(args)
  assert.equal(res.code, 0, `docker ${args.slice(0, 3).join(' ')}: ${res.stderr}`)
  return res.stdout.trim()
}

/** What stands in for Kovo's server and its `kovo-ext`: a container with a data volume, and three open ports. */
const EXT = `for (const port of [8080, 8081, 2525]) process.getBuiltinModule("node:net").createServer(s => s.destroy()).listen(port)`
/** An app that says which addresses it was given. */
const APP = `services:
  base:
    init: true
    image: ${GATE_IMAGE}
    command:
      - node
      - -e
      - require('http').createServer((_, a) => a.end([process.env.APP_URL, process.env.API_URL].join(' '))).listen(3000)
    environment: { APP_URL: 'WRITTEN' }
`
const LAB = `include: [api.yml]
services:
  web:
    extends: { file: base.yml, service: base }
    environment: { API_URL: '\${API:?}' }
    expose: ['3000']
`
const API = `services:
  my.api.test:
    init: true
    image: ${GATE_IMAGE}
    command: ['sleep', '600']
`

test(
  'the same lab file boots in two folders with addresses of their own, and a written one stops the boot',
  { skip },
  async t => {
    const top = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-every-folder-')))
    const home = join(top, 'home')
    const server = `kovo-every-folder-${randomBytes(4).toString('hex')}`
    const clock = { now: Date.now, sleep: (ms: number) => delay(ms) }
    const engine = {
      ...{ kovoProject: server, docker },
      compose: (args: string[], options?: Options) => docker(['compose', ...args], options),
      sandbox: {
        ...{ ...clock, homedir: join(top, 'user'), env: {}, err: () => {} },
        runner: async () => ({ code: 0, stdout: '', stderr: '' }),
      },
    }
    const [mia, tom] = ['mia', 'tom'].map(name => {
      const repo = join(top, name, 'shop')
      const project: string = labProjectName(repo)
      return { repo, project, at: (service: string): string => labAlias(project, service) }
    }) as [any, any]
    t.after(async () => {
      for (const { project } of [mia, tom]) {
        const down = await labDown(engine, home, project, 'remove')
        assert.equal(down.kind, 'down', down.reason)
      }
      await docker(['rm', '-f', '-v', server])
      await docker(['volume', 'rm', server])
      await docker(['rmi', server])
      rmSync(top, { recursive: true, force: true })
    })
    const image = `FROM ${GATE_IMAGE}\nRUN mkdir -p /app/scripts && echo '${EXT}' > /app/scripts/lab-ext.ts\n`
    const built = await docker(['build', '-t', server, '-'], { input: Buffer.from(image) })
    assert.equal(built.code, 0, built.stderr)
    const labels = [`com.docker.compose.project=${server}`, 'com.docker.compose.service=kovo']
    await ask(
      ...['run', '-d', ...strangerOwned, '--init', '--name', server],
      ...labels.flatMap(label => ['--label', label]),
      ...['-e', 'KOVO_ALLOW_LOCAL_LAB=1', '-v', `${server}:/data`, server, 'sleep', '600'],
    )
    const answers: Record<string, unknown> = {
      createProject: { id: '00000000-0000-4000-8000-00000000f17f' },
      workspaceData: { projects: [], openRuns: [] },
      registerLabVendorRoutes: { hosts: [] },
    }
    const runner = async () => assert.fail('a plain folder never runs git')
    const boot = ({ repo }: { repo: string }) =>
      labBoot(
        { ...clock, cwd: top, env: {}, platform: process.platform, runner },
        {
          ...{ repo, home, engine, composeFile: SHOWN, service: null, port: null },
          ...{ knownProjectId: null, learnBuildHosts: false, force: false, sameApp: null },
          onProgress: () => {},
          labSource: async () => ({ kind: 'host', path: repo }),
          rpc: async (name: string) => answers[name] ?? {},
          enableLocalLab: async () => assert.fail('consent already given'),
          fetch,
        },
      )
    const says = (url: string) =>
      ask('exec', server, 'node', '-e', `fetch('${url}').then(r => r.text()).then(console.log)`)
    const write = (repo: string, appUrl: string) => {
      mkdirSync(join(repo, '.kovo'), { recursive: true })
      const files = {
        ...{ [SHOWN]: LAB, '.kovo/api.yml': API, '.kovo/lab.json': '{}' },
        '.kovo/base.yml': APP.replace('WRITTEN', appUrl),
        '.env': 'API=http://${KOVO_HOST_MY_API_TEST:?}:4000\n',
      }
      for (const [file, text] of Object.entries(files)) writeFileSync(join(repo, file), text)
    }
    await ask('pull', '-q', GATE_IMAGE)

    write(mia.repo, '${KOVO_APP_URL:?}')
    cpSync(mia.repo, tom.repo, { recursive: true })
    for (const one of [mia, tom]) {
      const result = await boot(one)
      assert.equal(result.kind, 'ready', JSON.stringify(result))
      assert.equal(result.origin, `http://${one.at('web')}:3000`)
      const api = `http://${one.at('my.api.test')}:4000`
      assert.equal(await says(result.origin), `${result.origin} ${api}`)
    }

    const down = await labDown(engine, home, tom.project, 'keep')
    assert.equal(down.kind, 'down', down.reason)
    write(tom.repo, `http://${mia.at('web')}:3000`)
    const refused = await boot(tom)
    assert.deepEqual([refused.kind, refused.stage], ['failed', 'validate'])
    assert.ok(
      refused.hint.includes(
        `services.web.environment.APP_URL (.kovo/base.yml line 9) has \`http://${mia.at('web')}:3000\`: write \`\${KOVO_APP_URL}\``,
      ),
      refused.hint,
    )
    const left = `label=com.docker.compose.project=${tom.project}`
    assert.equal(await ask('ps', '-aq', '--filter', left), '')
  },
)
