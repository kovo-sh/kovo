/**
 * Whether a lab container with exit code 137 ran out of memory or was stopped (`packages/cli/src/lab-boot-diagnostics.mjs`):
 *
 * - Docker's own mark, or an end that nobody asked for, is a lack of memory;
 * - a stop or kill through Docker that sent signal 9 is not, and the words name that signal; another signal explains nothing;
 * - when Docker no longer has the events, the words name both and which to look at first;
 * - on a real engine: one that the kernel kills at its memory limit, one that ignores SIGTERM and is stopped, one killed by hand, and
 *   one whose events are gone.
 *
 * The last runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, against the engine that `docker` reaches, and then fails when there is none.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { strangerOwned } from './helpers/owner-labels.ts'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const cli = (file: string) => import(pathToFileURL(join(SRC, file)).href)
const { containerStops, diagnoseOutOfMemory, killedNote }: any = await cli(
  'lab-boot-diagnostics.mjs',
)
const { GATE_IMAGE }: any = await cli('lab-egress.mjs')
const { engineTime }: any = await cli('lab-start-logs.mjs')
const { diagnoseFailedUp }: any = await cli('lab-up-failure.mjs')

type Res = { code: number; stdout: string; stderr: string }
const ok = (stdout = ''): Res => ({ code: 0, stdout, stderr: '' })
const GIB = 1024 ** 3
const NOW = '2026-12-01T00:00:10.5Z'
const HOST = { sandbox: { kind: 'linux', engine: 'native' }, hostMemoryBytes: 16 * GIB }
const NO_CONTAINERS = { kind: 'known', rows: [] }
const START_OF_BOOT = '2026-12-01T00:00:00Z'

interface Stopped {
  readonly service: string
  readonly oom?: boolean
  readonly exitCode?: number
  readonly finishedAt?: string
}
interface Lab {
  readonly containers: readonly Stopped[]
  /** What `docker events` prints, or how it fails. */
  readonly events: readonly string[] | Res
  readonly time?: string
  readonly texts?: readonly string[]
}

function fakeEngine({ containers, events, time = NOW }: Lab) {
  const calls: string[][] = []
  const docker = async (args: string[]): Promise<Res> => {
    calls.push(args)
    if (args[0] === 'info')
      return ok(args.join(' ').includes('SystemTime') ? time : String(4 * GIB))
    if (args[0] === 'ps') return ok(containers.map(c => `id-${c.service}\n`).join(''))
    if (args[0] === 'inspect') {
      const row = (c: Stopped) =>
        `id-${c.service} ${c.service} ${c.oom ?? false} ${c.exitCode ?? 137} ${c.finishedAt ?? NOW}\n`
      return ok(containers.map(row).join(''))
    }
    if (args[0] === 'events')
      return 'code' in events ? events : ok(events.map(e => `${e}\n`).join(''))
    return assert.fail(`unexpected docker ${args.join(' ')}`)
  }
  return { calls, engine: { docker } }
}

async function diagnose(lab: Lab) {
  const { calls, engine } = fakeEngine(lab)
  const boot = { project: 'p', before: NO_CONTAINERS, since: START_OF_BOOT }
  const said = await diagnoseOutOfMemory(engine, {
    what: 'The lab',
    texts: lab.texts ?? [''],
    boot,
    host: HOST,
  })
  return { said, calls }
}

test('a container that was killed and that nobody asked Docker to end ran out of memory', async () => {
  const { said, calls } = await diagnose({
    containers: [{ service: 'web' }],
    events: ['id-web start', 'id-web die'],
  })
  assert.equal(said.kind, 'out_of_memory')
  assert.equal(said.fixBy, 'sandbox_memory')
  assert.match(said.hint, /web was killed with exit code 137, and nobody asked Docker to end it/)
  const asked = calls.find(args => args[0] === 'events')
  assert.ok(asked?.includes('container=id-web'))
  assert.equal(asked?.[asked.indexOf('--until') + 1], NOW, 'it never waits for new events')
})

test('a container that was stopped or killed through Docker is not told as out of memory', async () => {
  const cases = {
    'docker stop': ['id-web start', 'id-web kill 15', 'id-web kill 9', 'id-web die'],
    'docker kill': ['id-web start', 'id-web kill 9', 'id-web die'],
    'HUP, then docker stop': [
      'id-web start',
      'id-web kill 1',
      'id-web kill 15',
      'id-web kill 9',
      'id-web die',
    ],
    // The start is no longer among the events, the kill is.
    'docker kill, start forgotten': ['id-web kill 9', 'id-web die'],
  }
  for (const [how, events] of Object.entries(cases)) {
    const { said } = await diagnose({ containers: [{ service: 'web' }], events })
    assert.equal(said.kind, 'killed', how)
    assert.ok(said.note.includes('Docker was asked to end it (signal 9)'), `${how}: ${said.note}`)
    assert.match(said.note, /change nothing and run `kovo lab boot --json` again/)
    assert.doesNotMatch(said.note, /more memory|GiB/)
  }
})

test('a stop of an earlier run says nothing about the last one', async () => {
  const { said } = await diagnose({
    containers: [{ service: 'web' }],
    events: ['id-web start', 'id-web kill 9', 'id-web die', 'id-web start', 'id-web die'],
  })
  assert.equal(said.kind, 'out_of_memory')
})

test('without the events, the words name a stop and a lack of memory, the stop first', async () => {
  const web = [{ service: 'web' }]
  const cases: Record<string, Lab> = {
    'no longer has the events of that time': { containers: web, events: [] },
    'no longer has the events of that time)': { containers: web, events: ['id-web die'] },
    // A signal that does not explain the end, and the start is gone: one with 9 may be gone too.
    'Docker no longer has the events of that time': {
      containers: web,
      events: ['id-web kill 1', 'id-web die'],
    },
    'did not list its events: no such thing': {
      containers: web,
      events: { code: 1, stdout: '', stderr: 'no such thing' },
    },
    'did not say what time it is': { containers: web, events: [], time: '' },
  }
  for (const [reason, lab] of Object.entries(cases)) {
    const { said } = await diagnose(lab)
    assert.equal(said.kind, 'killed', reason)
    assert.ok(
      said.note.startsWith('web was killed with exit code 137, and Kovo cannot tell why'),
      said.note,
    )
    assert.ok(said.note.includes(reason), said.note)
    assert.match(
      said.note,
      /can be a stop that took too long, or a lack of memory\. Look at the stop first/,
    )
    assert.match(said.note, /The sandbox has 4\.0 GiB of memory/)
  }
})

test("Docker's own mark is sure, also next to a container that was stopped", async () => {
  const { said, calls } = await diagnose({
    containers: [{ service: 'db' }, { service: 'web', oom: true }],
    events: [
      'id-db start',
      'id-db kill 9',
      'id-db die',
      'id-web start',
      'id-web kill 9',
      'id-web die',
    ],
  })
  assert.equal(said.kind, 'out_of_memory')
  assert.match(said.hint, /the engine killed web for running out of memory \(OOMKilled\)/)
  assert.ok(!calls.some(args => args[0] === 'events'))
})

test('of several killed containers, the one that says most about memory is told', async () => {
  const containers = [{ service: 'db' }, { service: 'web' }]
  const stopped = ['id-db start', 'id-db kill 15', 'id-db kill 9', 'id-db die']
  const memory = await diagnose({ containers, events: [...stopped, 'id-web start', 'id-web die'] })
  assert.equal(memory.said.kind, 'out_of_memory')
  assert.match(memory.said.hint, /web was killed/)
  const unsure = await diagnose({ containers, events: stopped })
  assert.match(unsure.said.note, /^web was killed with exit code 137, and Kovo cannot tell why/)
})

test('what the boot itself stopped before the start is not of this start', async () => {
  const { said } = await diagnose({
    containers: [{ service: 'web', finishedAt: '2026-11-30T23:59:59Z' }],
    events: [],
  })
  assert.deepEqual(said, { kind: 'none' })
})

test('a log line with exit code 137 names no cause, and the engine is asked first', async () => {
  const texts = ['error Command failed with exit code 137.']
  const crashed = { service: 'web', exitCode: 1 }
  const { said } = await diagnose({ containers: [crashed], events: [], texts })
  assert.equal(said.kind, 'killed')
  assert.ok(said.note.startsWith(`A process in the lab was killed: "${texts[0]}".`), said.note)
  const marked = await diagnose({ containers: [{ ...crashed, oom: true }], events: [], texts })
  assert.equal(marked.said.kind, 'out_of_memory')
  const heap = await diagnose({
    containers: [crashed],
    events: [],
    texts: ['JavaScript heap out of memory'],
  })
  assert.equal(heap.said.kind, 'out_of_memory')
})

test('a start that failed because a container was stopped does not ask for more memory', async t => {
  const { engine } = fakeEngine({
    containers: [{ service: 'web' }],
    events: ['id-web start', 'id-web kill 15', 'id-web kill 9', 'id-web die'],
  })
  const state = JSON.stringify({
    ID: 'id-web',
    Service: 'web',
    State: 'exited',
    Health: '',
    ExitCode: 137,
  })
  const lab = async (args: string[]) => ok(args[0] === 'ps' ? state : '')
  const docker = async (args: string[]) =>
    args[0] === 'inspect' && !args.join(' ').includes('OOMKilled') ? ok() : engine.docker(args)
  const home = mkdtempSync(join(tmpdir(), 'kovo-container-ends-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const why = await diagnoseFailedUp(
    { platform: 'linux', env: {} },
    { docker },
    {
      ...{ attempt: 'boot', home, repo: home, shown: '.kovo/lab.compose.yml' },
      ...{
        model: { services: { web: {} } },
        override: '{"services":{}}',
        lab,
        saved: null,
        waitedMs: null,
      },
      up: {
        code: 1,
        stdout: '',
        stderr: 'container p-web-1 exited (137)',
        refused: { kind: 'none', port: null },
      },
      boot: { project: 'p', before: NO_CONTAINERS, since: START_OF_BOOT },
      secrets: { lab: [], clerk: [], clerkFrom: '' },
      ...{ signIn: { kind: 'off' }, supabase: { kind: 'off' } },
    },
  )
  assert.notEqual(why.fixBy, 'sandbox_memory')
  assert.match(
    why.hint,
    /exited \(137\)\. web has exit code 137 because Docker was asked to end it/,
  )
  assert.match(why.hint, /If the log tails show another error, fix \.kovo\/lab\.compose\.yml/)
})

const execFileAsync = promisify(execFile)
/** One docker command run to its end, whatever its exit code. */
const run = (args: string[]): Promise<Res> =>
  execFileAsync('docker', args, { maxBuffer: Infinity }).then(
    ({ stdout, stderr }) => ({ code: 0, stdout, stderr }),
    error => ({ code: Number(error.code) || 1, stdout: error.stdout, stderr: error.stderr }),
  )

const needsDocker =
  process.env['KOVO_REQUIRE_DOCKER_TESTS'] === '1' ? false : 'needs KOVO_REQUIRE_DOCKER_TESTS=1'

test('a real engine tells the four ends apart', { skip: needsDocker }, async t => {
  const docker = async (...args: string[]) => {
    const res = await run(args)
    assert.equal(res.code, 0, `docker ${args.slice(0, 3).join(' ')}: ${res.stderr}`)
    return res.stdout.trim()
  }
  t.diagnostic(`Docker ${await docker('version', '--format', '{{.Server.Version}}')}`)
  const project = `kovo-lab-ends-${randomBytes(4).toString('hex')}`
  const engine = { docker: run }
  const DEAF =
    "process.on('SIGTERM', () => {}); process.on('SIGHUP', () => {}); console.log('ready'); setInterval(() => {}, 1000)"
  const GREEDY = 'const held = []; for (;;) held.push(Buffer.alloc(1e6, 1))'
  /** Run one container of a lab alone, end it, and say what Kovo makes of it. */
  const ended = async (
    service: string,
    script: string,
    flags: string[],
    end: (id: string) => Promise<unknown>,
  ) => {
    const own = `${project}-${service}`
    const boot = {
      project: own,
      before: await containerStops(engine, own),
      since: await engineTime(engine),
    }
    const labels = [`com.docker.compose.project=${own}`, `com.docker.compose.service=${service}`]
    const id = await docker(
      ...['run', '-d', '--network', 'none', '--user', 'node', '--cap-drop', 'ALL'],
      ...[
        '--security-opt',
        'no-new-privileges',
        ...strangerOwned,
        ...labels.flatMap(label => ['--label', label]),
        ...flags,
      ],
      ...[GATE_IMAGE, 'node', '-e', script],
    )
    try {
      await end(id)
      assert.equal(await docker('wait', id), '137', service)
      return await diagnoseOutOfMemory(engine, { what: 'The lab', texts: [''], boot, host: HOST })
    } finally {
      await docker('rm', '-f', id)
    }
  }
  const ready = async (id: string) => {
    while (!(await docker('logs', id)).includes('ready')) await docker('version')
  }

  const limit = ['--memory', '64m', '--memory-swap', '64m']
  const memory = await ended('greedy', GREEDY, limit, async () => {})
  assert.equal(memory.kind, 'out_of_memory')
  assert.match(memory.hint, /the engine killed greedy for running out of memory \(OOMKilled\)/)

  const stopped = await ended('deaf', DEAF, [], async id => {
    await ready(id)
    await docker('kill', '--signal', 'SIGHUP', id)
    await docker('stop', '-t', '1', id)
  })
  assert.match(
    killedNote(stopped),
    /deaf has exit code 137 because Docker was asked to end it \(signal 9\)/,
  )

  const killed = await ended('killed', DEAF, [], async id => {
    await ready(id)
    await docker('kill', id)
  })
  assert.match(
    killedNote(killed),
    /killed has exit code 137 because Docker was asked to end it \(signal 9\)/,
  )

  // The engine keeps its newest events only: enough others, and those of the stop are gone.
  const forgotten = await ended('forgotten', DEAF, [], async id => {
    await ready(id)
    await docker('kill', id)
    const own = async () =>
      docker(
        'events',
        '--since',
        '0',
        '--until',
        await engineTime(engine),
        '--filter',
        `container=${id}`,
      )
    const volumes = Array.from({ length: 16 }, (_, i) => `${project}-noise-${i}`)
    while ((await own()) !== '') {
      await Promise.all(volumes.map(volume => docker('volume', 'create', volume)))
      await docker('volume', 'rm', ...volumes)
    }
  })
  assert.match(
    killedNote(forgotten),
    /^ forgotten was killed with exit code 137, and Kovo cannot tell why/,
  )
})
