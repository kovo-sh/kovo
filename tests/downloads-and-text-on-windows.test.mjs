/**
 * What the Windows test of setup showed. A download of one of Kovo's own helper images that fails is told as that, and tried again
 * first; what an agent reads through a pipe on Windows has no broken characters; a click does not freeze the setup window; and no
 * percentage stands still while Docker unpacks an image. Stand-in engines and clocks: no Docker, no network. `kovo guide` runs as a
 * real process that takes itself for one on Windows; PowerShell is not available here, so the text of its script is read.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import {
  downloadAmount,
  downloadLabel,
  imageArchivePath,
  loadPrefetchedImages,
  pullFollower,
} from '../packages/cli/src/image-prefetch.mjs'
import { runCli } from '../packages/cli/src/cli.mjs'
import { planBaseImages, stageBaseImages } from '../packages/cli/src/lab-base-images.mjs'
import { labBoot, LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { diagnoseRegistryFault } from '../packages/cli/src/lab-boot-diagnostics.mjs'
import { BUILDKIT_IMAGE } from '../packages/cli/src/lab-build.mjs'
import { FILES_HERE } from '../packages/cli/src/lab-client-files.mjs'
import { planLabSubnets } from '../packages/cli/src/lab-dns.mjs'
import { GATE_IMAGE } from '../packages/cli/src/lab-egress.mjs'
import { pullServiceImages } from '../packages/cli/src/lab-service-images.mjs'
import { textWriter } from '../packages/cli/src/plain-characters.mjs'
import { RETRY_PAUSES_MS } from '../packages/cli/src/stack-release.mjs'
import { percentOf } from '../packages/cli/src/terminal-progress.mjs'
import { ENGINE_ROUTES, withEgressFakes } from './helpers/lab-egress-engine.ts'
import { startForTest } from './helpers/spawn-async.ts'

const ROOT = join(import.meta.dirname, '..')
const MB = 1024 * 1024
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr, code = 1) => ({ code, stdout: '', stderr })
const ask = 'Error response from daemon: failed to resolve reference "docker.io/library/node:22"'
const TIMED_OUT = failed(
  `${ask}: failed to do request: Head "https://registry-1.docker.io/v2/": dial tcp 192.0.2.1:443: i/o timeout\n`,
)
const NO_NETWORK = failed(
  `${ask}: failed to do request: Head "https://registry-1.docker.io/v2/": dial tcp: lookup registry-1.docker.io: no such host\n`,
)
const LIMITED = failed(
  'Error response from daemon: toomanyrequests: You have reached your unauthenticated pull rate limit.\n',
)

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-win-small-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

// ---- A download of Kovo's own helper image

/**
 * Plan the subnets of a first lab. `answers`: how the downloads of the helper image end, one by one; none: the engine has it.
 */
async function firstPlan(t, answers) {
  const left = [...answers]
  const seen = { pulls: 0, pauses: [], labels: [], runs: [] }
  let here = answers.length === 0
  const download = () => {
    seen.pulls += 1
    const answer = left.length > 1 ? left.shift() : left[0]
    here = answer.code === 0
    return answer
  }
  const engine = {
    docker: async args => {
      if (args[0] === 'network') return ok()
      if (args[0] === 'pull') return download()
      if (args[0] === 'image')
        return here ? ok('{"Id":"sha256:1"}') : failed(`No such image: ${GATE_IMAGE}`)
      assert.equal(args[0], 'run')
      seen.runs.push(args)
      if (here) return ok(ENGINE_ROUTES)
      if (args[args.indexOf('--pull') + 1] === 'never')
        return failed(`docker: Error response from daemon: No such image: ${GATE_IMAGE}\n`, 125)
      // Docker downloads it on the way.
      const got = download()
      return got.code === 0 ? ok(ENGINE_ROUTES) : { ...got, code: 125 }
    },
    sandbox: { sleep: async ms => void seen.pauses.push(ms) },
  }
  const plan = await planLabSubnets(engine, {
    home: tempDir(t),
    project: 'kovo-lab-app-a-0123abcd',
    networks: ['default'],
    hostRoutes: () => ({ kind: 'read', routes: [] }),
    onDownload: label => seen.labels.push(label),
  })
  return { plan, ...seen }
}

test('a download that times out once is shown, tried again, and the lab goes on', async t => {
  const { plan, pulls, pauses, labels, runs } = await firstPlan(t, [TIMED_OUT, ok()])
  assert.equal(plan.kind, 'planned', JSON.stringify(plan))
  assert.equal(pulls, 2)
  assert.deepEqual(pauses, [RETRY_PAUSES_MS[0]])
  assert.deepEqual(labels, [
    "downloading Kovo's network helper (1 of 1)",
    "downloading Kovo's network helper (1 of 1): the connection failed, trying again",
  ])
  for (const args of runs) assert.equal(args[args.indexOf('--pull') + 1], 'never')
})

test('a helper image that is there is not asked for', async t => {
  const { plan, pulls, labels, runs } = await firstPlan(t, [])
  assert.equal(plan.kind, 'planned')
  assert.deepEqual([pulls, labels.length, runs.length], [0, 0, 1])
})

test('a download that never works is told as that, with where from and what helps', async t => {
  for (const [answer, line] of [
    [TIMED_OUT, /i\/o timeout/],
    [NO_NETWORK, /no such host/],
  ]) {
    const { plan, pulls, pauses } = await firstPlan(t, [answer])
    assert.deepEqual([plan.kind, plan.fixBy], ['failed', 'network'], JSON.stringify(plan))
    assert.match(plan.reason, /^Kovo could not download Kovo's network helper from Docker Hub: /)
    assert.match(plan.reason, line)
    assert.match(plan.reason, /network fault.*run `kovo lab boot --json` again/)
    assert.doesNotMatch(plan.reason, /routes|kovo doctor/)
    assert.equal(pulls, 1 + RETRY_PAUSES_MS.length)
    assert.deepEqual(pauses, [...RETRY_PAUSES_MS])
  }
})

test('a registry that wants no more requests gets none, and the message says so', async t => {
  const { plan, pulls } = await firstPlan(t, [LIMITED])
  assert.deepEqual([plan.kind, plan.fixBy, pulls], ['failed', 'network', 1])
  assert.match(
    plan.reason,
    /Docker Hub has had too many requests from this network.*wait, then run/,
  )
  for (const said of [
    LIMITED.stderr,
    'unexpected status from HEAD request to https://registry-1.docker.io/v2/x: 429 Too Many Requests',
  ]) {
    const fault = diagnoseRegistryFault('Pulling the base images', said)
    assert.equal(fault.kind, 'network')
    assert.match(fault.hint, /^Pulling the base images failed because .* too many requests/)
  }
})

test('a download that fails for another reason is not called a network fault', async t => {
  const full = failed('failed to register layer: write /usr/bin/node: no space left on device\n')
  const { plan, pulls } = await firstPlan(t, [full])
  assert.deepEqual([plan.kind, plan.fixBy, pulls], ['failed', 'this_computer', 1])
  assert.match(plan.reason, /no space left on device.*its disk is not full/)
  assert.doesNotMatch(plan.reason, /network fault/)
})

test('an image the lab file names is tried again after a broken connection, but not when its registry is unknown', async t => {
  const pull = async answer => {
    let pulls = 0
    const engine = {
      docker: async args => {
        if (args[0] !== 'pull') return failed('No such image')
        pulls += 1
        return answer
      },
      sandbox: { sleep: async () => {} },
    }
    const image = 'registry.app-a.test/web:1'
    const { fixBy } = await pullServiceImages(
      engine,
      [{ image, platform: null, services: ['web'] }],
      {
        home: tempDir(t),
        model: { services: { web: { image } } },
        shown: 'the lab file',
        fetch: async () => assert.fail('offline'),
        told: text => text,
        onDownload: () => {},
      },
    )
    return [fixBy, pulls]
  }
  assert.deepEqual(await pull(TIMED_OUT), ['network', 1 + RETRY_PAUSES_MS.length])
  assert.deepEqual(await pull(NO_NETWORK), ['compose_file', 1])
  assert.deepEqual(await pull(LIMITED), ['network', 1])
})

test("the image of Kovo's builder is downloaded before `docker buildx create`, which would do it without a word", async t => {
  const root = tempDir(t)
  const repo = join(root, 'app-a')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services: {}\n')
  const project = labProjectName(repo)
  const model = {
    name: project,
    services: { web: { build: { context: repo }, expose: ['3000'], networks: { default: null } } },
    networks: { default: { name: `${project}_default` } },
  }
  const calls = []
  const labels = []
  const engine = withEgressFakes(
    {
      kovoProject: 'kovo',
      docker: async () => ok(),
      compose: async args => {
        assert.ok(args.includes('config'), args.join(' '))
        return ok(JSON.stringify(model))
      },
      sandbox: { sleep: async () => {} },
    },
    { calls, missingHelpers: [BUILDKIT_IMAGE], pull: () => TIMED_OUT },
  )
  const ctx = { cwd: repo, now: () => 0, sleep: async () => {}, platform: 'linux' }
  const result = await labBoot(
    { ...ctx, runner: async () => assert.fail('a plain folder never runs git') },
    {
      ...{ repo, composeFile: LAB_COMPOSE_FILE, service: 'web', port: 3000, engine },
      ...{ home: join(root, 'home'), knownProjectId: null, learnBuildHosts: false, force: false },
      labSource: async () => ({ kind: 'host', path: repo }),
      rpc: async name => assert.fail(name),
      enableLocalLab: async () => assert.fail('not reached'),
      fetch: async () => assert.fail('no network'),
      onProgress: p => labels.push(p.label),
    },
  )
  assert.deepEqual([result.kind, result.stage, result.fixBy], ['failed', 'build', 'network'])
  assert.match(result.hint, /^Kovo could not download Kovo's image builder from Docker Hub: /)
  assert.ok(labels.includes("downloading Kovo's image builder (1 of 1)"), labels.join('\n'))
  assert.ok(!calls.some(args => args[0] === 'buildx' && args[1] === 'create'))
})

// ---- The images of `kovo up`, and what a Dockerfile builds on

const { version } = JSON.parse(readFileSync(join(ROOT, 'packages/cli/package.json'), 'utf8'))
const PROXY = 'docker.io/tecnativa/docker-socket-proxy:0.3'

/**
 * `kovo up` on a Docker without images. `answers`: how the downloads of the image whose name has `name` end, one by one, the last
 * one again and again; every other download works.
 */
async function firstUp(t, name, answers, flags = ['--json']) {
  const home = join(tempDir(t), 'kovo')
  const left = [...answers]
  const seen = { pulls: 0, pauses: [], started: false, stdio: new Set() }
  const here = new Set()
  const runner = async (_command, args, options) => {
    if (args[0] === 'pull') {
      const image = args.at(-1)
      const mine = image.includes(name)
      seen.stdio.add(options.stdio)
      if (mine) seen.pulls += 1
      const answer = !mine ? ok() : left.length > 1 ? left.shift() : left[0]
      if (answer.code === 0) here.add(image)
      return answer
    }
    if (args.includes('{{json .Config.Labels}}'))
      return ok(JSON.stringify({ 'org.opencontainers.image.version': `v${version}` }))
    if (args[0] === 'image' && args[1] === 'inspect')
      return here.has(args.at(-1)) ? ok('sha256:1\n') : failed('No such image')
    if (args[0] === 'version')
      return ok(JSON.stringify({ Server: { Version: '29.0.0', ApiVersion: '1.47' } }))
    if (args[0] !== 'compose') return ok()
    if (args.includes('version')) return ok('2.30.0')
    if (args.includes('config'))
      return ok(JSON.stringify({ services: { 'docker-proxy': { image: PROXY }, kovo: {} } }))
    if (args.includes('-q')) return ok('kovo-kovo-1\n')
    if (args.includes('up')) {
      assert.ok(here.has(PROXY), 'Compose would download the proxy without a word')
      seen.started = true
    }
    return ok()
  }
  let said = ''
  const code = await runCli(['up', '--no-wait', '--dir', home, ...flags], {
    ...{
      env: { KOVO_DISABLE_UPDATE_CHECK: '1' },
      homedir: tempDir(t),
      cwd: tempDir(t),
      platform: 'darwin',
    },
    ...{ runner, sleep: async ms => void seen.pauses.push(ms) },
    stackRuntime: {
      ...{ kind: 'ready', engine: 'system', dockerHost: null },
      dockerArgv: args => ['docker', ...args],
      composeArgv: args => ['docker', 'compose', ...args],
    },
    stdout: text => (said += text),
    stderr: text => (said += text),
  })
  return { code, said, ...seen }
}

for (const [what, name] of [
  ['server image', 'kovo-sh/kovo:'],
  ['scan worker image', 'kovo-worker:'],
  ['Docker proxy image', 'docker-socket-proxy'],
]) {
  test(`kovo up tries the download of the ${what} again after a connection that failed`, async t => {
    for (const fault of [TIMED_OUT, NO_NETWORK]) {
      const up = await firstUp(t, name, [fault, fault, ok()])
      assert.equal(up.code, 0, up.said)
      assert.deepEqual([up.pulls, up.pauses], [3, RETRY_PAUSES_MS.slice(0, 2)])
      assert.equal(up.started, true)
    }
    const never = await firstUp(t, name, [TIMED_OUT])
    assert.equal(never.code, 1)
    assert.match(never.said, /docker pull .* failed .*i\/o timeout/)
    assert.deepEqual(
      [never.pulls, never.pauses],
      [1 + RETRY_PAUSES_MS.length, [...RETRY_PAUSES_MS]],
    )
    assert.equal(never.started, false)
  })

  test(`kovo up asks once for the ${what} when the registry wants no more requests, and says so`, async t => {
    const up = await firstUp(t, name, [LIMITED])
    assert.deepEqual([up.code, up.pulls, up.pauses, up.started], [1, 1, [], false])
    assert.match(up.said, /has had too many requests from this network.*Wait, then try again\./)
  })
}

test('kovo up in a terminal shows the download, says that it tries again, and names an error once', async t => {
  const up = await firstUp(t, 'docker-socket-proxy', [TIMED_OUT, ok()], [])
  assert.equal(up.code, 0, up.said)
  // Docker draws its progress on stdout; Kovo has to read its error.
  assert.deepEqual([...up.stdio], ['inherit-stdout'])
  assert.match(
    up.said,
    /The connection failed while downloading .*docker-socket-proxy.*Trying again \.\.\./,
  )
  const full = await firstUp(t, 'docker-socket-proxy', [failed('no space left on device')], [])
  assert.deepEqual([full.code, full.pulls], [1, 1])
  assert.equal(full.said.split('no space left on device').length, 2, full.said)
  assert.match(
    full.said,
    /The disk with Docker's images is too full .* Make room on it, then go on\./,
  )
})

test("a lab's base image is downloaded again after a connection that failed, and not when the registry wants no more", async t => {
  const stage = async (dockerfile, answers) => {
    const seen = { pulls: 0, pauses: [], retried: [] }
    const left = [...answers]
    const engine = {
      docker: async args => {
        if (args[0] === 'image') return failed('No such image: x')
        // The export after the download is not what this looks at.
        if (args[0] !== 'pull') return failed('no export here')
        seen.pulls += 1
        return left.length > 1 ? left.shift() : left[0]
      },
      sandbox: { sleep: async ms => void seen.pauses.push(ms) },
    }
    const model = { services: { web: { build: { dockerfile_inline: dockerfile } } } }
    const plan = planBaseImages(model, { root: '/repo', hostRoot: '/repo', secrets: [] })
    assert.equal(plan.kind, 'planned', JSON.stringify(plan))
    const where = { home: tempDir(t), project: 'kovo-lab-app-a', plan, files: FILES_HERE }
    const onRetry = ref => seen.retried.push(ref)
    const { reason } = await stageBaseImages(engine, where, () => {}, onRetry)
    return { reason, ...seen }
  }
  const plain = 'FROM registry.app-a.test/base:1\n'
  const once = await stage(plain, [TIMED_OUT, ok()])
  assert.deepEqual([once.pulls, once.pauses], [2, [RETRY_PAUSES_MS[0]]])
  assert.deepEqual(once.retried, ['registry.app-a.test/base:1'])
  assert.match(once.reason, /no export here/, 'the download worked')

  const never = await stage(plain, [TIMED_OUT])
  assert.deepEqual(never.pauses, [...RETRY_PAUSES_MS])
  assert.match(never.reason, /could not pull .*i\/o timeout/)
  // A mistyped registry looks like this. Kovo's own image has no typing mistake.
  assert.equal((await stage(plain, [NO_NETWORK])).pulls, 1)
  assert.equal(
    (await stage(`FROM ${GATE_IMAGE}\n`, [NO_NETWORK])).pulls,
    1 + RETRY_PAUSES_MS.length,
  )
  const limited = await stage(plain, [LIMITED])
  assert.deepEqual([limited.pulls, limited.pauses], [1, []])
})

// ---- Text through a pipe

/** What the real `kovo` prints into a pipe on `platform`. */
async function kovo(t, platform, args) {
  const as = `Object.defineProperty(process, 'platform', { value: ${JSON.stringify(platform)} })`
  const { child, output } = startForTest(
    t,
    process.execPath,
    [
      ...['--import', `data:text/javascript,${encodeURIComponent(as)}`],
      ...[join(ROOT, 'packages/cli/bin/kovo.mjs'), ...args],
    ],
    { cwd: tempDir(t), env: { ...process.env, KOVO_HOME: tempDir(t) } },
  )
  const code = await new Promise(resolve => child.on('close', resolve))
  assert.equal(code, 0, output())
  return output()
}

const PAGES = readdirSync(join(ROOT, 'docs/llms-install'))
  .filter(file => /^[a-z-]+\.md$/.test(file))
  .map(file => file.replace('.md', ''))

test('every page of the guide arrives in plain characters through a pipe on Windows, and as it is elsewhere', async t => {
  const pages = await Promise.all(
    PAGES.map(async page => {
      const args = page === 'guide' ? ['guide'] : ['guide', page]
      const file = readFileSync(join(ROOT, 'docs/llms-install', `${page}.md`), 'utf8')
      const [windows, linux] = await Promise.all([kovo(t, 'win32', args), kovo(t, 'linux', args)])
      assert.doesNotMatch(windows, /[^\x00-\x7f]/, page)
      assert.ok(linux.endsWith(file), page)
      assert.ok(windows.endsWith(file.replaceAll('…', '...').replaceAll('→', '->')), page)
      return file
    }),
  )
  assert.match(pages.join(''), /[^\x00-\x7f]/, 'the files keep their characters')
})

test('--json through a pipe on Windows is the same JSON in plain characters', async t => {
  const [windows, linux] = await Promise.all(
    ['win32', 'linux'].map(platform => kovo(t, platform, ['guide', '--json'])),
  )
  assert.doesNotMatch(windows, /[^\x00-\x7f]/)
  assert.match(linux, /[^\x00-\x7f]/)
  assert.equal(JSON.parse(windows).data.message, JSON.parse(linux).data.message)
})

test('a console gets every text as it is, and names of the user stay what they are', () => {
  const written = (text, stream, platform) => {
    let got = ''
    textWriter({ ...stream, write: part => (got += part) }, platform)(text)
    return got
  }
  const text = '[kovo] Kovo is up — “ready” · next → scan …\n'
  assert.equal(written(text, { isTTY: true }, 'win32'), text)
  assert.equal(written(text, {}, 'darwin'), text)
  assert.equal(written(text, {}, 'win32'), '[kovo] Kovo is up - "ready" - next -> scan ...\n')
  assert.equal(written('C:\\Users\\José\n', {}, 'win32'), 'C:\\Users\\José\n')
  const json = `${JSON.stringify({ file: 'C:\\José — “app”\\😀', message: text })}\n`
  const piped = written(json, {}, 'win32')
  assert.doesNotMatch(piped, /[^\x00-\x7f]/)
  assert.deepEqual(JSON.parse(piped), JSON.parse(json))
})

// ---- The setup window

test('the mouse marks nothing in the setup window while setup draws, and gets its old setting back', () => {
  const script = readFileSync(join(ROOT, 'packages/cli/assets/windows/resume.ps1'), 'utf8')
  const at = text => {
    assert.equal(script.split(text).length, 2, `expected once: ${text}`)
    return script.indexOf(text)
  }
  const order = [
    '$marking = Disable-MouseMarking',
    '& $Node $Cli setup --resume',
    'finally {',
    'if ($null -ne $marking) { [void](Set-MouseMarking $marking) }',
    "if ($ending -eq 'ready') {",
  ].map(at)
  assert.deepEqual(
    order,
    [...order].sort((a, b) => a - b),
  )
  // Off is the old setting without quick edit (0x40); back is the old setting; Windows reads both only with 0x80.
  at('[uint32](($mode -band 0xFFFFFFBFL) -bor 0x80)')
  at('return [uint32]($mode -bor 0x80)')
  at('} catch { return $null }\n}\nfunction Set-MouseMarking')
})

// ---- No percentage that stands still

test('two downloads one after the other: a percentage while parts arrive, none while Docker unpacks either', () => {
  const layers = (...ids) => ids.map(id => ({ id: id.repeat(12), bytes: 50 * MB }))
  const downloads = [
    { image: 'one', mb: 100, older: false, layers: layers('a', 'b') },
    // Docker never names the last one: it is empty, and it has it already.
    {
      ...{ image: 'two', mb: 101, older: false },
      layers: [...layers('c', 'd'), { id: 'e'.repeat(12), bytes: 32 }],
    },
  ]
  const shown = []
  for (const [index, [first, second]] of [
    ['a', 'b'],
    ['c', 'd'],
  ].entries()) {
    const follow = pullFollower()
    for (const line of [
      `${first.repeat(12)}: Pulling fs layer`,
      `${second.repeat(12)}: Pulling fs layer`,
      `${first.repeat(12)}: Download complete`,
      `${second.repeat(12)}: Download complete`,
      `${first.repeat(12)}: Pull complete`,
    ]) {
      const parts = follow(line)
      const amount = downloadAmount(downloads, index, parts)
      const label = downloadLabel("Kovo's images", downloads, index, parts)
      shown.push(`${label} ${amount === null ? '-' : percentOf(amount)}`)
    }
  }
  assert.deepEqual(shown.slice(2), [
    "downloading Kovo's images (1 of 2, 100 MB, 1 of 2 parts here) 24",
    "unpacking Kovo's images (1 of 2, 100 MB) -",
    "unpacking Kovo's images (1 of 2, 100 MB) -",
    "downloading Kovo's images (2 of 2, 101 MB, 0 of 1 parts here) 49",
    "downloading Kovo's images (2 of 2, 101 MB, 0 of 2 parts here) 49",
    "downloading Kovo's images (2 of 2, 101 MB, 1 of 2 parts here) 74",
    "unpacking Kovo's images (2 of 2, 101 MB) -",
    "unpacking Kovo's images (2 of 2, 101 MB) -",
  ])
})

test('two archives one after the other: Docker that stops just before the end of one unpacks it', async t => {
  const home = tempDir(t)
  mkdirSync(join(home, 'images'))
  const images = ['kovo:1', 'worker:1']
  for (const image of images) writeFileSync(imageArchivePath(home, image), Buffer.alloc(MB))
  const told = []
  await loadPrefetchedImages({
    ...{ home, images, now: () => 0 },
    docker: async () => failed('No such image'),
    load: async (_archive, _image, onRead) => {
      for (const bytes of [MB / 2, MB - 1024, MB]) onRead(bytes)
      return ok()
    },
    onProgress: ({ index, unpacking, amount }) =>
      told.push([index, unpacking, amount === null ? null : percentOf(amount)]),
  })
  assert.deepEqual(told, [
    ...[
      [1, false, null],
      [1, false, 25],
      [1, true, null],
      [1, true, null],
    ],
    ...[
      [2, false, null],
      [2, false, 75],
      [2, true, null],
      [2, true, null],
    ],
  ])
})
