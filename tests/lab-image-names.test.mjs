// @linux-only: the last case needs Docker
// A lab never moves an image tag of the user's: what Kovo builds for a lab gets the lab's own name, whatever the lab file
// says, `kovo lab restore` and the purge find it there, and an image Kovo did not build is used or pulled, never replaced.
// The engine is an in-memory fake that keeps names as Docker and Compose do, except in the last test, which uses throwaway
// names on this computer's Docker.
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { composeProjectLabel, removeEngineLeftovers } from './helpers/engine-leftovers.ts'
import { savedDigest, withEgressFakes } from './helpers/lab-egress-engine.ts'
import { strangerOwner } from './helpers/owner-labels.ts'

const CLI = resolve(import.meta.dirname, '..', 'packages', 'cli')
const load = file => import(pathToFileURL(join(CLI, 'src', file)).href)
const lab = await load('lab-boot.mjs')
const { labRestore } = await load('lab-restore.mjs')
const { readLabRecord, writeLabRecord } = await load('lab-record.mjs')
const { labBuildOverride, labImageNames, withLabImages } = await load('lab-image-names.mjs')
const { isKovoImage, readImages } = await load('docker-leftovers.mjs')
const { pulledImages } = await load('stack-files.mjs')
const { runCli } = await load('cli.mjs')

const KOVO_ID = 'kovo0000ab12'
const PROJECT_ID = '00000000-0000-4000-8000-0000000000ab'
const MINE = 'myapp:latest'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const no = stderr => ({ code: 1, stdout: '', stderr })
const clock = { now: () => 0, sleep: async () => {} }
const temp = t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-image-names-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}
const tagged = ref => (/:[^/]*$/.test(ref) ? ref : `${ref}:latest`)

/** A repo whose lab file has `services`; `build: true` builds its Dockerfile. */
function fixture(t, services, dockerfile = 'FROM scratch\n') {
  const user = temp(t)
  const repo = join(user, 'shop')
  const home = join(user, 'kovo-home')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  mkdirSync(home)
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services:\n  web:\n    build: ..\n')
  writeFileSync(join(repo, 'Dockerfile'), dockerfile)
  const project = lab.labProjectName(repo)
  const full = ({ build, ...rest }) => ({
    ...(build ? { build: { context: repo, dockerfile: 'Dockerfile', ...build } } : {}),
    networks: { default: null },
    ...rest,
  })
  const model = {
    name: project,
    services: Object.fromEntries(Object.entries(services).map(([k, v]) => [k, full(v)])),
    networks: { default: { name: `${project}_default` } },
  }
  return { repo, home, project, model }
}

/** Docker with `images` (name to what it is); Compose builds, tags, pulls and runs by the lab file plus the override. */
function fakeEngine(f, images) {
  const ran = {}
  const pulls = []
  const progress = []
  const pull = ref => {
    pulls.push(ref)
    images[tagged(ref)] = `registry ${ref}`
  }
  const effective = (name, input) => {
    const yaml = (input?.toString() ?? '{}')
      .replaceAll('!reset []', 'null')
      .replaceAll('!override ', '')
    const own = JSON.parse(yaml).services?.[name] ?? {}
    const base = f.model.services[name]
    const build = base.build && { ...base.build, ...own.build }
    return { ...base, ...own, build, image: own.image ?? base.image ?? `${f.project}-${name}` }
  }
  const engine = {
    kovoProject: 'kovo',
    compose: async (args, { input } = {}) => {
      let rest = args.slice(args.lastIndexOf('-f') + 2)
      while (rest[0] === '--env-file') rest = rest.slice(2)
      if (rest[0] === 'config') return ok(JSON.stringify(f.model))
      if (rest[0] === 'build') {
        const { image, build } = effective(rest.at(-1), input)
        for (const ref of [image, ...(build.tags ?? [])])
          images[tagged(ref)] = `lab build of ${rest.at(-1)}`
        return ok()
      }
      if (rest[0] === 'up') {
        for (const name of Object.keys(f.model.services)) {
          const { image, pull_policy: policy } = effective(name, input)
          if (policy === 'always' || (images[tagged(image)] === undefined && policy !== 'never'))
            pull(image)
          if (images[tagged(image)] === undefined) return no(`No such image: ${tagged(image)}`)
          ran[name] = images[tagged(image)]
        }
        return ok()
      }
      if (rest[0] === 'ps')
        return ok(JSON.stringify({ Service: 'web', State: 'running', Health: '' }))
      return ['logs', 'down'].includes(rest[0])
        ? ok()
        : assert.fail(`unexpected compose ${rest.join(' ')}`)
    },
    docker: async args => {
      const cmd = args.join(' ')
      if (cmd.startsWith('ps -q --filter')) return ok(`${KOVO_ID}\n`)
      if (cmd.startsWith('ps -aq --filter')) return ok()
      if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.includes('.NetworkSettings.Networks')) return ok('{"kovo_default":{}}\n')
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      if (['network', 'cp', 'exec', 'volume', 'info'].includes(args[0])) return ok()
      return assert.fail(`unexpected docker ${cmd}`)
    },
  }
  const wrapped = withEgressFakes(engine, {
    baseImage: ref =>
      images[tagged(ref)] === undefined
        ? no(`Error response from daemon: No such image: ${ref}`)
        : images[tagged(ref)] === 'damaged'
          ? no('content digest not found')
          : ok(JSON.stringify({ Id: savedDigest(ref) })),
    pull: ref => {
      pull(ref)
      return ok()
    },
  })
  const rpc = async name =>
    ({
      createProject: { id: PROJECT_ID },
      registerLabVendorRoutes: { hosts: [] },
      workspaceData: { projects: [] },
    })[name] ?? assert.fail(name)
  const input = {
    repo: f.repo,
    labSource: async () => ({ kind: 'host', path: f.repo }),
    composeFile: lab.LAB_COMPOSE_FILE,
    service: 'web',
    port: 3000,
    engine: wrapped,
    rpc,
    home: f.home,
    enableLocalLab: async () => assert.fail('consent given'),
    onProgress: p => progress.push(p.label),
    knownProjectId: null,
  }
  const runner = async () => assert.fail('a plain folder never runs git')
  return {
    images,
    ran,
    pulls,
    progress,
    boot: () => lab.labBoot({ cwd: f.repo, ...clock, runner }, input),
    restore: () => labRestore(clock, input),
  }
}
const ready = result => assert.equal(result.kind, 'ready', JSON.stringify(result))

test("`build:` plus `image:`: the user's tags stay, and every service of that image runs the lab's build", async t => {
  const f = fixture(t, {
    web: { build: { tags: ['myapp:v1'] }, image: MINE, pull_policy: 'always', expose: ['3000'] },
    worker: { image: 'docker.io/library/myapp', pull_policy: 'always' },
    plain: { build: {} },
  })
  const docker = fakeEngine(f, { [MINE]: "the user's", 'myapp:v1': "the user's v1" })
  ready(await docker.boot())
  assert.deepEqual(docker.images, {
    [MINE]: "the user's",
    'myapp:v1': "the user's v1",
    [`${f.project}-web:latest`]: 'lab build of web',
    [`${f.project}-plain:latest`]: 'lab build of plain',
  })
  assert.deepEqual(docker.ran, {
    web: 'lab build of web',
    worker: 'lab build of web',
    plain: 'lab build of plain',
  })
  assert.deepEqual(docker.pulls, [])

  // A restart finds the image under its new name, also when the user's image is gone.
  delete docker.images[MINE]
  ready(await docker.restore())
  assert.equal(docker.ran.worker, 'lab build of web')
  assert.deepEqual(docker.pulls, [])
  assert.deepEqual(pulledImages(f.home), [])
})

test('only `image:`: what is there is used, what is missing is pulled once and recorded, even with `pull_policy: always`', async t => {
  const f = fixture(t, {
    web: { image: 'site:1', pull_policy: 'always', expose: ['3000'] },
    db: { image: 'postgres:17', pull_policy: 'daily' },
  })
  const docker = fakeEngine(f, { 'site:1': "the user's" })
  ready(await docker.boot())
  assert.equal(docker.images['site:1'], "the user's")
  assert.deepEqual(docker.pulls, ['postgres:17'])
  assert.deepEqual(pulledImages(f.home), ['postgres:17'])
  ready(await docker.restore())
  assert.deepEqual(docker.pulls, ['postgres:17'])
  assert.deepEqual(pulledImages(f.home), ['postgres:17'])
})

test('a lab an older Kovo booted restarts under its old name and moves over at its next boot', async t => {
  const f = fixture(t, { web: { build: {}, image: MINE, pull_policy: 'always', expose: ['3000'] } })
  const docker = fakeEngine(f, {})
  ready(await docker.boot())
  const record = readLabRecord(f.home, f.project)
  const own = `"image":"${f.project}-web","pull_policy":"never"`
  assert.ok(record.restore.override.includes(own))
  const override = record.restore.override.replace(own, '"init":true')
  writeLabRecord(f.home, f.project, { ...record, restore: { ...record.restore, override } })
  delete docker.images[`${f.project}-web:latest`]
  docker.images[MINE] = "an older Kovo's lab build"

  ready(await docker.restore())
  assert.equal(docker.ran.web, "an older Kovo's lab build")
  assert.deepEqual(docker.pulls, [])
  ready(await docker.boot())
  assert.equal(docker.ran.web, 'lab build of web')
  assert.equal(docker.images[MINE], "an older Kovo's lab build")
})

test('a restart runs the image the lab file names now, not the build it had at the boot', async t => {
  const f = fixture(t, { web: { build: {}, image: MINE, expose: ['3000'] } })
  const docker = fakeEngine(f, { 'site:1': "the user's" })
  ready(await docker.boot())
  delete f.model.services.web.build
  f.model.services.web.image = 'site:1'
  ready(await docker.restore())
  assert.equal(docker.ran.web, "the user's")
})

test('every built service gets one valid name, also when its own name is no image name', () => {
  const services = {
    Web_: { build: {}, image: 'a' },
    web: { build: {}, image: 'b' },
    api: { build: {}, image: 'a:latest' },
    x: { image: 'c' },
  }
  const names = labImageNames({ services }, 'kovo-lab-shop-1')
  assert.deepEqual(names, { Web_: names.api, api: names.api, web: 'kovo-lab-shop-1-web' })
  const alone = labImageNames({ services: { Web_: { build: {} } } }, 'kovo-lab-shop-1')
  assert.match(alone.Web_, /^kovo-lab-shop-1-web-[0-9a-f]{8}$/)
})

test("the purge takes the lab's image by its name and leaves the user's", async () => {
  const image = (Id, tag) => JSON.stringify({ Id, RepoTags: [tag], Config: { Labels: null } })
  const rows = [image('1', 'kovo-lab-shop-0123abcd-web:latest'), image('2', MINE)].join('\n')
  const found = await readImages(async args => ok(args[1] === 'ls' ? '1\n2\n' : rows))
  assert.deepEqual(
    found.filter(isKovoImage).map(i => i.id),
    ['1'],
  )
})

test('progress names only the base images that are really pulled', async t => {
  const f = fixture(
    t,
    { web: { build: {}, expose: ['3000'] } },
    'FROM node:22 AS a\nFROM ghcr.io/example/run:1\nCOPY --from=a /x /x\n',
  )
  const docker = fakeEngine(f, { 'node:22': "the user's" })
  ready(await docker.boot())
  assert.ok(
    docker.progress.includes('pulling 1 base image(s) from ghcr.io'),
    docker.progress.join('\n'),
  )
  docker.progress.length = 0
  ready(await docker.boot())
  assert.ok(docker.progress.includes('reading 2 base image(s) that Docker already has'))
  assert.ok(!docker.progress.some(label => label.startsWith('pulling')))
})

test('a base image that is there but cannot be used is for this computer to fix, not the lab file', async t => {
  const f = fixture(
    t,
    { web: { build: {}, expose: ['3000'] } },
    'FROM ghcr.io/example/run:1\nCOPY --from=node:22 /x /x\n',
  )
  const docker = fakeEngine(f, { 'node:22': 'damaged' })
  const result = await docker.boot()
  assert.equal(result.kind, 'failed')
  assert.equal(result.fixBy, 'this_computer')
  assert.match(result.hint, /`docker pull node:22`/)
  assert.deepEqual(docker.pulls, [], 'nothing is downloaded for a build that cannot run')
})

test('the help and the README do not say that Kovo always pulls', async () => {
  const out = []
  for (const argv of [['--help'], ['upgrade', '--help']])
    await runCli(argv, { env: {}, stdout: text => out.push(text), stderr: text => out.push(text) })
  const text = out.join('\n') + readFileSync(join(CLI, 'README.md'), 'utf8')
  assert.match(text, /worker images if they are missing/)
  assert.doesNotMatch(text, /--pull always|always\s+pulls/)
})

const realDocker = (args, options = {}) => {
  const res = spawnSync('docker', args, { encoding: 'utf8', timeout: 120_000, ...options })
  return { code: res.status ?? 1, stdout: res.stdout ?? '', stderr: res.stderr ?? '' }
}
const dockerHere =
  realDocker(['version', '--format', '{{.Server.Version}}']).code === 0 &&
  realDocker(['compose', 'version']).code === 0

test(
  "on a real Docker: a lab build leaves the user's tags on their image",
  { skip: !dockerHere && 'no Docker here' },
  t => {
    const id = randomUUID().slice(0, 8)
    const [mine, extra, project] = [
      `kovo-test-${id}:latest`,
      `kovo-test-${id}:extra`,
      `kovo-lab-test-${id}`,
    ]
    // Before `temp`: hooks run in this order, and one that throws skips the rest.
    t.after(() =>
      removeEngineLeftovers('docker', {
        labels: [composeProjectLabel(project)],
        images: [mine, extra, `${project}-web:latest`],
      }),
    )
    const dir = temp(t)
    writeFileSync(join(dir, 'hello'), 'hello\n')
    writeFileSync(join(dir, 'Dockerfile'), 'FROM scratch\nCOPY hello /hello\n')
    execFileSync('tar', ['-cf', join(dir, 'rootfs.tar'), '-C', dir, 'hello'])
    const file = join(dir, 'lab.json')
    const build = { context: dir, tags: [extra] }
    const command = ['/hello']
    writeFileSync(
      file,
      JSON.stringify({
        services: {
          web: { build, image: mine, command, labels: strangerOwner },
          worker: { image: mine, command, labels: strangerOwner },
        },
        networks: { default: { labels: strangerOwner } },
      }),
    )
    const compose = (args, input) => {
      const res = realDocker(
        ['compose', '-p', project, '-f', file, ...(input ? ['-f', '-'] : []), ...args],
        { input },
      )
      assert.equal(res.code, 0, res.stderr)
      return res.stdout
    }
    const idOf = ref => realDocker(['image', 'inspect', '--format', '{{.ID}}', ref]).stdout.trim()
    for (const ref of [mine, extra])
      assert.equal(realDocker(['import', join(dir, 'rootfs.tar'), ref]).code, 0)
    const before = [idOf(mine), idOf(extra)]

    const model = JSON.parse(compose(['config', '--format', 'json']))
    const names = labImageNames(model, project)
    compose(['build', 'web'], labBuildOverride(null, model, names, {}))
    assert.deepEqual([idOf(mine), idOf(extra)], before)
    compose(['create', '--no-build'], withLabImages('{}', model, names))
    const ran = realDocker([
      'ps',
      '-a',
      '--filter',
      `label=${composeProjectLabel(project)}`,
      '--format',
      '{{.Image}}',
    ])
    assert.deepEqual(ran.stdout.trim().split('\n'), [`${project}-web`, `${project}-web`])
  },
)
