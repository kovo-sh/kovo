// @linux-only: the last case needs Docker
// Kovo never changes the images a user already has: a lab builds on the image the engine has under a Dockerfile's name,
// Kovo pulls (and records as its own) only what is missing, and an image that cannot be used is reported, not replaced.
// The engine is an in-memory fake, except in the last test, which uses a throwaway image on this computer's Docker.
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { FILES_HERE } from '../packages/cli/src/lab-client-files.mjs'
import { removeEngineLeftovers } from './helpers/engine-leftovers.ts'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const load = file => import(pathToFileURL(join(SRC, file)).href)
const { stageBaseImages } = await load('lab-base-images.mjs')
const { labEngine } = await load('lab-engine.mjs')
const { cmdUpgrade } = await load('stack-upgrade.mjs')
const { materializeStack, pulledImages } = await load('stack.mjs')
const { createContext } = await load('util.mjs')
const { DEFAULT_IMAGE_TAG, DEFAULT_KOVO_IMAGE, DEFAULT_WORKER_IMAGE } = await load('version.mjs')

const NODE = 'node:22-bookworm-slim'
const PROJECT = 'kovo-lab-shop-0123abcd'
const DIGEST = `sha256:${'d'.repeat(64)}`
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const no = stderr => ({ code: 1, stdout: '', stderr })
const sha = text => `sha256:${createHash('sha256').update(text).digest('hex')}`
const temp = t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-user-images-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}
const plan = ref => ({
  kind: 'planned',
  uses: { web: [{ key: ref, ref }] },
  refs: [ref],
  registries: ['docker.io'],
})

/** Write a `docker save` archive whose one manifest is `digest`. */
function writeArchive(t, archive, digest) {
  const dir = temp(t)
  writeFileSync(join(dir, 'index.json'), JSON.stringify({ manifests: [{ digest }] }))
  execFileSync('tar', ['--format=ustar', '-cf', archive, '-C', dir, 'index.json'])
}

/**
 * A Docker with `images` (reference to `{ id, platform }`); a pull gives the reference the registry's image. `runs`: the
 * platforms its builder lists; `damaged`: references it cannot export.
 */
function fakeDocker(t, { images = {}, runs = ['linux/amd64', 'linux/386'], damaged = [] } = {}) {
  const calls = []
  const answer = args => {
    const [verb, sub] = args
    const ref = args.at(-1)
    if (verb === 'image' && sub === 'inspect') {
      const image = images[ref]
      if (image === undefined) return no(`Error response from daemon: No such image: ${ref}`)
      if (image.unreadable) return no(image.unreadable)
      const [Os, Architecture, Variant] = image.platform.split('/')
      return ok(JSON.stringify({ Id: image.id, Os, Architecture, Variant }))
    }
    if (verb === 'pull') {
      images[ref] = { id: sha(`registry ${ref}`), platform: 'linux/amd64' }
      return ok()
    }
    if (verb === 'save') {
      if (damaged.includes(ref)) return no('Error response from daemon: content digest not found')
      writeArchive(t, args[args.indexOf('-o') + 1], images[ref].id)
      return ok()
    }
    if (verb === 'version') return ok('linux/amd64\n')
    if (verb === 'context') return ok('desktop-linux\n')
    if (verb === 'buildx' && ref === 'desktop-linux')
      return ok(`Name: x\nPlatforms: ${runs.join(', ')}\n`)
    return assert.fail(`unexpected docker ${args.join(' ')}`)
  }
  const runner = async (_command, args) => {
    calls.push(args)
    return answer(args)
  }
  return { images, calls, runner, pulls: () => calls.filter(c => c[0] === 'pull').map(c => c[1]) }
}

/** Stage one base image through the real lab engine, so that a pull is recorded as in a boot. */
async function stage(t, docker, ref, home = temp(t)) {
  const ctx = createContext({
    homedir: home,
    env: {},
    platform: 'linux',
    runner: docker.runner,
    stackRuntime: {
      kind: 'ready',
      engine: 'system',
      dockerHost: null,
      dockerArgv: args => ['docker', ...args],
      composeArgv: args => ['docker', 'compose', ...args],
    },
  })
  const result = await stageBaseImages(labEngine(ctx, home), {
    home,
    project: PROJECT,
    plan: plan(ref),
    files: FILES_HERE,
  })
  return { result, home }
}
const builtOn = (result, ref) =>
  JSON.parse(result.override).services.web.build.additional_contexts[ref]

test('an image the engine has is built on as it is: no pull, its tag stays, and it is not recorded', async t => {
  const id = sha('the older image the user has')
  const docker = fakeDocker(t, { images: { [NODE]: { id, platform: 'linux/amd64' } } })
  const { result, home } = await stage(t, docker, NODE)
  assert.equal(result.kind, 'staged', JSON.stringify(result))
  assert.equal(builtOn(result, NODE), `oci-layout://lab-images/${PROJECT}/0@${id}`)
  assert.deepEqual(docker.pulls(), [])
  assert.equal(docker.images[NODE].id, id)
  assert.deepEqual(pulledImages(home), [])
})

test("a missing image is pulled once and recorded as Kovo's; the next boot uses it", async t => {
  const docker = fakeDocker(t, {
    images: { 'node:20': { id: sha('other'), platform: 'linux/amd64' } },
  })
  const { result, home } = await stage(t, docker, NODE)
  assert.equal(result.kind, 'staged', JSON.stringify(result))
  assert.deepEqual(pulledImages(home), [NODE])
  assert.equal((await stage(t, docker, NODE, home)).result.kind, 'staged')
  assert.deepEqual(docker.pulls(), [NODE])
  assert.equal(docker.images['node:20'].id, sha('other'))
})

test('a digest reference: present is used, missing is pulled by its digest, and the tag beside it stays', async t => {
  const pinned = `${NODE}@${DIGEST}`
  const users = { id: sha('users'), platform: 'linux/amd64' }
  const present = fakeDocker(t, { images: { [pinned]: { id: DIGEST, platform: 'linux/amd64' } } })
  const used = await stage(t, present, pinned)
  assert.match(builtOn(used.result, pinned), new RegExp(`@${DIGEST}$`))
  assert.deepEqual(present.pulls(), [])

  const missing = fakeDocker(t, { images: { [NODE]: { ...users } } })
  const { result, home } = await stage(t, missing, pinned)
  assert.equal(result.kind, 'staged', JSON.stringify(result))
  assert.deepEqual(missing.pulls(), [pinned])
  assert.deepEqual(missing.images[NODE], users)
  assert.deepEqual(pulledImages(home), [pinned])
})

test('an image for a processor type this Docker cannot run: the message says so and what to do, nothing is replaced', async t => {
  const users = { id: sha('arm'), platform: 'linux/arm64/v8' }
  const docker = fakeDocker(t, { images: { [NODE]: { ...users } } })
  const { result, home } = await stage(t, docker, NODE)
  assert.equal(result.kind, 'failed')
  assert.match(
    result.reason,
    /node:22-bookworm-slim in your Docker is for linux\/arm64\/v8, but this Docker runs linux\/amd64/,
  )
  assert.match(result.reason, /`docker pull --platform linux\/amd64 node:22-bookworm-slim`/)
  assert.deepEqual(docker.pulls(), [])
  assert.deepEqual(docker.images[NODE], users)
  assert.deepEqual(pulledImages(home), [])
  assert.equal(existsSync(join(home, 'lab-images', PROJECT)), false, 'no partial layout stays')
})

test('an image for another processor type that this Docker emulates is used, exported by its platform when Docker needs that', async t => {
  const id = sha('arm')
  const docker = fakeDocker(t, {
    images: { [NODE]: { id, platform: 'linux/arm64' } },
    runs: ['linux/amd64*', 'linux/arm64'],
  })
  const plainSaveFails = async (command, args) =>
    args[0] === 'save' && !args.includes('--platform')
      ? no('NotFound: content digest: not found')
      : docker.runner(command, args)
  const { result } = await stage(t, { ...docker, runner: plainSaveFails }, NODE)
  assert.equal(result.kind, 'staged', JSON.stringify(result))
  assert.match(builtOn(result, NODE), new RegExp(`@${id}$`))
  assert.deepEqual(docker.pulls(), [])
})

test('an image Kovo pulled itself is never refused for its processor type: the registry has no other', async t => {
  const home = temp(t)
  writeFileSync(join(home, 'pulled-images'), `${NODE}\n`)
  const docker = fakeDocker(t, { images: { [NODE]: { id: sha('arm'), platform: 'linux/arm64' } } })
  assert.equal((await stage(t, docker, NODE, home)).result.kind, 'staged')
})

test('a damaged image, or one Docker cannot describe, is reported with what to do and not pulled again', async t => {
  const image = { id: sha('users'), platform: 'linux/amd64' }
  for (const docker of [
    fakeDocker(t, { images: { [NODE]: { ...image } }, damaged: [NODE] }),
    fakeDocker(t, { images: { [NODE]: { ...image, unreadable: 'content digest not found' } } }),
  ]) {
    const { result, home } = await stage(t, docker, NODE)
    assert.equal(result.kind, 'failed')
    assert.match(
      result.reason,
      /could not read the base image node:22-bookworm-slim .*content digest not found/,
    )
    assert.match(result.reason, /`docker pull node:22-bookworm-slim`/)
    assert.deepEqual(docker.pulls(), [])
    assert.deepEqual(pulledImages(home), [])
  }
})

test('kovo upgrade pulls only the Kovo images that are missing', async t => {
  const home = join(temp(t), 'stack')
  materializeStack(home)
  const pulls = []
  const out = []
  const runner = async (_command, args) => {
    if (args[0] === 'pull') pulls.push(args[1])
    if (args[0] === 'version')
      return ok(JSON.stringify({ Server: { Version: '29.0.0', ApiVersion: '1.52' } }))
    if (args[0] === 'compose' && args[1] === 'version') return ok('v2.40.0\n')
    if (args[0] === 'image')
      return args.at(-1) === DEFAULT_KOVO_IMAGE ? ok('sha256:1\n') : no('No such image')
    if (args[0] === 'ps') return ok()
    if (args.includes('ps')) return ok('kovoid\n')
    if (args[0] === 'inspect')
      return ok(JSON.stringify({ 'org.opencontainers.image.version': DEFAULT_IMAGE_TAG }))
    return ok()
  }
  const ctx = createContext({
    homedir: temp(t),
    env: {},
    platform: 'linux',
    runner,
    // Nothing of this computer: no Kovo that runs on it, and no AppArmor sysctl (Ubuntu 24.04 restricts user namespaces).
    request: async () => {
      throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
    },
    readTextFile: path => {
      throw Object.assign(new Error(`ENOENT: ${path}`), { code: 'ENOENT' })
    },
    stdout: text => out.push(text),
    installSource: () => ({ kind: 'package' }),
  })
  const code = await cmdUpgrade(ctx, { dir: home, wait: false, json: true })
  assert.ok(!code, out.join(''))
  assert.deepEqual(pulls, [DEFAULT_WORKER_IMAGE])
})

const realDocker = args => {
  const res = spawnSync('docker', args, { encoding: 'utf8', timeout: 60_000 })
  return { code: res.status ?? 1, stdout: res.stdout ?? '', stderr: res.stderr ?? '' }
}
const dockerHere = realDocker(['version', '--format', '{{.Server.Version}}']).code === 0

test(
  'on a real Docker: a tag that is there is exported as it is and still names the same image',
  { skip: !dockerHere && 'no Docker here' },
  async t => {
    // A registry name that never resolves: a pull could only fail.
    const ref = `kovo-test.invalid/throwaway:${randomUUID()}`
    t.after(() => removeEngineLeftovers('docker', { labels: [], images: [ref] }))
    const home = temp(t)
    const rootfs = temp(t)
    writeFileSync(join(rootfs, 'hello'), 'hello\n')
    const tar = join(temp(t), 'rootfs.tar')
    execFileSync('tar', ['-cf', tar, '-C', rootfs, 'hello'])
    const made = realDocker(['import', tar, ref])
    assert.equal(made.code, 0, made.stderr)
    const idOf = () => realDocker(['image', 'inspect', '--format', '{{.ID}}', ref]).stdout.trim()
    const before = idOf()

    const calls = []
    const runner = async (_command, args) => {
      calls.push(args[0])
      return realDocker(args)
    }
    const { result } = await stage(t, { runner }, ref, home)
    assert.equal(result.kind, 'staged', JSON.stringify(result))
    assert.ok(!calls.includes('pull'))
    const layout = join(home, 'lab-images', PROJECT, '0')
    const manifest = builtOn(result, ref).split('@sha256:')[1]
    assert.ok(readdirSync(join(layout, 'blobs', 'sha256')).includes(manifest))
    assert.ok(JSON.parse(readFileSync(join(layout, 'index.json'), 'utf8')).manifests.length === 1)
    assert.equal(idOf(), before)
    assert.deepEqual(pulledImages(home), [])
  },
)
