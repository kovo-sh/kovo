// A Dockerfile's literal `FROM --platform=<os/arch>` reaches the pull and the export of that base image; a platform
// written with a variable, or none, leaves both commands as they are. The Docker is an in-memory fake.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { planBaseImages, stageBaseImages } from '../packages/cli/src/lab-base-images.mjs'
import { FILES_HERE } from '../packages/cli/src/lab-client-files.mjs'
import { labEngine } from '../packages/cli/src/lab-engine.mjs'
import { pulledImages } from '../packages/cli/src/stack.mjs'
import { createContext } from '../packages/cli/src/util.mjs'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const no = stderr => ({ code: 1, stdout: '', stderr })
const sha = text => `sha256:${createHash('sha256').update(text).digest('hex')}`
const temp = t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-base-platform-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const planOf = (dockerfiles, args = {}) =>
  planBaseImages(
    {
      services: Object.fromEntries(
        Object.entries(dockerfiles).map(([name, text]) => [
          name,
          { build: { dockerfile_inline: text, args } },
        ]),
      ),
    },
    { root: '/repo', hostRoot: '/repo', secrets: [] },
  )

/**
 * Stage `plan` on a Docker of `own` platform that has `images` (reference to platform). `savesPlatform`: whether its
 * `docker save` knows `--platform` (Docker 28 and later).
 */
async function stage(t, plan, { own = 'linux/arm64', images = {}, savesPlatform = true } = {}) {
  assert.equal(plan.kind, 'planned', JSON.stringify(plan))
  const calls = []
  const runner = async (_command, args) => {
    calls.push(args)
    const ref = args.at(-1)
    const at = args.indexOf('--platform')
    const asked = at === -1 ? null : args[at + 1]
    if (args[0] === 'image') {
      if (!(ref in images)) return no(`Error response from daemon: No such image: ${ref}`)
      const [Os, Architecture, Variant] = images[ref].split('/')
      return ok(JSON.stringify({ Os, Architecture, Variant }))
    }
    if (args[0] === 'version') return ok(`${own}\n`)
    if (args[0] === 'pull') {
      images[ref] = asked ?? own
      return ok()
    }
    if (args[0] === 'save') {
      if (asked !== null && !savesPlatform) return no('unknown flag: --platform')
      if (asked !== null && !images[ref].startsWith(asked))
        return no('no suitable export target found')
      const digest = sha(`${ref} ${images[ref]}`)
      // With a platform named, Docker lists the image's attestation beside it.
      const about = { 'io.containerd.manifest.subject': digest }
      const manifests = [
        { digest },
        ...(asked ? [{ digest: sha('sbom'), annotations: about }] : []),
      ]
      const dir = temp(t)
      writeFileSync(join(dir, 'index.json'), JSON.stringify({ manifests }))
      const archive = args[args.indexOf('-o') + 1]
      execFileSync('tar', ['--format=ustar', '-cf', archive, '-C', dir, 'index.json'])
      return ok()
    }
    return assert.fail(`unexpected docker ${args.join(' ')}`)
  }
  const home = temp(t)
  const ctx = createContext({
    homedir: home,
    env: {},
    platform: 'linux',
    runner,
    stackRuntime: {
      kind: 'ready',
      engine: 'system',
      dockerHost: null,
      dockerArgv: args => ['docker', ...args],
      composeArgv: args => ['docker', 'compose', ...args],
    },
  })
  const where = { home, project: 'lab', plan, files: FILES_HERE }
  const result = await stageBaseImages(labEngine(ctx, home), where)
  const contextOf = (service, key) =>
    JSON.parse(result.override).services[service].build.additional_contexts[key]
  /** The pull and save commands, without the archive path. */
  const moved = calls
    .filter(c => c[0] === 'pull' || c[0] === 'save')
    .map(c => c.filter((word, i) => word !== '-o' && c[i - 1] !== '-o').join(' '))
  return { result, moved, contextOf, home }
}

test('a literal FROM --platform is pulled, exported and recorded for that platform', async t => {
  for (const flag of ['--platform=linux/amd64', '--platform="linux/amd64"']) {
    const plan = planOf({ web: `FROM ${flag} busybox\n` })
    const { result, moved, contextOf, home } = await stage(t, plan)
    assert.equal(result.kind, 'staged', JSON.stringify(result))
    assert.deepEqual(moved, [
      'pull --platform linux/amd64 busybox',
      'save --platform linux/amd64 busybox',
    ])
    assert.ok(contextOf('web', 'busybox').endsWith(`@${sha('busybox linux/amd64')}`))
    assert.deepEqual(pulledImages(home), ['busybox'])
  }
})

test('no platform, or one written with a variable, keeps the plan and the commands', async t => {
  for (const from of [
    'FROM busybox',
    'FROM --platform=$BUILDPLATFORM busybox',
    'FROM --platform=${TARGETPLATFORM} busybox',
    'ARG P=linux/amd64\nFROM --platform=$P busybox',
    'FROM --platform=linux/$ARCH busybox',
  ]) {
    const plan = planOf({ web: `${from}\n` }, { P: 'linux/s390x', ARCH: 'amd64' })
    assert.deepEqual(plan, {
      kind: 'planned',
      uses: { web: [{ key: 'busybox', ref: 'busybox' }] },
      refs: ['busybox'],
      registries: ['docker.io'],
    })
    const { result, moved } = await stage(t, plan)
    assert.equal(result.kind, 'staged', JSON.stringify(result))
    assert.deepEqual(moved, ['pull busybox', 'save busybox'])
  }
})

test('text that is not a platform is refused before any command', () => {
  for (const bad of [
    '--privileged',
    'linux/amd64,linux/arm64',
    'linux//amd64',
    'a/b/c/d',
    '"a b"',
  ]) {
    const plan = planOf({ web: `FROM --platform=${bad} busybox\n` })
    assert.equal(plan.kind, 'refused', bad)
    assert.match(plan.reason, /line 1: the platform .* is not an os\/arch platform/)
  }
})

test('an image that is there is used for the platform it has, and never replaced for another', async t => {
  const plan = planOf({ web: 'FROM --platform=linux/amd64 busybox\n' })
  const used = await stage(t, plan, { images: { busybox: 'linux/amd64' } })
  assert.equal(used.result.kind, 'staged', JSON.stringify(used.result))
  assert.deepEqual(used.moved, ['save --platform linux/amd64 busybox'])

  const other = await stage(t, plan, { images: { busybox: 'linux/arm64/v8' } })
  assert.equal(other.result.kind, 'failed')
  assert.equal(other.result.fixBy, 'this_computer')
  assert.match(
    other.result.reason,
    /is for linux\/arm64\/v8, but the Dockerfile asks for linux\/amd64/,
  )
  assert.match(other.result.reason, /`docker pull --platform linux\/amd64 busybox`/)
  assert.deepEqual(other.moved, ['save --platform linux/amd64 busybox'])
})

test('a Docker whose save cannot name a platform exports the image it pulled for it', async t => {
  const plan = planOf({ web: 'FROM --platform=linux/amd64 busybox\n' })
  for (const images of [{}, { busybox: 'linux/amd64' }]) {
    const { result, moved } = await stage(t, plan, { images, savesPlatform: false })
    assert.equal(result.kind, 'staged', JSON.stringify(result))
    assert.equal(moved.at(-1), 'save busybox')
  }
})

test('two services get the same image each for its own platform', async t => {
  const plan = planOf({ api: 'FROM busybox\n', web: 'FROM --platform=linux/amd64 busybox\n' })
  const { result, contextOf } = await stage(t, plan)
  assert.equal(result.kind, 'staged', JSON.stringify(result))
  assert.ok(contextOf('api', 'busybox').endsWith(`@${sha('busybox linux/arm64')}`))
  assert.ok(contextOf('web', 'busybox').endsWith(`@${sha('busybox linux/amd64')}`))
})

test('one Dockerfile with an image for two platforms is refused only when they differ', async t => {
  const plan = planOf({
    web: 'FROM --platform=linux/amd64 busybox AS tools\nFROM busybox\nCOPY --from=tools /bin /bin\n',
  })
  assert.equal((await stage(t, plan, { own: 'linux/amd64' })).result.kind, 'staged')
  const { result, moved } = await stage(t, plan, { own: 'linux/arm64' })
  assert.equal(result.kind, 'failed')
  assert.equal(result.fixBy, 'compose_file')
  assert.match(result.reason, /busybox for both linux\/amd64 and linux\/arm64/)
  assert.deepEqual(moved, [])
})
