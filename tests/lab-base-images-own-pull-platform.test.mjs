// A base image Kovo itself pulled for another platform is pulled again for the one a FROM line needs; an image the user
// already had is refused and stays. The Docker is an in-memory fake that keeps its images between two boots.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { planBaseImages, stageBaseImages } from '../packages/cli/src/lab-base-images.mjs'
import { FILES_HERE } from '../packages/cli/src/lab-client-files.mjs'
import { labEngine } from '../packages/cli/src/lab-engine.mjs'
import { pulledImages } from '../packages/cli/src/stack.mjs'
import { createContext } from '../packages/cli/src/util.mjs'

const ARM = 'linux/arm64'
const AMD = 'linux/amd64'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const no = stderr => ({ code: 1, stdout: '', stderr })
const sha = text => `sha256:${createHash('sha256').update(text).digest('hex')}`
const temp = t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-own-pull-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/**
 * An arm64 computer: one Docker and one Kovo home, booted as often as a test likes. `has`: the platform of the busybox
 * the user has; `runs`: the platforms the engine's builder lists; `only`: the one platform the registry has;
 * `savesPlatform`: whether `docker save` knows `--platform` (Docker 28 and later).
 */
function computer(t, { has, runs = [ARM], only, savesPlatform = true } = {}) {
  const home = temp(t)
  // `id`: what the engine calls the image; `null` stands for the registry's image for that platform.
  const state = { image: has ?? null, id: null, offline: false }
  let calls = []
  const runner = async (_command, args) => {
    calls.push(args)
    const at = args.indexOf('--platform')
    const asked = at === -1 ? null : args[at + 1]
    if (args[0] === 'image') {
      if (state.image === null) return no('Error response from daemon: No such image: busybox')
      const [Os, Architecture] = state.image.split('/')
      return ok(JSON.stringify({ Id: state.id ?? sha(state.image), Os, Architecture }))
    }
    if (args[0] === 'version') return ok(`${ARM}\n`)
    if (args[0] === 'context') return ok('default\n')
    if (args[0] === 'buildx') return ok(`Name: default\nPlatforms: ${runs.join(', ')}\n`)
    if (args[0] === 'pull') {
      if (state.offline) return no('dial tcp: no route to host')
      state.image = only ?? asked ?? ARM
      state.id = null
      return ok()
    }
    if (args[0] === 'save') {
      if (asked !== null && !savesPlatform) return no('unknown flag: --platform')
      if (asked !== null && asked !== state.image) return no('no suitable export target found')
      const dir = temp(t)
      const index = { manifests: [{ digest: sha(state.image) }] }
      writeFileSync(join(dir, 'index.json'), JSON.stringify(index))
      const archive = args[args.indexOf('-o') + 1]
      execFileSync('tar', ['--format=ustar', '-cf', archive, '-C', dir, 'index.json'])
      return ok()
    }
    return assert.fail(`unexpected docker ${args.join(' ')}`)
  }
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
  const boot = async dockerfiles => {
    calls = []
    const services = Object.fromEntries(
      Object.entries(dockerfiles).map(([name, text]) => [
        name,
        { build: { dockerfile_inline: text } },
      ]),
    )
    const where = { root: '/repo', hostRoot: '/repo', secrets: [] }
    const plan = planBaseImages({ services }, where)
    assert.equal(plan.kind, 'planned', JSON.stringify(plan))
    const staging = { home, project: 'lab', plan, files: FILES_HERE }
    const result = await stageBaseImages(labEngine(ctx, home), staging)
    /** Which platform's image each service builds on. */
    const builtOn = {}
    if (result.kind === 'staged')
      for (const [name, { build }] of Object.entries(JSON.parse(result.override).services)) {
        const digest = Object.values(build.additional_contexts)[0].split('@')[1]
        builtOn[name] = [ARM, AMD].find(platform => sha(platform) === digest)
      }
    const pulls = calls.filter(c => c[0] === 'pull').map(c => c.join(' '))
    const saves = calls.filter(c => c[0] === 'save').length
    return { result, builtOn, pulls, saves }
  }
  return { home, state, boot }
}

const PLAIN = 'FROM busybox\n'
const FOR_AMD = `FROM --platform=${AMD} busybox\n`

test('two services using one tag with and without --platform boot again and again, each on its own platform', async t => {
  for (const savesPlatform of [true, false])
    for (const runs of [[ARM], [ARM, AMD]])
      for (const files of [
        { api: PLAIN, web: FOR_AMD },
        { api: FOR_AMD, web: PLAIN },
        { api: PLAIN, web: `FROM --platform=${AMD} busybox:latest\n` },
      ]) {
        const { home, boot } = computer(t, { runs, savesPlatform })
        const expected = files.api === PLAIN ? { api: ARM, web: AMD } : { api: AMD, web: ARM }
        for (let n = 1; n <= 3; n++) {
          const { result, builtOn } = await boot(files)
          assert.equal(result.kind, 'staged', `boot ${n}: ${JSON.stringify(result)}`)
          assert.deepEqual(builtOn, expected, `boot ${n}`)
        }
        const refs = pulledImages(home)
        assert.equal(new Set(refs).size, refs.length)
        assert.ok(refs.includes('busybox'), 'uninstall still finds it')
      }
})

test('--platform added after a first boot pulls that platform', async t => {
  const { home, boot } = computer(t)
  assert.deepEqual((await boot({ web: PLAIN })).builtOn, { web: ARM })
  const { result, builtOn, pulls } = await boot({ web: FOR_AMD })
  assert.equal(result.kind, 'staged', JSON.stringify(result))
  assert.deepEqual(builtOn, { web: AMD })
  assert.deepEqual(pulls, [`pull --platform ${AMD} busybox`])
  assert.deepEqual((await boot({ web: FOR_AMD })).pulls, [], 'it fits now')
  assert.deepEqual(pulledImages(home), ['busybox'])
})

test('--platform removed after a first boot: a plain FROM gets an image for this engine', async t => {
  const { home, boot } = computer(t)
  assert.deepEqual((await boot({ web: FOR_AMD })).builtOn, { web: AMD })
  const { result, builtOn, pulls } = await boot({ web: PLAIN })
  assert.equal(result.kind, 'staged', JSON.stringify(result))
  assert.deepEqual(builtOn, { web: ARM })
  assert.deepEqual(pulls, ['pull busybox'])
  const again = await boot({ web: PLAIN })
  assert.deepEqual([again.pulls, again.saves], [[], 1], 'a fitting image is only exported')
  assert.deepEqual(pulledImages(home), ['busybox'])
})

test("the twin: the user's own image for another platform is refused, with or without --platform, and stays", async t => {
  for (const [has, text, why] of [
    [AMD, PLAIN, /is for linux\/amd64, but this Docker runs linux\/arm64 and cannot run it/],
    [ARM, FOR_AMD, /is for linux\/arm64, but the Dockerfile asks for linux\/amd64/],
  ]) {
    const { home, state, boot } = computer(t, { has })
    const { result, pulls } = await boot({ web: text })
    assert.equal(result.kind, 'failed')
    assert.equal(result.fixBy, 'this_computer')
    assert.match(result.reason, why)
    assert.match(result.reason, /Kovo does not replace an image you already have/)
    assert.deepEqual(pulls, [])
    assert.equal(state.image, has)
    assert.deepEqual(pulledImages(home), [])
  }
})

test('without the registry, a needed pull fails the boot and says which image it could not get', async t => {
  for (const [first, then, runs] of [
    [{ web: FOR_AMD }, { web: PLAIN }, [ARM]],
    [{ web: PLAIN }, { web: FOR_AMD }, [ARM]],
    // The engine emulates amd64, but that image is here for web, not for api.
    [{ api: PLAIN, web: FOR_AMD }, { api: PLAIN, web: FOR_AMD }, [ARM, AMD]],
  ]) {
    const { state, boot } = computer(t, { runs })
    assert.equal((await boot(first)).result.kind, 'staged')
    state.offline = true
    const { result } = await boot(then)
    assert.equal(result.kind, 'failed')
    assert.match(result.reason, /could not pull the base image busybox.*no route to host/)
  }
})

test('an image the registry has only for a platform this engine emulates still boots without the registry', async t => {
  const { state, boot } = computer(t, { runs: [ARM, AMD], only: AMD })
  assert.deepEqual((await boot({ web: PLAIN })).builtOn, { web: AMD })
  state.offline = true
  const { result, builtOn } = await boot({ web: PLAIN })
  assert.equal(result.kind, 'staged', JSON.stringify(result))
  assert.deepEqual(builtOn, { web: AMD })
})

test('a listed name without an image id does not show that Kovo pulled the image: it is never replaced', async t => {
  // An older Kovo also listed images that Docker already had.
  for (const [has, text, kind] of [
    [AMD, PLAIN, 'staged'],
    [ARM, FOR_AMD, 'failed'],
  ]) {
    const { home, state, boot } = computer(t, { has })
    state.id = sha('built by the user')
    writeFileSync(join(home, 'pulled-images'), 'busybox\n')
    const { result, pulls } = await boot({ web: text })
    assert.equal(result.kind, kind, JSON.stringify(result))
    if (kind === 'failed') assert.match(result.reason, /Kovo does not replace an image you already/)
    assert.deepEqual(pulls, [])
    assert.deepEqual([state.image, state.id], [has, sha('built by the user')])
  }
})

test('a name Kovo pulled once and the user gave to another image since: refused, and the image stays', async t => {
  // `null`: the same id for another platform, as Docker's containerd store has it for one tag.
  for (const own of [sha('built by the user'), null])
    for (const [first, has, then] of [
      [PLAIN, AMD, PLAIN],
      [FOR_AMD, ARM, FOR_AMD],
    ]) {
      const { home, state, boot } = computer(t)
      assert.equal((await boot({ web: first })).result.kind, 'staged')
      const id = own ?? readFileSync(join(home, 'pulled-image-ids'), 'utf8').split(' ')[1]
      Object.assign(state, { image: has, id })
      const { result, pulls } = await boot({ web: then })
      assert.equal(result.kind, 'failed', JSON.stringify(result))
      assert.equal(result.fixBy, 'this_computer')
      assert.match(result.reason, /Kovo does not replace an image you already have/)
      assert.deepEqual(pulls, [])
      assert.deepEqual([state.image, state.id], [has, id])
    }
})

test("a failed pull keeps no id, so the user's later image is not taken for Kovo's", async t => {
  const { home, state, boot } = computer(t)
  state.offline = true
  assert.equal((await boot({ web: PLAIN })).result.kind, 'failed')
  assert.equal(existsSync(join(home, 'pulled-image-ids')), false)
})
