// The server image of a commit is found by its full id. Two commits can share their first 7 characters, so the short image name
// alone must never decide which server an install runs. The installers' picker runs for real against a loopback GitHub and ghcr.io.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import test from 'node:test'
import { load } from 'js-yaml'
import { spawnAsync } from './helpers/spawn-async.ts'
import { imagesForTag, parseInstallMetadata, serverPin } from '../packages/cli/src/version.mjs'

const read = path => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8')
const PICKER = /<<'PICK_JS'\n([\s\S]*?\n)PICK_JS\n/.exec(read('install/install.sh'))?.[1]
const PICKER_WINDOWS = /\$pickJs = @'\n([\s\S]*?\n)'@\n/.exec(read('install/install.ps1'))?.[1]
const REVISION = 'org.opencontainers.image.revision'
const IMAGES = ['kovo', 'kovo-worker']

/** Three commits of main, newest first; the first two share their first 7 characters. */
const [NEW, TWIN, OLD] = [`cfb26ad${'1'.repeat(33)}`, `cfb26ad${'2'.repeat(33)}`, 'd'.repeat(40)]
const full = sha => `sha-${sha}`
const short = sha => `sha-${sha.slice(0, 7)}`

const digestOf = text => `sha256:${createHash('sha256').update(text).digest('hex')}`

/** A registry in which `tags` (`<image>:<tag>`) each hold one image per platform, with these revision labels. */
function registry(tags) {
  const manifests = new Map()
  const blobs = new Map()
  for (const [name, revisions] of Object.entries(tags)) {
    const [image, tag] = name.split(':')
    const put = (map, value) => {
      const text = JSON.stringify(value)
      map.set(`${image} ${digestOf(text)}`, text)
      return digestOf(text)
    }
    const platforms = revisions.map((revision, i) => {
      const Labels = revision === null ? {} : { [REVISION]: revision }
      const architecture = ['amd64', 'arm64'][i]
      const digest = put(manifests, {
        config: { digest: put(blobs, { architecture, config: { Labels } }) },
      })
      return { digest, platform: { os: 'linux', architecture } }
    })
    // What the build says about itself lies beside the images, under a platform that is none.
    const provenance = put(manifests, { config: { digest: put(blobs, { config: {} }) } })
    const about = { digest: provenance, platform: { os: 'unknown', architecture: 'unknown' } }
    manifests.set(`${image} ${tag}`, JSON.stringify({ manifests: [...platforms, about] }))
  }
  return { manifests, blobs }
}

/** Run the picker for `ref` against a registry with `tags`. */
async function pick(t, tags, ref = 'main') {
  const { manifests, blobs } = registry(tags)
  const refused = []
  // Blobs come from another host than the registry, which must not get the registry's token.
  const storage = createServer((req, res) => {
    if (req.headers.authorization !== undefined) refused.push(req.url)
    res.end(blobs.get(decodeURIComponent(req.url.slice(1))))
  })
  const server = createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1')
    const json = (status, text) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(req.method === 'HEAD' ? undefined : text)
    }
    if (url.pathname.endsWith('/commits')) {
      const log = [NEW, TWIN, OLD]
      const at = Math.max(0, log.indexOf(url.searchParams.get('sha')))
      const list = log
        .slice(at)
        .map((sha, i, all) => ({ sha, parents: all.slice(i + 1, i + 2).map(p => ({ sha: p })) }))
      return json(200, JSON.stringify(list))
    }
    if (url.pathname.includes('/git/ref/tags/')) return json(404, '{"message":"Not Found"}')
    if (url.pathname === '/ghcr/token') return json(200, '{"token":"anonymous"}')
    const [, image, kind, name] = /^\/ghcr\/v2\/kovo-sh\/([^/]+)\/(manifests|blobs)\/(.+)$/.exec(
      url.pathname,
    )
    if (req.headers.authorization !== 'Bearer anonymous') return json(401, '{}')
    const key = `${image} ${name}`
    if (kind === 'manifests')
      return manifests.has(key) ? json(200, manifests.get(key)) : json(404, '{}')
    const location = `http://127.0.0.1:${storage.address().port}/${encodeURIComponent(key)}`
    res.writeHead(307, { location })
    return res.end()
  })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-image-name-'))
  for (const s of [server, storage]) await new Promise(ok => s.listen(0, '127.0.0.1', () => ok()))
  t.after(() => {
    server.closeAllConnections()
    storage.closeAllConnections()
    server.close()
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const script = join(dir, 'pick-commit.mjs')
  writeFileSync(script, PICKER)
  const base = `http://127.0.0.1:${server.address().port}`
  const args = [script, 'pick', ref, 'kovo-sh/kovo', `${base}/github`, `${base}/ghcr`, '50']
  const env = { ...process.env, KOVO_INSTALL_TEST_SECOND_MS: '1' }
  const { status, stdout, stderr } = await spawnAsync(t, process.execPath, args, {
    cwd: dir,
    env,
    signal: t.signal,
  })
  assert.deepEqual(refused, [], 'the token stays with the registry')
  assert.equal(status, 0, stderr)
  const [commit, pinned, behind] = stdout.trim().split('\n')
  const picked = { ref, commit, server: JSON.parse(pinned) }
  // What the installer writes is what the CLI reads.
  const json = JSON.stringify(behind ? { ...picked, behind: JSON.parse(behind) } : picked)
  const { tag } = serverPin(parseInstallMetadata({ json, ref: null }))
  assert.equal(tag, picked.server.imageTag)
  return { ...picked, stderr }
}

/** Both images under `tag`, on both platforms with this label. */
const both = (tag, revision) =>
  Object.fromEntries(IMAGES.map(image => [`${image}:${tag}`, [revision, revision]]))

test('both installers hold the same picker', () => {
  assert.ok(PICKER)
  assert.equal(PICKER_WINDOWS, PICKER)
})

test('two commits with the same first 7 characters: the image of the older one is never taken for the newer', async t => {
  // The newest commit's own images are still being built.
  const got = await pick(t, { ...both(full(TWIN), TWIN), ...both(short(TWIN), TWIN) })
  assert.equal(got.commit, TWIN)
  assert.deepEqual(got.server, { kind: 'exact', imageTag: full(TWIN) })
  assert.match(got.stderr, /skipped 1 newer commit on main/)
})

test('once both of them are published, each is found by its full name', async t => {
  const got = await pick(t, {
    ...both(full(NEW), NEW),
    ...both(full(TWIN), TWIN),
    // Built last, so the short name is the older commit's.
    ...both(short(NEW), TWIN),
  })
  assert.equal(got.commit, NEW)
  assert.deepEqual(got.server, { kind: 'exact', imageTag: full(NEW) })
})

test('a commit published with only the short name is taken when the labels of its images name it', async t => {
  const got = await pick(t, both(short(NEW), NEW))
  assert.equal(got.commit, NEW)
  assert.deepEqual(got.server, { kind: 'exact', imageTag: short(NEW) })
})

const older = both(full(OLD), OLD)
for (const [what, tags] of Object.entries({
  'a label that names another commit': both(short(NEW), 'e'.repeat(40)),
  'no label': both(short(NEW), null),
  'the label of another commit on the scan worker alone': {
    ...both(short(NEW), NEW),
    [`kovo-worker:${short(NEW)}`]: [OLD, OLD],
  },
  'the label of another commit on one platform alone': {
    ...both(short(NEW), NEW),
    [`kovo:${short(NEW)}`]: [NEW, OLD],
  },
  'no image for any platform': { ...both(short(NEW), NEW), [`kovo:${short(NEW)}`]: [] },
}))
  test(`only the short name and ${what}: the install takes the next commit instead`, async t => {
    const got = await pick(t, { ...tags, ...older })
    assert.equal(got.commit, OLD)
    assert.deepEqual(got.server, { kind: 'exact', imageTag: full(OLD) })
  })

test('a branch whose own commit has no image pins the full name of the nearest one', async t => {
  const got = await pick(t, { ...both(full(TWIN), TWIN), ...both(short(TWIN), TWIN) }, 'my-branch')
  assert.equal(got.commit, NEW)
  assert.deepEqual(got.server, {
    kind: 'nearest_image',
    imageTag: full(TWIN),
    imageCommit: TWIN,
  })
})

test('the CLI runs the image of the full name, still reads a short one, and refuses the name of a twin', () => {
  const install = (commit, server) =>
    parseInstallMetadata({ json: JSON.stringify({ ref: 'main', commit, server }), ref: null })
  const exact = imageTag => install(NEW, { kind: 'exact', imageTag })
  const { tag } = serverPin(exact(full(NEW)))
  assert.deepEqual(imagesForTag(tag), {
    tag,
    kovoImage: `ghcr.io/kovo-sh/kovo:sha-${NEW}`,
    workerImage: `ghcr.io/kovo-sh/kovo-worker:sha-${NEW}`,
  })
  assert.equal(serverPin(exact(short(NEW))).tag, short(NEW))
  const near = { kind: 'nearest_image', imageCommit: OLD }
  assert.equal(serverPin(install(NEW, { ...near, imageTag: full(OLD) })).tag, full(OLD))

  for (const wrong of [full(TWIN), `${short(NEW)}1`, full(NEW).toUpperCase(), 'sha-'])
    assert.throws(() => exact(wrong), /install record .* is malformed/, wrong)
  assert.throws(() => install(NEW, { ...near, imageTag: full(NEW) }), /is malformed/)
})

test('the workflow builds every image of main under the full and the short name, and a release under neither', () => {
  const workflow = read('.github/workflows/docker-publish.yml')
  const lists = [...workflow.matchAll(/^ +tags: \|\n((?: +type=.*\n)+)/gm)].map(m =>
    m[1].trimEnd().split('\n'),
  )
  assert.equal(lists.length, 4, 'each image: what is built, and what is pushed')
  for (const list of lists) {
    const names = list.filter(line => line.includes('type=sha,'))
    assert.deepEqual(
      names.map(line => /type=sha,prefix=sha-,format=(\w+),enable=/.exec(line)?.[1]),
      ['long', 'short'],
    )
    for (const line of names)
      assert.match(line, /is_release != 'true' && github\.event_name == 'push' && github\.ref ==/)
  }
  // The server pulls the scan worker by the name built into it.
  assert.match(workflow, /worker_image="ghcr\.io\/\$\{owner\}\/kovo-worker:sha-\$\{git_sha\}"/)
})

const PUBLISH = load(read('.github/workflows/docker-publish.yml')).jobs['merge-manifests'].steps
const NAME_BY_COMMIT = PUBLISH.find(
  step => step.name === "Name the release's images by their commit",
)
const RELEASED = { 'kovo-worker': 'the released worker', kovo: 'the released server' }

/** A `docker buildx imagetools` whose registry is a folder: one file per image name or digest. */
const DOCKER = `#!/usr/bin/env node
const { copyFileSync, existsSync, readFileSync } = require('node:fs')
const { join } = require('node:path')
const args = process.argv.slice(2)
const ref = args.at(-1)
const file = name => join(process.env.REGISTRY_DIR, encodeURIComponent(name))
if (process.env.REGISTRY_ANSWER) { console.error(process.env.REGISTRY_ANSWER); process.exit(1) }
if (!existsSync(file(ref))) { console.error('ERROR: ' + ref + ': not found'); process.exit(1) }
if (args[2] === 'create') copyFileSync(file(ref), file(args[args.indexOf('--tag') + 1]))
else process.stdout.write(readFileSync(file(ref)))
`

/** Run the step of a release of NEW against a registry that holds the released images and `tags`. */
async function nameByCommit(t, { tags = {}, commit = NEW, answer = '' } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-release-name-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = name => join(dir, encodeURIComponent(name))
  const released = Object.entries(RELEASED).map(([image, text]) => [
    `ghcr.io/kovo-sh/${image}@${digestOf(text)}`,
    text,
  ])
  for (const [name, text] of [...released, ...Object.entries(tags)]) writeFileSync(file(name), text)
  writeFileSync(join(dir, 'docker'), DOCKER, { mode: 0o755 })
  const env = {
    PATH: `${dir}${delimiter}${process.env.PATH}`,
    REGISTRY_DIR: dir,
    REGISTRY_ANSWER: answer,
    COMMIT: commit,
    REPOS: 'ghcr.io/kovo-sh',
    WORKER_DIGEST: digestOf(RELEASED['kovo-worker']),
    KOVO_DIGEST: digestOf(RELEASED.kovo),
  }
  const ran = await spawnAsync(t, 'bash', ['-c', NAME_BY_COMMIT.run], { env, signal: t.signal })
  const held = image => {
    const name = file(`ghcr.io/kovo-sh/${image}:${full(NEW)}`)
    return existsSync(name) ? readFileSync(name, 'utf8') : null
  }
  return { ...ran, held: { 'kovo-worker': held('kovo-worker'), kovo: held('kovo') } }
}

test('a release names both images by its full commit, where the installers look for them', async t => {
  const { status, stderr, held } = await nameByCommit(t)
  assert.equal(status, 0, stderr)
  assert.deepEqual(held, RELEASED)
  // The step runs for a release only, once both images have their digests.
  assert.equal(NAME_BY_COMMIT.if, "steps.prep.outputs.is_release == 'true'")
  assert.equal(NAME_BY_COMMIT.env.COMMIT, '${{ inputs.ref }}')
  const at = id => PUBLISH.findIndex(step => step.id === id)
  assert.ok(PUBLISH.indexOf(NAME_BY_COMMIT) > Math.max(at('merge-worker'), at('merge-kovo')))
})

test('an image that main has published under that commit stays as it is', async t => {
  const tags = { [`ghcr.io/kovo-sh/kovo:${full(NEW)}`]: 'built on main' }
  const { status, stderr, held } = await nameByCommit(t, { tags })
  assert.equal(status, 0, stderr)
  assert.deepEqual(held, { ...RELEASED, kovo: 'built on main' })
})

test('a registry that does not answer whether the name is free stops the release step', async t => {
  const answer = 'ERROR: failed to do request: dial tcp: lookup ghcr.io: no such host'
  const { status, stderr, held } = await nameByCommit(t, { answer })
  assert.equal(status, 1)
  assert.match(stderr, /no such host/)
  assert.deepEqual(held, { 'kovo-worker': null, kovo: null })
})

test('a release of something other than a full commit gets no such name', async t => {
  const { status, stderr, held } = await nameByCommit(t, { commit: NEW.slice(0, 7) })
  assert.equal(status, 1)
  assert.match(stderr, /ref is not a full commit/)
  assert.deepEqual(held, { 'kovo-worker': null, kovo: null })
})
