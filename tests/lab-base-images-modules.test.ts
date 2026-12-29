/**
 * `lab-base-images.mjs` plans and stages the base images of a lab, and two siblings hold what it reads: `lab-image-ref.mjs` an
 * image reference, `lab-dockerfile-images.mjs` the images a Dockerfile's build uses. Each part runs here on its own (text only:
 * no Docker, no network), and neither imports the entry point back.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import test from 'node:test'

const base: any = await import('../packages/cli/src/lab-base-images.mjs' as string)
const dockerfile: any = await import('../packages/cli/src/lab-dockerfile-images.mjs' as string)
const ref: any = await import('../packages/cli/src/lab-image-ref.mjs' as string)
const SRC = resolve(import.meta.dirname, '../packages/cli/src')
const DIGEST = `sha256:${'d'.repeat(64)}`
const ARM = { build: 'linux/arm64', target: 'linux/arm64/v8' }

/** What a build of a Dockerfile uses, given as its lines. */
const read = (lines: string[], { args = {}, target = null, platforms = null }: any = {}) =>
  dockerfile.dockerfileBaseImages(lines.join('\n'), args, { target, platforms })
const refs = (lines: string[], build?: object) => {
  const found = read(lines, build)
  assert.equal(found.kind, 'images', found.reason)
  return found.images.map((image: any) => image.ref)
}

test('the entry point hands out the very functions of its parts, and no part imports it back', () => {
  assert.equal(base.imageKey, ref.imageKey)
  assert.equal(base.registryRef, ref.registryRef)
  for (const part of ['lab-image-ref', 'lab-dockerfile-images'])
    assert.doesNotMatch(
      readFileSync(join(SRC, `${part}.mjs`), 'utf8'),
      /'\.\/lab-base-images\.mjs'/,
      part,
    )
})

test('every spelling of an image has one key, and its registry', () => {
  const parsed = (text: string) => ref.parseImageRef(text)
  for (const name of ['app', 'app:latest', 'docker.io/library/app', 'index.docker.io/app:latest'])
    assert.deepEqual(parsed(name), { registry: ref.DOCKER_HUB, key: 'app' }, name)
  assert.deepEqual(parsed('localhost:5000/a/b:1'), {
    registry: 'localhost:5000',
    key: 'localhost:5000/a/b:1',
  })
  assert.deepEqual(parsed(`ghcr.io/a/b:latest@${DIGEST}`), {
    registry: 'ghcr.io',
    key: `ghcr.io/a/b:latest@${DIGEST}`,
  })
  for (const bad of ['', 'App', 'a//b', 'app:', 'app:-x', 'app@sha256:12', '-x.io/app'])
    assert.equal(parsed(bad), null, bad)
  assert.equal(ref.imageKey('Not An Image'), 'Not An Image')
})

test('a registry is asked by its own host, and never about a digest', () => {
  assert.equal(ref.registryRef('app'), 'registry-1.docker.io/library/app:latest')
  assert.equal(ref.registryRef('team/app:2'), 'registry-1.docker.io/team/app:2')
  assert.equal(ref.registryRef('localhost:5000/app'), 'localhost:5000/app:latest')
  assert.equal(ref.registryRef(`app@${DIGEST}`), null)
  assert.equal(ref.registryRef('Not An Image'), null)
})

test('a Dockerfile uses the images of FROM, COPY and RUN, and no stage, scratch, comment or heredoc text', () => {
  const lines = [
    ...[
      '# escape=`',
      '# FROM commented',
      'FROM node:22 AS build',
      'COPY --from=tools:1 /a `',
      '  /b',
    ],
    ...['RUN --mount=type=bind,from=cache:2,target=/c <<EOF', 'FROM heredoc', 'EOF'],
    ...['FROM scratch', 'COPY --from=build /a /a', 'COPY --from=0 /b /b'],
  ]
  assert.deepEqual(refs(lines), ['node:22', 'tools:1', 'cache:2'])
  assert.deepEqual(
    read(lines).images.map((image: any) => image.line),
    [3, 4, 6],
  )
})

test('only the stages the build runs count', () => {
  const lines = ['FROM a:1 AS one', 'FROM b:1 AS two', 'FROM $UNSET AS broken', 'FROM one']
  assert.deepEqual(refs(lines), ['a:1'])
  assert.deepEqual(refs(lines, { target: 'TWO' }), ['b:1'])
  assert.deepEqual(refs(lines, { target: '1' }), ['b:1'])
  assert.deepEqual(refs(lines, { target: 'none' }), [])
  const broken = read(lines, { target: 'broken' })
  assert.equal(broken.kind, 'unresolved')
  assert.equal(broken.line, 3)
  assert.match(broken.reason, /^the image reference \$UNSET uses UNSET, which has no value/)
})

test('a variable takes the build arg, else its default, and says where its value came from', () => {
  const lines = ['ARG REG=ghcr.io', 'ARG IMAGE="${REG}/app"', 'FROM ${IMAGE}:${TAG:-1}${REG:+-x}']
  assert.deepEqual(refs(lines), ['ghcr.io/app:1-x'])
  assert.deepEqual(refs(lines, { args: { REG: 'quay.io' } }), ['quay.io/app:1-x'])
  const [image] = read(lines, { args: { REG: 'quay.io' } }).images
  assert.equal(image.args[0].from, 'dockerfile')
  assert.deepEqual(image.args[0].via, [
    { name: 'REG', from: 'build_args', value: 'quay.io', via: [] },
  ])
})

test('the platform variables have the values the builder gives them, once Kovo knows the platform', () => {
  const lines = ['FROM --platform=$BUILDPLATFORM app-$TARGETARCH:1$TARGETVARIANT']
  assert.deepEqual(refs(lines, { platforms: ARM }), ['app-arm64:1'])
  assert.deepEqual(refs(lines, { platforms: { build: 'linux/amd64', target: 'linux/armhf' } }), [
    'app-arm:1v7',
  ])
  const unknown = read(lines)
  assert.equal(unknown.kind, 'unresolved')
  assert.equal(unknown.asksPlatform, true)
})

test('a literal platform is kept, and one that reads like an option is refused', () => {
  assert.equal(read(['FROM --platform=linux/amd64 app']).images[0].platform, 'linux/amd64')
  assert.equal('platform' in read(['FROM --platform=$BUILDPLATFORM app']).images[0], false)
  assert.match(read(['FROM --platform=--all app']).reason, /^the platform --all is not an os\/arch/)
})
