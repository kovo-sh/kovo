// A `.kovo/.env` value interpolated into a longer compose `build.args` value, or into an `additional_contexts`
// `docker-image://` reference, must not reach the planned pulls or the boot output's registries: `planBaseImages`
// refuses both, never echoes the secret, and still plans the non-secret clean twins.
import assert from 'node:assert/strict'
import { test } from 'node:test'
// @ts-expect-error untyped zero-dependency CLI module
import { planBaseImages } from '../packages/cli/src/lab-base-images.mjs'

const TOKEN = 's3cr3t-tok-9f2c7a'
const HOST = 'private-registry.example.internal'
const where = {
  root: '/repo',
  hostRoot: '/repo',
  secrets: [
    { name: 'REG_TOKEN', value: TOKEN },
    { name: 'SECRET_HOST', value: HOST },
    { name: 'EMPTY', value: '' },
  ],
}

type Plan =
  | {
      kind: 'planned'
      refs: string[]
      registries: string[]
      uses: Record<string, { key: string; ref: string }[]>
    }
  | { kind: 'refused'; reason: string }

const plan = (build: Record<string, unknown>): Plan =>
  planBaseImages({ services: { web: { build } } }, where)

const assertRefused = (result: Plan, pattern: RegExp) => {
  assert.equal(result.kind, 'refused')
  if (result.kind !== 'refused') return
  assert.match(result.reason, pattern)
  assert.ok(
    !result.reason.includes(TOKEN) && !result.reason.includes(HOST),
    'the secret value never appears',
  )
  assert.ok(!JSON.stringify(result).includes(TOKEN) && !JSON.stringify(result).includes(HOST))
}

test('a secret interpolated into a longer build arg used in FROM is refused', () => {
  assertRefused(
    plan({ dockerfile_inline: 'ARG REG\nFROM ${REG}/app:1\n', args: { REG: `${HOST}:5000/org` } }),
    /build arg REG, whose value comes from \.kovo\/\.env/,
  )
  assertRefused(
    plan({ dockerfile_inline: 'ARG IMG\nFROM ${IMG}\n', args: { IMG: `${HOST}/app:1` } }),
    /build arg IMG, whose value comes from \.kovo\/\.env/,
  )
})

test('a substring secret build arg reaching FROM through an ARG default is refused', () => {
  assertRefused(
    plan({
      dockerfile_inline: 'ARG REG\nARG IMAGE=${REG}/app:1\nFROM ${IMAGE}\n',
      args: { REG: `mirror-${TOKEN}.example` },
    }),
    /build arg REG, whose value comes from \.kovo\/\.env/,
  )
})

test('a secret inside an additional_contexts docker-image:// reference is refused', () => {
  assertRefused(
    plan({
      dockerfile_inline: 'FROM base\n',
      additional_contexts: { base: `docker-image://${HOST}/team/base:1` },
    }),
    /additional_contexts.*SECRET_HOST from \.kovo\/\.env/,
  )
  assertRefused(
    plan({
      dockerfile_inline: 'FROM node:20\n',
      additional_contexts: { tools: `docker-image://${HOST}/tools:1` },
    }),
    /SECRET_HOST from \.kovo\/\.env/,
  )
})

test('non-secret build arg substrings plan cleanly', () => {
  const result = plan({
    dockerfile_inline: 'ARG REG\nFROM ${REG}/app:1\n',
    args: { REG: 'registry.example.com:5000/org' },
  })
  assert.equal(result.kind, 'planned')
  if (result.kind !== 'planned') return
  assert.deepEqual(result.refs, ['registry.example.com:5000/org/app:1'])
  assert.deepEqual(result.registries, ['registry.example.com:5000'])
})

test('an unused secret build arg beside a non-secret override still plans cleanly', () => {
  const result = plan({
    dockerfile_inline: 'ARG REG\nARG IMAGE=${REG}/app:1\nFROM ${IMAGE}\n',
    args: { REG: `${HOST}/org`, IMAGE: 'node:22' },
  })
  assert.equal(result.kind, 'planned')
  if (result.kind !== 'planned') return
  assert.deepEqual(result.refs, ['node:22'])
})

test('a non-secret additional_contexts docker-image:// reference plans cleanly', () => {
  const result = plan({
    dockerfile_inline: 'FROM base\n',
    additional_contexts: {
      base: 'docker-image://registry.example.com/team/base:1',
      src: '/repo/src',
    },
  })
  assert.equal(result.kind, 'planned')
  if (result.kind !== 'planned') return
  assert.deepEqual(result.refs, ['registry.example.com/team/base:1'])
  assert.deepEqual(result.registries, ['registry.example.com'])
  assert.deepEqual(result.uses.web, [{ key: 'base', ref: 'registry.example.com/team/base:1' }])
})
