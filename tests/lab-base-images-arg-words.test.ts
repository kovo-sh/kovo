// `planBaseImages` reads a Dockerfile's ARG defaults and nested `${A:-${B}}` substitutions the way BuildKit does, and
// never pulls an image another lab service builds, whatever equivalent spelling the Dockerfile uses for it.
import assert from 'node:assert/strict'
import { test } from 'node:test'
// @ts-expect-error untyped zero-dependency CLI module
import { planBaseImages } from '../packages/cli/src/lab-base-images.mjs'

type Plan = { kind: 'planned'; refs: string[] } | { kind: 'refused'; reason: string }
const where = {
  root: '/repo',
  hostRoot: '/repo',
  secrets: [{ name: 'TOKEN', value: 'secret-reg.internal' }],
}
const plan = (services: Record<string, unknown>): Plan => planBaseImages({ services }, where)
const web = (dockerfile: string, args: Record<string, string> = {}) => ({
  web: { build: { dockerfile_inline: dockerfile, args } },
})

test('a quoted ARG default with spaces is one word: later ARGs on the line keep their own defaults', () => {
  const result = plan(web('ARG NOTE="two words" BASE=node:20\nFROM ${BASE}\n'))
  assert.deepEqual(result, {
    kind: 'planned',
    uses: { web: [{ key: 'node:20', ref: 'node:20' }] },
    refs: ['node:20'],
    registries: ['docker.io'],
  })
})

test('a nested ${A:-${B}} default resolves through the inner variable', () => {
  const result = plan(web('ARG B=node:22\nARG IMAGE=${A:-${B}}\nFROM ${IMAGE}\n'))
  assert.equal(result.kind, 'planned')
  if (result.kind === 'planned') assert.deepEqual(result.refs, ['node:22'])
})

test('a secret reaching a nested default is still refused', () => {
  const result = plan(
    web('ARG REG\nARG IMAGE=${A:-${REG}/app:1}\nFROM ${IMAGE}\n', { REG: 'secret-reg.internal' }),
  )
  assert.equal(result.kind, 'refused')
  if (result.kind === 'refused') assert.ok(!result.reason.includes('secret-reg.internal'))
})

test('an image another lab service builds is not pulled under any equivalent spelling', () => {
  for (const from of [
    'app',
    'app:latest',
    'docker.io/library/app',
    'index.docker.io/library/app:latest',
  ]) {
    const result = plan({
      app: { image: 'app', build: { dockerfile_inline: 'FROM node:20\n' } },
      web: { build: { dockerfile_inline: `FROM ${from}\n` } },
    })
    assert.equal(result.kind, 'planned', from)
    if (result.kind === 'planned') assert.deepEqual(result.refs, ['node:20'], from)
  }
})
