// A secret build arg must not reach a base image reference through another ARG's default: `planBaseImages` refuses
// it exactly as it refuses a direct `FROM ${SECRET}`, and never echoes the secret value.
import assert from 'node:assert/strict'
import { test } from 'node:test'
// @ts-expect-error untyped zero-dependency CLI module
import { planBaseImages } from '../packages/cli/src/lab-base-images.mjs'

const SECRET = 'private-registry.example.internal'
const where = {
  root: '/repo',
  hostRoot: '/repo',
  secrets: [{ name: 'PRIVATE_REG', value: SECRET }],
}

type Plan = { kind: 'planned'; refs: string[] } | { kind: 'refused'; reason: string }

const plan = (dockerfile: string, args: Record<string, string> = {}): Plan =>
  planBaseImages({ services: { web: { build: { dockerfile_inline: dockerfile, args } } } }, where)

const assertRefused = (result: Plan, argName: string) => {
  assert.equal(result.kind, 'refused')
  if (result.kind !== 'refused') return
  assert.match(
    result.reason,
    new RegExp(`build arg ${argName}, whose value comes from \\.kovo/\\.env`),
  )
  assert.ok(!result.reason.includes(SECRET), 'the secret value never appears in the refusal')
}

test('direct secret build arg in FROM is refused (baseline)', () => {
  assertRefused(plan('ARG REG\nFROM ${REG}/app:1\n', { REG: SECRET }), 'REG')
})

test('single-hop: ARG IMAGE=${REG}/app:1 then FROM ${IMAGE} is refused', () => {
  assertRefused(plan('ARG REG\nARG IMAGE=${REG}/app:1\nFROM ${IMAGE}\n', { REG: SECRET }), 'REG')
})

test('single-hop with $VAR, ${VAR:-x} and ${VAR:+x} forms is refused', () => {
  for (const def of ['$REG/app:1', '${REG:-docker.io}/app:1', '${REG:+$REG}/app:1']) {
    assertRefused(plan(`ARG REG\nARG IMAGE=${def}\nFROM \${IMAGE}\n`, { REG: SECRET }), 'REG')
  }
})

test('multi-hop: A -> B -> C -> FROM ${C} is refused', () => {
  const text = 'ARG A\nARG B=${A}/team\nARG C="${B}/app:1"\nFROM ${C}\n'
  assertRefused(plan(text, { A: SECRET }), 'A')
})

test('global ARG default inherited by a stage ARG and used by COPY --from is refused', () => {
  const text =
    'ARG REG\nARG IMAGE=${REG}/tools:1\nFROM node:20 AS build\nARG IMAGE\nCOPY --from=${IMAGE} /x /x\n'
  assertRefused(plan(text, { REG: SECRET }), 'REG')
})

test('non-secret ARG default chain still plans cleanly', () => {
  const result = plan('ARG BASE=node:20\nARG IMAGE=${BASE}-alpine\nFROM ${IMAGE}\n')
  assert.equal(result.kind, 'planned')
  if (result.kind !== 'planned') return
  assert.deepEqual(result.refs, ['node:20-alpine'])
})

test('re-declared ARG with a literal non-secret value plans cleanly', () => {
  const text = 'ARG REG\nARG IMAGE=${REG}/app:1\nARG IMAGE=node:20\nFROM ${IMAGE}\n'
  const result = plan(text, { REG: SECRET })
  assert.equal(result.kind, 'planned')
  if (result.kind !== 'planned') return
  assert.deepEqual(result.refs, ['node:20'])
})

test('a non-secret compose build arg overriding the derived ARG plans cleanly', () => {
  const result = plan('ARG REG\nARG IMAGE=${REG}/app:1\nFROM ${IMAGE}\n', {
    REG: SECRET,
    IMAGE: 'node:22',
  })
  assert.equal(result.kind, 'planned')
  if (result.kind !== 'planned') return
  assert.deepEqual(result.refs, ['node:22'])
})
