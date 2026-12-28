/**
 * The progress of an image build hides the lab file's values, except the ones that cannot be secrets: `NODE_ENV`'s fixed
 * values, true and false. A value of `.kovo/.env` stays hidden whatever it is. The boot runs against a stand-in engine.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { labModelValues, valueMask } from '../packages/cli/src/lab-build-progress.mjs'
import { bootWithBuild } from './helpers/lab-build-boot.mjs'

/** The progress line once the build printed `line`. */
async function shown(t, line, lab) {
  let label = ''
  await bootWithBuild(t, {
    ...lab,
    during: async ({ print, beatAt }) => {
      print('#7 [builder 2/9] RUN next build')
      print(`#7 12.33 ${line}`)
      label = await beatAt(30_000)
    },
  })
  return label
}

const LINE = 'Creating an optimized production build (telemetry: true)'
const VALUES = { NODE_ENV: 'production', NEXT_TELEMETRY_DISABLED: 'true' }

test('the values of NODE_ENV and true are shown, as env and as build args', async t => {
  assert.ok((await shown(t, LINE, { web: { environment: VALUES } })).includes(LINE))
})

test('the same words are hidden when they come from .kovo/.env', async t => {
  const lab = { web: { environment: VALUES }, dotenv: 'DB_PASSWORD="production"\nFLAG=true\n' }
  const label = await shown(t, LINE, lab)
  const hidden = 'Creating an optimized [hidden value] build (telemetry: [hidden value])'
  assert.ok(label.includes(`last output: ${hidden}`), label)
})

test('any other value is hidden, also an ordinary word and an unknown NODE_ENV', () => {
  const mask = (args, environment) =>
    valueMask(labModelValues({ services: { web: { build: { args }, environment } } }))
  assert.equal(
    mask({ NODE_ENV: 'development' }, { CI: false })('development false'),
    'development false',
  )
  assert.equal(mask({}, { NODE_ENV: 'hunt3r' })('hunt3r'), '[hidden value]')
  assert.equal(mask({}, { NODE_ENV: 'test', DB_PASSWORD: 'test' })('a test'), 'a [hidden value]')
  assert.equal(mask({}, { NODE_ENV: 'production' })('production'), 'production')
  assert.equal(
    mask({}, { DEBUG: 'True', PORT: 3000 })('True 3000'),
    '[hidden value] [hidden value]',
  )
})
