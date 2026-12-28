// The clean-up of the tests on a real Docker fails its test when something is left, and tries everything first. The engine
// is a script that refuses to remove a network, as Docker does while a container it does not know is still on it.
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { removeEngineLeftovers } from './helpers/engine-leftovers.ts'

function engine(t, script) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-engine-leftovers-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const bin = join(dir, 'engine')
  writeFileSync(bin, `#!/bin/sh\necho "$*" >> '${dir}/calls'\n${script}\n`, { mode: 0o755 })
  return { bin, calls: () => readFileSync(join(dir, 'calls'), 'utf8').split('\n') }
}
const made = { labels: ['com.docker.compose.project=p'], images: ['p-web:latest'] }

test('a network that cannot be removed fails the clean-up, which still removes the image', t => {
  const { bin, calls } = engine(
    t,
    `case "$1 $2" in
      'network ls') echo net1 ;;
      'network rm') echo 'network p_default has active endpoints' >&2; exit 1 ;;
      'image ls') [ -e "$0.gone" ] || echo img1 ;;
      'image rm') : > "$0.gone" ;;
    esac`,
  )
  assert.throws(
    () => removeEngineLeftovers(bin, made),
    error => {
      const text = JSON.stringify(error.actual)
      assert.match(text, /network rm net1: network p_default has active endpoints/)
      assert.match(text, /left behind: network with com\.docker\.compose\.project=p \(net1\)/)
      assert.doesNotMatch(text, /left behind: image/)
      return true
    },
  )
  assert.ok(calls().includes('image rm --force p-web:latest'))
})

test('an engine that does not answer fails the clean-up', t => {
  const { bin } = engine(t, "echo 'Cannot connect to the Docker daemon' >&2; exit 1")
  assert.throws(() => removeEngineLeftovers(bin, made), /Cannot connect to the Docker daemon/)
})

test('an engine with nothing left passes, and nothing is removed', t => {
  const { bin, calls } = engine(t, 'exit 0')
  removeEngineLeftovers(bin, made)
  assert.ok(!calls().some(call => / rm /.test(call)))
})
