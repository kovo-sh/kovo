/**
 * With an agent driving setup, `kovo setup --key-prompt` runs in the user's own terminal only to take the key: once it
 * is saved, setup stops with one plain line (or an ok envelope naming `kovo setup --json`) and never runs a later step there.
 * The terminal app menu is numbered from 1 over the choices available, maps answers by that list, and asks once more
 * on an answer that is not a listed number before returning the needs_human result.
 */
import assert from 'node:assert/strict'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { harness, waitingSignIn } from './helpers/cli-setup-harness.ts'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const { askApp } = await import(pathToFileURL(join(PKG_DIR, 'src/setup-app.mjs')).href)
const KEY = 'sk-or-v1-typed-at-the-hidden-prompt'
const typedKey = async () => ({ kind: 'key', key: KEY })

test('setup --key-prompt after an agent call saves the key, prints one plain line and runs no later step', async t => {
  const { cli, calls } = harness(t)
  const parked = await cli(['setup', '--json'], { setup: { browserSignIn: waitingSignIn } })
  assert.deepEqual([parked.envelope?.status, parked.code], ['needs_human', 0], parked.stderr)
  calls.length = 0
  const result = await cli(['setup', '--key-prompt'], {
    setup: {
      promptKey: typedKey,
      ask: async () => assert.fail('the app menu must not run in the user terminal'),
    },
  })
  assert.equal(result.code, 0, result.stderr)
  assert.ok(calls.includes('model_key_direct'))
  assert.ok(!calls.includes('app') && !calls.includes('lab_boot'))
  assert.ok(calls.indexOf('model_key_direct') === calls.length - 1, calls.join(','))
  assert.ok(!result.stderr.includes(KEY))
})

test('setup --json --key-prompt returns an ok envelope: model_key done, the agent runs kovo setup --json next', async t => {
  const { cli, calls } = harness(t)
  const result = await cli(['setup', '--json', '--key-prompt'], { setup: { promptKey: typedKey } })
  assert.equal(result.code, 0, result.stderr)
  assert.equal(result.envelope?.status, 'ok')
  assert.match(result.data.message, /OpenRouter key saved\. Go back to your coding agent/)
  assert.ok(result.data.done.includes('model_key'))
  assert.equal(result.data.next.step, 'app')
  assert.equal(result.envelope?.remediation[0].command, 'kovo setup --json')
  assert.ok(!calls.includes('app') && !calls.includes('lab_boot'))
  assert.ok(!JSON.stringify(result.envelope).includes(KEY))
})

test('setup --key-prompt after a skipped key saves it and stops before the remaining steps', async t => {
  const { cli, calls } = harness(t)
  const skipped = await cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal(skipped.code, 0, skipped.stderr)
  calls.length = 0
  const result = await cli(['setup', '--json', '--key-prompt'], { setup: { promptKey: typedKey } })
  assert.equal(result.code, 0, result.stderr)
  assert.equal(result.envelope?.status, 'ok')
  assert.ok(calls.includes('model_key_direct'))
  assert.ok(!calls.includes('lab_boot'))
})

/** A scripted `ask` that records each question and replays the answers. */
function script(answers: string[]) {
  const asked: string[] = []
  return { asked, ask: async (question: string) => (asked.push(question), answers.shift() ?? '') }
}
const current = { pick: { name: 'repo' } }

test('the app menu with a current repo numbers 1-4 and maps each answer', async () => {
  const expected = [
    { kind: 'current' },
    { kind: 'folder', path: 'given' },
    { kind: 'github', url: 'given' },
    { kind: 'running_url', url: 'given' },
  ]
  for (const [index, choice] of expected.entries()) {
    const io = script([String(index + 1), 'given'])
    assert.deepEqual(await askApp(io, current), choice)
    assert.match(
      io.asked[0],
      /Current repo: repo\.\n1\. This repo\n2\. Folder\n3\. GitHub repository\n4\. Running URL\n/,
    )
  }
})

test('the app menu without a current repo starts at 1 and maps each answer', async () => {
  const expected = [
    { kind: 'folder', path: 'given' },
    { kind: 'github', url: 'given' },
    { kind: 'running_url', url: 'given' },
  ]
  for (const [index, choice] of expected.entries()) {
    const io = script([String(index + 1), 'given'])
    assert.deepEqual(await askApp(io, undefined), choice)
    assert.match(io.asked[0], /\n1\. Folder\n2\. GitHub repository\n3\. Running URL\n> $/)
    assert.doesNotMatch(io.asked[0], /4\./)
  }
})

test('an answer that is not a listed number asks once more, then gives no choice', async () => {
  const retried = script(['4', ' 2 ', 'https://github.com/example/app-a'])
  assert.deepEqual(await askApp(retried, undefined), {
    kind: 'github',
    url: 'https://github.com/example/app-a',
  })
  assert.match(retried.asked[1], /Type a number from 1 to 3\./)
  for (const bad of [
    ['0', 'x'],
    ['', '1.5'],
    ['-1', '5'],
  ]) {
    const io = script([...bad])
    assert.equal(await askApp(io, current), undefined)
    assert.equal(io.asked.length, 2)
  }
})

test('setup in a terminal with two invalid app answers returns the existing needs_human result', async t => {
  const { cli } = harness(t)
  const io = script(['9', 'nope'])
  const result = await cli(['setup', '--skip-model-key'], {
    setup: { ask: io.ask, listCandidates: async () => [] },
  })
  assert.equal(result.code, 0, result.stderr)
  assert.match(
    result.stderr,
    /Which app should Kovo test\? Choose a folder, a GitHub repository or a public HTTPS address\./,
  )
  assert.equal(io.asked.length, 2)
})
