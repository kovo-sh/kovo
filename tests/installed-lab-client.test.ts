/**
 * What waits for the server of `helpers/installed-lab-client.ts` ends when the server can no longer bring it: a proof that is
 * over without a copy, and a server that is gone. A small program stands in for `docker` and says what the real server would.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { setImmediate as turn } from 'node:timers/promises'
import { startDriver } from './helpers/installed-lab-client.ts'
import type { Server } from './helpers/installed-lab-client.ts'
import { holdEnv } from './helpers/env-hold.ts'

/** A server that says `lines` to `prove`, answers `ready`, and is gone after `end`. */
function server(t: TestContext, lines: readonly object[]): Server {
  const folder = mkdtempSync(join(tmpdir(), 'installed-lab-client-'))
  t.after(() => rmSync(folder, { recursive: true, force: true }))
  const says = lines.map(line => `echo '${JSON.stringify(line)}'`).join('; ')
  const program = `#!/bin/sh
while read -r word; do
  case "$word" in
    prove) ${says} ;;
    ready) echo '{"answer":{"kind":"forkable"}}' ;;
    end) echo '{"answer":{"engine":[]}}'; exit 0 ;;
  esac
done
`
  writeFileSync(join(folder, 'docker'), program)
  chmodSync(join(folder, 'docker'), 0o755)
  const env = holdEnv({ PATH: `${folder}:${process.env.PATH ?? ''}` })
  try {
    return startDriver(t, [])
  } finally {
    env[Symbol.dispose]()
  }
}

/** What became of `wait` by now: one that hangs fails here, and not when the file runs out of its time. */
async function settledNow(wait: Promise<unknown>): Promise<string> {
  const now = wait.then(
    value => `came: ${String(value)}`,
    (err: Error) => err.message,
  )
  const waits = turn('still waiting')
  return Promise.race([now, waits])
}

test('the next copy is the first one of the proof', async t => {
  const kovo = server(t, [{ forked: 'one' }, { forked: 'two' }, { answer: { confirmed: true } }])
  await kovo.ready()
  const copy = kovo.nextCopy()
  assert.deepEqual(await kovo.prove(), { confirmed: true })
  assert.equal(await settledNow(copy), 'came: one')
})

test('a proof that is over without a copy ends the wait for one, and says why there was none', async t => {
  const kovo = server(t, [{ answer: { refusals: ['Too little memory.'] } }])
  const copy = kovo.nextCopy()
  await kovo.prove()
  assert.equal(
    await settledNow(copy),
    'the server is done and made no copy: {"refusals":["Too little memory."]}',
  )
})

test('a server that is gone ends every wait, also one that begins afterwards', async t => {
  const kovo = server(t, [])
  assert.deepEqual(await kovo.end(), [])
  await assert.rejects(kovo.nextCopy(), { message: 'the server ended by itself' })
  assert.equal(await settledNow(kovo.nextCopy()), 'the server ended by itself')
  assert.equal(await settledNow(kovo.prove()), 'the server ended by itself')
})
