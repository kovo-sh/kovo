/**
 * Post-land `remoteVerifyCmd` exit contract (scripts/post-land-orchestrator.mts header, step 1): the operator's verify
 * command's framed `$?` is the verdict — rc 0 passes, any other plain rc fails (a recorded `failed` + one alert);
 * only 75 / 124 / 126 / 127 / > 128 name no verdict. A typecheck-style command exiting 2 on a broken landing must be
 * a `fail`, never a transport `error` that records nothing, alerts nobody, and re-runs every tick.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import type { ChildResult, VerifierPool } from '../scripts/lib/post-land-pool-verifier.mts'
import { poolVerifierOn } from '../scripts/lib/post-land-pool-verifier.mts'

const MARKER = 'KOVO_POST_LAND_VERIFY_RESULT'

/** A loopback pool: pick places `node-a` (no lease), remote-exec exits 0 printing the framed `rc`. */
function poolExiting(remoteRc: number): VerifierPool {
  const ok = (stdout: string): ChildResult => ({
    exit: { kind: 'exited', code: 0 },
    stdout,
    stderr: '',
  })
  return {
    scheduler: async args => {
      if (args[0] === 'pick')
        return ok(`${JSON.stringify({ action: 'place', node: 'node-a', host: 'node-a' })}\n`)
      assert.ok(!args.includes('--cmd'), 'the command never rides an argv string (MAX_ARG_STRLEN)')
      const cmd = readFileSync(args[args.indexOf('--cmd-file') + 1] ?? '', 'utf8')
      const nonce = cmd.split(`${MARKER} `)[1]?.split(' ')[0] ?? ''
      assert.match(nonce, /^[0-9a-f]{16}$/)
      return ok(`${MARKER} ${nonce} rc=${remoteRc}\n${JSON.stringify({ ok: true })}\n`)
    },
    schedulerSync: () => ({ stdout: '' }),
    env: {},
    now: () => 0,
    sleep: async () => {},
  }
}

const verify = (rc: number) =>
  poolVerifierOn('/nonexistent-repo', poolExiting(rc))('npx tsc --noEmit', 'trig-a', 'a'.repeat(40))

test('remoteVerifyCmd rc 0 passes (positive control)', async () => {
  assert.deepEqual(await verify(0), { kind: 'pass', node: 'node-a' })
})

test('remoteVerifyCmd rc 1 fails (control)', async () => {
  assert.deepEqual(await verify(1), { kind: 'fail', node: 'node-a', rc: 1 })
})

test('remoteVerifyCmd plain rc 2 (typecheck errors) is a recorded fail, not a transport error', async () => {
  assert.deepEqual(await verify(2), { kind: 'fail', node: 'node-a', rc: 2 })
})

test('remoteVerifyCmd rc 75 (infra fault) stays a no-verdict transport error (control)', async () => {
  const r = await verify(75)
  assert.equal(r.kind, 'error')
})
