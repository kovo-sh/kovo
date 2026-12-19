import assert from 'node:assert/strict'
import { once } from 'node:events'
import { rmSync } from 'node:fs'
import { test } from 'node:test'
import { spawnDisposable } from './helpers/disposable.ts'
import { flakyMergeBatchSandbox } from './helpers/flaky-merge-batch-sandbox.ts'

for (const directory of ['repo', 'stateDir'] as const) {
  test(
    `detached sandbox dispatcher exits when ${directory} is removed`,
    { timeout: 5_000 },
    async t => {
      const s = flakyMergeBatchSandbox(t, { availGb: 32 })
      const { child } = spawnDisposable(
        t,
        process.execPath,
        ['scripts/kovo-dispatch.mjs', '--stream', 'test'],
        { cwd: s.repo, stdio: ['ignore', 'pipe', 'inherit'] },
      )
      const { stdout } = child
      assert.ok(stdout, 'stub stdout is piped')
      const exited = once(child, 'exit', { signal: t.signal })
      const [marker] = await Promise.race([
        once(stdout, 'data', { signal: t.signal }),
        exited.then(([code, signal]) =>
          assert.fail(`stub exited before startup: ${code ?? signal}`),
        ),
      ])
      assert.match(String(marker), /^\[kovo-dispatch\] start /)
      rmSync(s[directory], { recursive: true })
      assert.deepEqual(await exited, [0, null])
    },
  )
}
