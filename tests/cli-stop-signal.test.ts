/**
 * What a signal does to `kovo scan` beside the stop itself (`scan-stop-signal-cli.test.ts`): a second one ends the process at
 * once, and the exit code says `interrupted`, so no caller scores the findings of half a scan. Real exit hooks in a real
 * process; the real end of a scan over a real store, read by the real gauntlet reader.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { finishCliScan } from '../scripts/lib/cli-scan-finish.ts'
import { readLiveSummary } from '../scripts/lib/flash-gauntlet/runner.mts'
import { advisoryRun, SEARCH } from './helpers/advisory-run.ts'
import { filesIn, scanOf, settle } from './helpers/hung-browser-scan.ts'
import { startForTest } from './helpers/spawn-async.ts'

const from = (path: string) => JSON.stringify(new URL(path, import.meta.url).href)
const PROGRAM = `
  import { registerExitReaper } from ${from('../src/server/runtime/sandbox/sandbox-exit-hooks.ts')}
  import { onCliStopSignal } from ${from('../scripts/lib/cli-stop-signal.ts')}
  const { received } = onCliStopSignal(signal => console.log('stop ' + signal + ' ' + received()))
  registerExitReaper({ reapSyncAll: () => console.log('reaped') })
  setInterval(() => {}, 1000)
  console.log('ready')`

describe(
  'the first signal stops the scan, the second ends the process',
  { concurrency: true },
  () => {
    for (const [first, second] of [
      ['SIGTERM', 'SIGTERM'],
      ['SIGINT', 'SIGINT'],
      ['SIGHUP', 'SIGTERM'],
    ] as const)
      test(`${first}, then ${second}`, async t => {
        const args = ['--input-type=module-typescript', '-e', PROGRAM]
        const { child, output } = startForTest(t, process.execPath, args, {
          cwd: import.meta.dirname,
          env: process.env,
        })
        const exited = once(child, 'exit')
        const until = async (line: string) => {
          while (!output().includes(`${line}\n`)) {
            assert.equal(child.exitCode ?? child.signalCode, null, output())
            await delay(10)
          }
        }
        await until('ready')
        child.kill(first)
        await until(`stop ${first} ${first}`)
        assert.match(
          output(),
          /^ready\nreaped\nstop /,
          'the containers go in the same turn, before the stop',
        )
        await delay(50)
        assert.equal(child.exitCode ?? child.signalCode, null, 'the scan may write its report')
        child.kill(second)
        assert.deepEqual(await exited, [null, second])
      })
  },
)

for (const [name, signal, expected] of [
  ['a whole scan', null, { exitCode: 2, isScored: true }],
  ['a scan stopped by a signal', 'SIGTERM', { exitCode: 9, isScored: false }],
] as const)
  test(`${name} with a finding exits ${expected.exitCode}`, async t => {
    const fixture = await advisoryRun(t, [SEARCH], undefined, 'running')
    settle(fixture, signal === null ? 'complete' : 'stopped')
    t.mock.method(console, 'log', () => {})
    const exitCode = await finishCliScan({
      ...scanOf(fixture),
      stopEngine: async () => {},
      stopSignal: () => signal,
    })
    const summary = join(fixture.outDir, 'summary.json')
    assert.deepEqual({ exitCode, isScored: readLiveSummary(summary, exitCode) !== null }, expected)
    assert.equal(filesIn(fixture.outDir).summary['exitCode'], exitCode)
  })
