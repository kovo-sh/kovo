/**
 * The host container that streams a live volume writes the app's own files to its output. An engine logs a container's
 * output unless told not to: Podman's default is the system journal, where the files would stay after the run.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { volumeReaderArgv } from '../src/server/runtime/lab/lab-volume-tar-stream.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'

test('the reader of a live volume leaves no copy of it in the logs of the engine', () => {
  const argv = volumeReaderArgv(
    { volume: 'app-1_data', mountedAt: '/kovo-from', entry: '.' },
    {
      ...{ image: 'relay:1', name: 'kovo-lab-volread-1', labels: ['--label', 'dev.kovo.lab=1'] },
      reader: { kind: 'root' },
    },
  )
  assert.equal(assertSandboxRuleArgv(argv, 'lab'), 'run')
  const at = argv.indexOf('--log-driver')
  assert.ok(at > 0 && at < argv.indexOf('--'), `no --log-driver in ${argv.join(' ')}`)
  assert.equal(argv[at + 1], 'none')
})
