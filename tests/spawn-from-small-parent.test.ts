/** `spawnFromSmallParent` answers exactly what this process's own `spawnSync` answers, and never hangs on a dead helper. */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { test } from 'node:test'
import { spawnFromSmallParent } from './helpers/spawn-from-small-parent.ts'

type Call = Parameters<typeof spawnSync>
const sh = (script: string, options: object = {}): Call => ['sh', ['-c', script], options]
const CALLS: Readonly<Record<string, Call>> = {
  'text output and exit code': sh('echo out; echo err >&2; exit 3', { encoding: 'utf8' }),
  'bytes that are not UTF-8': sh("printf '\\377\\000\\n'"),
  'input, cwd and exactly the given environment': sh('cat; pwd; env | sort', {
    ...{ input: 'typed\n', cwd: '/', env: { PATH: process.env.PATH, ONLY: 'a\nb' } },
    encoding: 'utf8',
  }),
  'no output at all': sh('exit 0', { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }),
  'more output than one read': sh('yes | head -c 3000000', {
    encoding: 'utf8',
    maxBuffer: 1 << 23,
  }),
  'too much output': sh('yes | head -c 300000', { encoding: 'utf8', maxBuffer: 1000 }),
  'a timeout': sh('exec sleep 30', { encoding: 'utf8', timeout: 200, killSignal: 'SIGKILL' }),
  'a missing program': ['no-such-program', ['x'], { encoding: 'utf8' }],
  'a missing cwd': sh('pwd', { encoding: 'utf8', cwd: '/no/such/dir' }),
  'options the helper does not carry': [
    'echo $0 shell',
    { encoding: 'utf8', shell: true },
  ] as never,
}

const seen = (call: Call) => {
  const { pid: _pid, error, output, ...r } = spawnSync(...call)
  if (output) assert.deepEqual(output, [null, r.stdout, r.stderr])
  // How much a child wrote before ENOBUFS killed it differs from run to run.
  if (error && 'code' in error && error.code === 'ENOBUFS') r.stdout = r.stdout.slice(0, 1000)
  return { ...r, started: output !== null, error: error && { ...error, message: error.message } }
}

test('every answer is the one of a direct spawnSync', () => {
  const direct = Object.entries(CALLS).map(([name, call]) => [name, seen(call)])
  const stop = spawnFromSmallParent()
  try {
    assert.deepEqual(
      Object.entries(CALLS).map(([name, call]) => [name, seen(call)]),
      direct,
    )
    const parent = () => spawnSync('sh', ['-c', 'echo $PPID'], { encoding: 'utf8' }).stdout.trim()
    assert.notEqual(parent(), String(process.pid), 'the helper started it')
  } finally {
    stop()
  }
  const own = spawnSync('sh', ['-c', 'echo $PPID'], { encoding: 'utf8' }).stdout.trim()
  assert.equal(own, String(process.pid), 'the original is back')
})

test('a helper that dies fails the call instead of hanging it', () => {
  const stop = spawnFromSmallParent()
  try {
    assert.throws(() => spawnSync('sh', ['-c', 'kill -KILL $PPID; sleep 0.2']), /spawn helper died/)
  } finally {
    stop()
  }
})
