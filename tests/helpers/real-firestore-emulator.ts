/**
 * Google's own Firestore emulator, the file and the Java that a lab runs, in a container of its own for a test. It is checked and, when
 * it is not here yet, downloaded by the code of `kovo lab boot`. Only this computer reaches it, and it is gone after the test.
 */
import { execFile } from 'node:child_process'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { resolve } from 'node:path'
import type { TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { strangerOwned } from './owner-labels.ts'

const cli = (file: string) =>
  import(pathToFileURL(resolve(import.meta.dirname, '../../packages/cli/src', file)).href)
const { EMULATOR_FILE, emulatorService, getFirestoreEmulator, JAVA_IMAGE }: any = await cli(
  'lab-firestore-emulator.mjs',
)
const { FIRESTORE_EMULATOR_SERVICE, FIRESTORE_EMULATOR_VOLUME }: any =
  await cli('lab-firebase-names.mjs')
const PORT = 8082

/** One docker command run to its end, whatever its exit code. */
async function docker(args: string[], { input }: { input?: Buffer } = {}) {
  const running = promisify(execFile)('docker', args, { maxBuffer: Infinity })
  running.child.stdin?.on('error', () => {}).end(input)
  return running.then(
    ({ stdout, stderr }) => ({ code: 0, stdout, stderr }),
    error => ({ code: Number(error.code) || 1, stdout: error.stdout, stderr: error.stderr }),
  )
}
const did = async (...args: string[]): Promise<string> => {
  const { code, stdout, stderr } = await docker(args)
  assert.equal(code, 0, `docker ${args.slice(0, 2).join(' ')}: ${stderr}`)
  return stdout.trim()
}
const pause = (ms: number): Promise<void> => new Promise(done => setTimeout(done, ms))

export async function startRealEmulator(t: TestContext): Promise<{ host: string; port: number }> {
  const services = { [FIRESTORE_EMULATOR_SERVICE]: emulatorService({}, 'app-a-lab') }
  const engine = { docker, sandbox: { sleep: pause, env: {}, now: Date.now } }
  const got = await getFirestoreEmulator(engine, JSON.stringify({ services }), () => {})
  assert.equal(got.kind, 'ready', JSON.stringify(got))
  const name = `kovo-test-firestore-emulator-${randomBytes(4).toString('hex')}`
  t.after(() => docker(['rm', '--force', name]))
  await did(
    ...['run', '-d', ...strangerOwned, '--name', name, '--user', '1000:1000', '--read-only'],
    ...['--tmpfs', '/tmp', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges'],
    ...['-v', `${FIRESTORE_EMULATOR_VOLUME}:/emulator:ro`, '-p', `127.0.0.1::${PORT}`],
    ...[JAVA_IMAGE, 'java', '-jar', `/emulator/${EMULATOR_FILE.name}`],
    ...['--host', '0.0.0.0', '--port', String(PORT)],
  )
  const port = Number((await did('port', name, `${PORT}/tcp`)).split(':').at(-1))
  // Docker takes the connection before Java listens, and only an answer tells.
  for (;;) {
    const answer = await fetch(`http://127.0.0.1:${port}/`).catch(() => null)
    if (answer?.ok) return { host: '127.0.0.1', port }
    await answer?.body?.cancel()
    assert.equal(await did('inspect', '--format', '{{.State.Running}}', name), 'true')
    await pause(100)
  }
}
