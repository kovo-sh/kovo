import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { existsSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { createInterface } from 'node:readline'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const root = fileURLToPath(new URL('..', import.meta.url))
const lockModule = pathToFileURL(resolve(root, 'scripts/lib/kovo-dispatch-merge-lock.mjs')).href
const { withMergeLock } = await import(lockModule)
const mergeStream = readFileSync(join(root, 'scripts/merge-stream.sh'), 'utf8')

function extractFn(name: string): string {
  const start = mergeStream.indexOf(`\n${name}() {\n`)
  assert.ok(start >= 0, `missing ${name}`)
  const end = mergeStream.indexOf('\n}\n', start)
  assert.ok(end >= 0, `missing end of ${name}`)
  return mergeStream.slice(start, end + 3)
}

const lockScript = `set -euo pipefail
MERGE_LOCK_PATH="$1"
SCRIPT_DIR="$3"
MERGE_LOCK_STATE=''
MERGE_LOCK_NONCE=''
KOVO_MERGE_LOCK_HELD=0
KOVO_MERGE_LOCK_WAIT_SEC=1
say() { printf '%s\n' "$*" >&2; }
${['pid_is_ancestor', 'acquire_merge_lock', 'release_merge_lock'].map(extractFn).join('\n')}
trap release_merge_lock EXIT
acquire_merge_lock
printf '%s\n' "$MERGE_LOCK_STATE"
if [[ "$2" == hold ]]; then read -r _ || true; fi
`

function lockPath(t: TestContext): string {
  const dir = mkdtempSync(join(root, '.kovo-cross-lock-'))
  t.after(() => rmSync(dir, { force: true, recursive: true }))
  return join(dir, 'merge.lock')
}

async function startHolder(t: TestContext, command: string, args: string[], ready: string) {
  const child = spawn(command, args, { stdio: ['pipe', 'pipe', 'pipe'] })
  const closed = once(child, 'close')
  t.after(async () => {
    child.kill()
    await closed
  })
  const lines = createInterface({ input: child.stdout })
  const [line] = await once(lines, 'line', { signal: AbortSignal.timeout(3000) })
  assert.equal(line, ready)
  return {
    pid: child.pid,
    async release() {
      child.stdin.end()
      assert.deepEqual(await closed, [0, null])
    },
  }
}

test(
  'Bash waits on a live JS lock, including aged pretty-printed owner JSON',
  { timeout: 5000 },
  async t => {
    const path = lockPath(t)
    const nodeHolder = `
    import { withMergeLock } from ${JSON.stringify(lockModule)}
    await withMergeLock(process.argv[1], async () => {
      console.log('owned')
      for await (const chunk of process.stdin) { /* wait for EOF */ }
    })
  `
    const holder = await startHolder(
      t,
      process.execPath,
      ['--input-type=module', '-e', nodeHolder, path],
      'owned',
    )
    const ownerFile = join(path, 'owner.json')
    const owner = JSON.parse(readFileSync(ownerFile, 'utf8'))
    assert.equal(owner.pid, holder.pid)
    const pretty = JSON.stringify(owner, null, 2)
    writeFileSync(ownerFile, pretty)
    const old = new Date(0)
    utimesSync(path, old, old)
    const contend = () =>
      spawnSync('bash', ['-c', lockScript, 'bash-contender', path, 'once', join(root, 'scripts')], {
        encoding: 'utf8',
        timeout: 3000,
      })
    const blocked = contend()
    assert.equal(blocked.status, 1, blocked.stderr)
    assert.equal(blocked.stdout, '')
    assert.match(blocked.stderr, new RegExp(`waiting for merge lock.*held by pid ${owner.pid}`))
    assert.equal(readFileSync(ownerFile, 'utf8'), pretty)
    await holder.release()
    const acquired = contend()
    assert.equal(acquired.status, 0, acquired.stderr)
    assert.equal(acquired.stdout.trim(), 'owned')
    assert.equal(existsSync(path), false)
  },
)

test('JS waits on a live Bash lock and acquires it after release', { timeout: 5000 }, async t => {
  const path = lockPath(t)
  const holder = await startHolder(
    t,
    'bash',
    ['-c', lockScript, 'bash-holder', path, 'hold', join(root, 'scripts')],
    'owned',
  )
  const ownerFile = join(path, 'owner.json')
  const owner = readFileSync(ownerFile, 'utf8')
  assert.equal(JSON.parse(owner).pid, holder.pid)
  await assert.rejects(
    withMergeLock(path, () => assert.fail('entered while Bash held the lock'), {
      timeoutMs: 1000,
      pollMs: 20,
    }),
    /still held after 1s/,
  )
  assert.equal(readFileSync(ownerFile, 'utf8'), owner)
  await holder.release()
  assert.equal(
    await withMergeLock(path, () => JSON.parse(readFileSync(ownerFile, 'utf8')).pid),
    process.pid,
  )
  assert.equal(existsSync(path), false)
})

test(
  'Bash release preserves an owner with the same PID and a different nonce',
  { timeout: 4000 },
  async t => {
    const path = lockPath(t)
    const holder = await startHolder(
      t,
      'bash',
      ['-c', lockScript, 'bash-holder', path, 'hold', join(root, 'scripts')],
      'owned',
    )
    const ownerFile = join(path, 'owner.json')
    const owner = JSON.parse(readFileSync(ownerFile, 'utf8'))
    assert.ok(owner.nonce)
    const replacement = { ...owner, nonce: 'replacement-nonce' }
    writeFileSync(ownerFile, JSON.stringify(replacement))
    await holder.release()
    assert.deepEqual(JSON.parse(readFileSync(ownerFile, 'utf8')), replacement)
  },
)
