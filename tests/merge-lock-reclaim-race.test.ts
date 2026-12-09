import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { hostname } from 'node:os'
import { join } from 'node:path'
import { createInterface } from 'node:readline'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const lockModule = new URL('../scripts/lib/kovo-dispatch-merge-lock.mjs', import.meta.url).href
const contender = `
import assert from 'node:assert/strict'
import { mkdirSync, readFileSync, rmdirSync } from 'node:fs'
import { withMergeLock } from ${JSON.stringify(lockModule)}
const [lock, criticalSection, deadPid] = process.argv.slice(1)
console.log('ready')
for await (const chunk of process.stdin) { /* wait for the start barrier */ }
await withMergeLock(lock, async () => {
  mkdirSync(criticalSection) // EEXIST if another contender is in the critical section.
  const readOwner = () => JSON.parse(readFileSync(lock + '/owner.json', 'utf8'))
  try {
    const owner = readOwner()
    assert.equal(owner.pid, process.pid)
    console.log(owner.nonce)
    await new Promise(resolve => setTimeout(resolve, 25))
    assert.deepEqual(readOwner(), owner)
  } finally {
    rmdirSync(criticalSection)
  }
}, {
  pollMs: 10,
  timeoutMs: 2500,
  isAlive(pid) {
    if (pid !== Number(deadPid)) return true
    // Widen the window between inspecting the dead owner and attempting to remove it.
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100)
    return false
  },
})
`

test('six processes serialize when reclaiming the same dead owner', { timeout: 4500 }, async t => {
  const dir = mkdtempSync(fileURLToPath(new URL('../.kovo-reclaim-race-', import.meta.url)))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const lock = join(dir, 'merge.lock')
  const deadPid = 2147483647
  assert.throws(() => process.kill(deadPid, 0), { code: 'ESRCH' })
  mkdirSync(lock)
  writeFileSync(
    join(lock, 'owner.json'),
    JSON.stringify({ pid: deadPid, host: hostname(), at: new Date(0) }),
  )

  const processes = Array.from({ length: 6 }, () => {
    const child = spawn(process.execPath, [
      '--input-type=module',
      '-e',
      contender,
      lock,
      join(dir, 'active'),
      String(deadPid),
    ])
    let stderr = ''
    const lines: string[] = []
    child.stderr.setEncoding('utf8').on('data', chunk => {
      stderr += chunk
    })
    const output = createInterface({ input: child.stdout })
    const ready = once(output, 'line', { signal: AbortSignal.timeout(2000) })
    output.on('line', line => lines.push(line))
    const done = once(child, 'close')
    t.after(async () => {
      child.kill('SIGKILL')
      await done
    })
    return {
      ready,
      start: () => child.stdin.end(),
      async nonce() {
        assert.deepEqual(await done, [0, null], stderr)
        assert.equal(lines.length, 2)
        assert.match(lines[1], /^[0-9a-f-]{36}$/)
        return lines[1]
      },
    }
  })
  for (const line of await Promise.all(processes.map(p => p.ready)))
    assert.deepEqual(line, ['ready'])
  processes.forEach(p => p.start())
  assert.equal(new Set(await Promise.all(processes.map(p => p.nonce()))).size, 6)
  assert.equal(existsSync(lock), false)
})
