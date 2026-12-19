import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { tryPreEnqueueFanout } from '../scripts/lib/pre-enqueue-sharded.mts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const TESTS = Array.from({ length: 201 }, (_, i) => `tests/retry-${i}.test.ts`)
const NODES = ['primary', 'peer-1', 'peer-2', 'peer-3', 'peer-4']
const stats = (selected: number, deferredBuild: number, selection: string) => ({
  elapsedMs: 1,
  selected,
  deferredBuild,
  selection,
})
type Attempt = { host: string; files: string[]; testOnly: boolean }

function run(t: TestContext, mode: string) {
  const scratch = join(ROOT, '.kovo')
  mkdirSync(scratch, { recursive: true })
  const dir = mkdtempSync(join(scratch, 'pre-enqueue-retry-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const sha = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: ROOT, encoding: 'utf8' }).trim()
  const ssh = join(dir, 'ssh.cjs')
  const calls = join(dir, 'calls')
  const leases = join(dir, 'leases.json')
  const tmp = join(dir, 'tmp')
  // KOVO_POOL_PROBE_FIXTURE stays unset: the fanout calls probePool in this process (it reads process.env, shared by
  // every file under --test-isolation=none) and `wait` needs probes that change mid-run. The pool has no `local`
  // node and this shim answers every probe itself (no shell fall-through), so no probe reads the runner host.
  writeFileSync(
    ssh,
    `#!${process.execPath}
const { appendFileSync, existsSync, readFileSync } = require('node:fs')
const host = process.argv.at(-2)
// remote-gate sends its script on stdin (ssh <host> sh -s); probes and preflight still ride argv.
const script = process.argv.at(-1) === 'sh -s' ? readFileSync(0, 'utf8') : process.argv.at(-1)
const mode = ${JSON.stringify(mode)}
const calls = ${JSON.stringify(calls)}
const record = data => appendFileSync(calls, JSON.stringify({ host, ...data }) + '\\n')
if (script.includes('KOVO_POOL_PROBE=1')) {
  const saturated = mode === 'wait' && host !== 'peer-2' && existsSync(calls) &&
    readFileSync(calls, 'utf8').includes('"host":"peer-2"') &&
    !existsSync(calls + '-wait-' + host)
  if (saturated) appendFileSync(calls + '-wait-' + host, '')
  console.log((saturated ? '64' : '0') + ' 0 64 268435456 268435456 1 1 1 0')
} else if (script.includes('kovo-gate-ceiling:')) {
  record({ cancelled: true })
} else if (script.includes("cat > '") && script.includes('/.kovo/gate-batches/')) {
  // The coordinator's side-ssh batch delivery (gate-batch-dispatch.mts): write the inbox file in place.
  const sh = require('node:child_process').spawnSync('sh', ['-c', script], { input: readFileSync(0) })
  process.exitCode = sh.status ?? 1
} else if (script.includes('__KOVO_PREFLIGHT__=')) {
  console.log('__KOVO_PREFLIGHT__=OK 1 1 ${sha} ${dir}/wire-' + host)
} else {
  const files = JSON.parse(script.match(/\\["tests\\/[^\\n]*?\\]/)[0])
  const testOnly = script.includes('--test-only')
  record({ files, testOnly })
  const first = readFileSync(calls, 'utf8').trim().split('\\n').map(JSON.parse)
    .find(row => row.host === 'peer-2' && row.files)
  const isThirdShard = JSON.stringify(first?.files) === JSON.stringify(files)
  // A streamed shard pulls tail batches until END (fast-test-file-stream.mts WANT / DONE / END markers).
  const stream = () => {
    const token = script.match(/--files-stream ([A-Za-z0-9-]+)/)?.[1]
    if (!token) return
    const inbox = ${JSON.stringify(dir)} + '/wire-' + host + '/.kovo/gate-batches/' + token
    require('node:fs').mkdirSync(inbox, { recursive: true })
    const nap = new Int32Array(new SharedArrayBuffer(4))
    for (let n = 1; ; n++) {
      console.log('[gate-batch] WANT ' + token + ' ' + n + ' ' + inbox)
      while (!existsSync(inbox + '/' + n)) Atomics.wait(nap, 0, 0, 20)
      const batch = readFileSync(inbox + '/' + n, 'utf8').split('\\n').filter(Boolean)
      if (batch[0] === 'END') return
      record({ batch })
      files.push(...batch)
      console.log('[gate-batch] DONE ' + token + ' ' + n + ' files=' + batch.length + ' rc=0')
    }
  }
  const receipt = ok => {
    const stats = { elapsedMs: 1, selected: files.length, deferredBuild: 0, selection: 'wire' }
    const result = ok
      ? { ...stats, ok, tsc: testOnly ? 'skipped:shard' : 'ok', ran: files }
      : { ...stats, ok, reason: 'fast-test', detail: 'test failed', firstError: 'test failed', failedFiles: [files[0]] }
    console.log('PRE_ENQUEUE_RESULT ' + JSON.stringify(result))
    process.exitCode = ok ? 0 : 1
  }
  if (mode === 'failure' && host === 'peer-4') {
    // Model a remote gate that outlives its local SSH signal and stops only on the side-channel kill.
    process.on('SIGTERM', () => {})
    const wait = setInterval(() => {
      if (readFileSync(calls, 'utf8').includes('"host":"peer-4","cancelled":true')) clearInterval(wait)
    }, 10)
  } else if (mode === 'failure' && host === 'peer-2') {
    const wait = setInterval(() => {
      const started = readFileSync(calls, 'utf8').trim().split('\\n').map(JSON.parse).filter(row => row.files)
      const ready = started.length === ${NODES.length}
      if (ready) {
        clearInterval(wait)
        receipt(false)
      }
    }, 10)
  } else if (mode === 'primary-outage' && host === 'primary') {
    console.log('PRE_ENQUEUE_CHECKS_PASSED ok')
    process.exitCode = 75
  } else if (mode !== 'primary-outage' && isThirdShard && (host === 'peer-2' || mode === 'exhausted' ||
      (mode === 'fallback' && host !== 'primary'))) {
    process.exitCode = 75
  } else {
    stream()
    receipt(true)
  }
}
`,
    { mode: 0o755 },
  )
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_TMPDIR: tmp,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_GATE_STATE_DIR: join(dir, 'gate'),
    KOVO_POOL_LEASES_PATH: leases,
    KOVO_COMPUTE_POOL: NODES.join(','),
    KOVO_POOL_OFF: '',
    KOVO_POOL_LEASES_OFF: '',
    KOVO_PRE_ENQUEUE_NO_SHARD: '',
    KOVO_SSH_BIN: ssh,
    KOVO_NO_TSC_CACHE: '1',
    KOVO_MERGE_GATE_PLACE_WAIT_SEC: '2',
    KOVO_MERGE_GATE_PLACE_POLL_SEC: '1',
  }
  delete env.NODE_TEST_CONTEXT
  const log: string[] = []
  const result = tryPreEnqueueFanout(
    { repo: ROOT, main: sha, tip: sha, merged: sha, primary: { node: 'primary', host: 'primary' } },
    stats,
    {
      spawn: (cmd, args, opts) =>
        spawnSync(cmd, args, { ...opts, encoding: 'utf8', timeout: 30_000 }),
      env,
      plan: () => ({ tests: TESTS, selection: 'fixture' }),
      step: (_budget, action) => action(),
      say: line => log.push(line),
    },
  )
  assert.ok(existsSync(leases), log.join('\n'))
  assert.deepEqual(JSON.parse(readFileSync(leases, 'utf8')).leases, [])
  assert.ok(!readdirSync(tmp).some(name => name.startsWith('kovo-pre-enqueue-shards-')))
  const rows = readFileSync(calls, 'utf8')
    .trim()
    .split('\n')
    .map(s => JSON.parse(s))
  const attempts: Attempt[] = rows.filter(r => r.files)
  const batches: string[] = rows.flatMap(r => r.batch ?? [])
  return {
    result,
    attempts,
    batches,
    log: log.join('\n'),
    cancelled: rows.filter(r => r.cancelled),
  }
}

/** Five first attempts (heads) plus the streamed tail batches cover the selection exactly once (`batches` null: a
 * failure stopped the tail queue, so only the heads are pinned). */
function assertCoverage(attempts: Attempt[], retryCount: number, batches: string[] | null) {
  const failed = attempts.find(a => a.host === 'peer-2')
  assert.ok(failed)
  const retries = attempts.filter(a => JSON.stringify(a.files) === JSON.stringify(failed.files))
  assert.equal(retries.length, 1 + retryCount)
  assert.equal(new Set(retries.map(a => a.host)).size, retries.length)
  assert.ok(retries.every(a => a.testOnly))
  const firstAttempts = attempts.filter(a => !retries.includes(a) || a === failed)
  assert.equal(firstAttempts.length, 5)
  if (batches)
    assert.deepEqual([...firstAttempts.flatMap(a => a.files), ...batches].sort(), [...TESTS].sort())
}

test('five shards keep four passes and rerun only shard 3 on a different node', t => {
  const { result, attempts, batches, log } = run(t, 'retry')
  assert.ok(result?.kind === 'conclusive' && result.value.ok, log)
  assert.deepEqual([result.value.sharded, result.value.tsc, result.value.ran], [5, 'ok', TESTS])
  assert.match(log, /retry shard 3 attempt 1\/2 on (?!peer-2)/)
  assert.doesNotMatch(log, /single-node fallback/)
  assertCoverage(attempts, 1, batches)
})

test('a fault in primary suites keeps the completed typecheck and static phase', t => {
  const { result, attempts, log } = run(t, 'primary-outage')
  assert.ok(result?.kind === 'conclusive' && result.value.ok, log)
  assert.equal(result.value.tsc, 'ok')
  assert.deepEqual(result.value.ran, TESTS)
  const primary = attempts.find(a => a.host === 'primary')
  assert.ok(primary && !primary.testOnly)
  const retry = attempts.filter(
    a => a !== primary && JSON.stringify(a.files) === JSON.stringify(primary.files),
  )
  assert.equal(retry.length, 1)
  assert.equal(retry[0].testOnly, true)
  assert.equal(attempts.length, 6)
  assert.match(log, /retry shard 1 attempt 1\/2/)
})

test('a capacity wait re-polls placement without spending a shard attempt', t => {
  const { result, attempts, batches, log } = run(t, 'wait')
  assert.ok(result?.kind === 'conclusive' && result.value.ok, log)
  assert.match(log, /re-polling in 1s/)
  assertCoverage(attempts, 1, batches)
})

test('shard 3 test failure cancels a live sibling and returns without retry or fallback', t => {
  const { result, attempts, log, cancelled } = run(t, 'failure')
  assert.ok(result?.kind === 'conclusive' && !result.value.ok, log)
  assert.equal(result.value.reason, 'fast-test')
  assert.deepEqual(result.value.failedFiles, [attempts.find(a => a.host === 'peer-2')?.files[0]])
  assert.ok(
    cancelled.some(row => row.host === 'peer-4'),
    log,
  )
  assert.doesNotMatch(log, /retry shard|single-node fallback/)
  assertCoverage(attempts, 0, null)
})

for (const mode of ['fallback', 'exhausted']) {
  test(`two infra retries reach a scoped fallback that ${mode === 'fallback' ? 'passes' : 'fails closed'}`, t => {
    const { result, attempts, batches, log } = run(t, mode)
    assert.match(log, /retry shard 3 attempt 2\/2/)
    assert.match(log, /single-node fallback/)
    const fallback = attempts.at(-1)
    assert.deepEqual(fallback, {
      host: 'primary',
      testOnly: true,
      files: attempts.find(a => a.host === 'peer-2')?.files,
    })
    assertCoverage(attempts.slice(0, -1), 2, batches)
    if (mode === 'fallback') {
      assert.ok(result?.kind === 'conclusive' && result.value.ok, log)
      assert.deepEqual(result.value.ran, TESTS)
      assert.equal(result.value.tsc, 'ok')
    } else {
      assert.ok(result?.kind === 'inconclusive', log)
      assert.equal(result.fault, 'setup')
      assert.match(result.detail, /exit 75/)
    }
  })
}
