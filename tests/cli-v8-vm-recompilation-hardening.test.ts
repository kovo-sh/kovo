import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { test } from 'node:test'
import { runInNewContext } from 'node:vm'
import { hardenCliProcess } from '../scripts/lib/cli-process-hardening.ts'

test('hardenCliProcess disables V8 concurrent recompilation and vm realms stay stable', async () => {
  const status = hardenCliProcess({
    requireFlags: false,
    requireLinearRegexp: false,
    sealPrototype: false,
    quiet: true,
  })
  assert.equal(status.concurrentRecompilationDisabled, true)
  assert.equal(
    hardenCliProcess({
      requireFlags: false,
      requireLinearRegexp: false,
      sealPrototype: false,
      quiet: true,
    }).concurrentRecompilationDisabled,
    true,
  )
  const src = 'let s = 0; for (let i = 0; i < 20000; i++) s += ((o) => o.a + i)({ a: i }); s'
  const results = await Promise.all(
    Array.from({ length: 8 }, () => Promise.resolve().then(() => runInNewContext(src, {}))),
  )
  for (const r of results) assert.equal(typeof r, 'number')
})

test('real node child accepts --no-concurrent-recompilation at runtime', () => {
  const child = spawnSync(
    process.execPath,
    [
      '-e',
      "require('node:v8').setFlagsFromString('--no-concurrent-recompilation');" +
        "const vm=require('node:vm');for(let k=0;k<4;k++)vm.runInNewContext('let s=0;for(let i=0;i<5e4;i++)s+=i;s',{});" +
        "process.stdout.write('ok')",
    ],
    { encoding: 'utf8', timeout: 4000 },
  )
  assert.equal(child.status, 0, child.stderr)
  assert.equal(child.stdout, 'ok')
})
