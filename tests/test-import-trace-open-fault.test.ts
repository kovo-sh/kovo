/**
 * QA bug-hunt 6552abd0b (P2): a missing / unwritable unit trace dir turns tracing off for that process (one
 * `trace_open_failed` stderr line) instead of crashing it; the unanswered handshake then fails the unit closed.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { entries, PATH, twin, writeUnitTracer } from './helpers/gate-unit-tracer-fixture.ts'

const scratch = mkdtempSync(join(tmpdir(), 'trace-open-fault-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

test('a process preloading the tracer with a missing trace dir runs exactly as untraced', () => {
  const tracer = writeUnitTracer(join(scratch, 'direct'))
  const script = join(scratch, 'direct', 'ok.mjs')
  writeFileSync(script, `console.log('ran')\n`)
  const r = spawnSync(process.execPath, ['--import', tracer, script], {
    encoding: 'utf8',
    env: { PATH, KOVO_GATE_UNIT_TRACE_DIR: join(scratch, 'missing', 'trace') },
  })
  assert.equal(r.status, 0, r.stderr)
  assert.equal(r.stdout, 'ran\n')
  assert.match(r.stderr, /^gate-unit-trace: trace_open_failed .*ENOENT/m)
})

test('a node child whose trace dir is missing still runs; the unit is uncacheable and records nothing', () => {
  const t = twin(
    scratch,
    'child-missing-dir',
    `import { spawnSync } from 'node:child_process'\n` +
      `const env = { ...process.env, KOVO_GATE_UNIT_TRACE_DIR: ${JSON.stringify(join(scratch, 'gone'))} }\n` +
      `const r = spawnSync(process.execPath, ['child.mjs'], { encoding: 'utf8', env })\n` +
      `if (r.status !== 0 || r.stdout !== 'child\\n') { process.stderr.write(r.stderr); process.exit(7) }\n`,
    { 'child.mjs': `console.log('child')\n` },
  )
  assert.deepEqual(t.run(), { would: 'uncacheable', reason: 'worker_or_child_no_handshake:start' })
  assert.deepEqual(entries(t), [])
})
