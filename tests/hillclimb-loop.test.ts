/**
 * scripts/hillclimb-loop.sh, real process against PATH shims (`node`, `npm`, `docker`): the deterministic
 * leg drives `benchmark-agentic-matrix.ts --no-llm` (the collapsed realistic matrix). The docker-unreachable
 * failure leg is pinned in tests/suite-r2-policy-parity-and-config.test.ts.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts/hillclimb-loop.sh')
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

function shimmed() {
  const root = mkdtempSync(join(tmpdir(), 'kovo-hillclimb-'))
  roots.push(root)
  const bin = join(root, 'bin')
  mkdirSync(bin)
  const calls = join(root, 'calls.log')
  const shim = (name: string, body: string) => {
    writeFileSync(join(bin, name), `#!/usr/bin/env bash\n${body}\n`)
    chmodSync(join(bin, name), 0o755)
  }
  shim('node', `echo "node $*" >> "${calls}"; echo "TOTAL status=VALID confirmed=1/2"`)
  shim('npm', `echo "npm $*" >> "${calls}"; echo "typecheck ok"`)
  shim('docker', 'exit 0')
  const env = {
    ...process.env,
    PATH: `${bin}:${process.env.PATH}`,
    HILLCLIMB_OUT: join(root, 'out'),
  }
  const run = (...args: string[]) =>
    spawnSync('bash', [SCRIPT, ...args], { cwd: REPO_ROOT, encoding: 'utf8', env, timeout: 5_000 })
  return { run, calls: () => readFileSync(calls, 'utf8').trim().split('\n') }
}

describe('hillclimb-loop.sh (real process, PATH shims)', () => {
  test('the deterministic leg runs benchmark-agentic-matrix.ts --no-llm; a reachable Docker runs the agentic leg', () => {
    const s = shimmed()
    const r = s.run('--smoke')
    assert.equal(r.status, 0, r.stdout + r.stderr)
    const nodeCalls = s.calls().filter(c => c.startsWith('node '))
    assert.equal(nodeCalls.length, 2)
    const deterministic = nodeCalls.find(c => c.includes(' --no-llm '))
    assert.ok(
      deterministic?.includes(
        'scripts/benchmark-agentic-matrix.ts --no-llm --apps acme-saas,shopflow,opsportal --seeds 42 ',
      ),
    )
    assert.ok(!nodeCalls.some(c => c.includes('benchmark-realistic-matrix')))
    assert.match(r.stdout, /== realistic Execution --no-llm \(--smoke\) ==\nTOTAL status=VALID/)
  })

})
