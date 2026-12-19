import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import { raisedUnwiredBaseline, type UnwiredBaseline } from '../scripts/check-unwired.ts'
import { shrinkOnlyAllowedCycles } from '../scripts/lib/unwired-cycle-baseline.ts'
import { loadRepoMoveLedger } from '../scripts/lib/path-aliases.ts'

const SCRIPT = resolve(dirname(fileURLToPath(import.meta.url)), '../scripts/check-unwired.ts')
const POOLED = 'src/server/a.ts -> src/server/x.ts -> src/server/a.ts'
const FIXED = 'src/server/b.ts -> src/server/c.ts -> src/server/b.ts'

function writeTree(root: string, files: Record<string, string>): void {
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
}

const move = (from: string) => ({
  from,
  to: 'src/server/x.ts',
  wave: 'W1',
  shimExpiresWave: 'W2',
  kind: 'move',
})

describe('check-unwired --write-baseline allowedCycles', () => {
  const root = mkdtempSync(join(tmpdir(), 'check-unwired-write-cycles-'))
  after(() => rmSync(root, { recursive: true, force: true }))
  const baseline: UnwiredBaseline = {
    version: 1,
    allowedCycles: [FIXED, POOLED],
    keepUnwired: [],
    baselinedExports: [],
  }
  // Two raw cycles (a <-> x1, a <-> x2) pool onto the ONE base-allowed canonical cycle a <-> x via the move ledger.
  writeTree(root, {
    'scripts/path-moves.json': JSON.stringify({
      version: 1,
      moves: [move('src/server/x1.ts'), move('src/server/x2.ts')],
    }),
    'scripts/unwired-baseline.json': JSON.stringify(baseline),
    'src/server.ts': "import { a } from './server/a.ts'\nconsole.log(a())\n",
    'src/server/a.ts':
      "import { f1 } from './x1.ts'\nimport { f2 } from './x2.ts'\nexport function a(): number { return f1() + f2() }\n",
    'src/server/x1.ts':
      "import { a } from './a.ts'\nexport function f1(): number { return typeof a === 'function' ? 1 : 0 }\n",
    'src/server/x2.ts':
      "import { a } from './a.ts'\nexport function f2(): number { return typeof a === 'function' ? 2 : 0 }\n",
  })

  it('omits grandfathered pooled cycles and prunes fixed ones (real CLI process)', () => {
    const res = spawnSync(
      process.execPath,
      [SCRIPT, '--write-baseline', '--json', '--root', root],
      { encoding: 'utf8' },
    )
    assert.equal(res.status, 0, res.stderr + res.stdout)
    const written = JSON.parse(
      readFileSync(join(root, 'scripts/unwired-baseline.json'), 'utf8'),
    ) as UnwiredBaseline
    assert.deepEqual(
      written.allowedCycles,
      [POOLED],
      'raw pooled members must not be expanded; fixed cycle pruned',
    )
    assert.deepEqual(raisedUnwiredBaseline(baseline, written, loadRepoMoveLedger(root)), [])
  })

  it('shrinkOnlyAllowedCycles keeps one verbatim entry per live canonical cycle and never grows', () => {
    const canon = (c: string) => c.replace(/x[12]\.ts/g, 'x.ts')
    const current = [
      'src/server/a.ts -> src/server/x1.ts -> src/server/a.ts',
      'src/server/a.ts -> src/server/x2.ts -> src/server/a.ts',
    ]
    assert.deepEqual(shrinkOnlyAllowedCycles([POOLED, FIXED], current, canon), [POOLED])
    assert.deepEqual(shrinkOnlyAllowedCycles([current[1]!, POOLED], current, canon), [POOLED])
    assert.deepEqual(shrinkOnlyAllowedCycles([], current, canon), [])
  })
})
