/**
 * The real `scripts/run-babysitter.mjs` over the real `scripts/arena-race.ts`: a dead target is reported from the live
 * per-cell `[arena-race] <engine>@<target>: TARGET_LIVENESS_LOST ...` line of every engine arm, not only from the
 * end-of-race scorecard. The same words echoed by a target or model stay ordinary output.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
/** Nothing listens on the discard port: every liveness probe of this target fails. */
const DEAD_TARGET = 'http://127.0.0.1:9/'

interface Report {
  readonly verdict: string
  readonly attempts: readonly {
    readonly anomalies: readonly {
      readonly kind: string
      readonly code: string
      readonly line: string
    }[]
  }[]
}

function caseDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-liveness-line-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

async function babysit(t: TestContext, dir: string, command: readonly string[]): Promise<Report> {
  const out = join(dir, 'incident.json')
  const { child } = spawnDisposable(
    t,
    process.execPath,
    [
      'scripts/run-babysitter.mjs',
      ...['--tag', `liveness-${process.pid}-${dir.slice(-6)}`, '--out', out],
      ...['--grace-ms', '500', '--babysit-cmd', 'true', '--', process.execPath, ...command],
    ],
    {
      cwd: REPO_ROOT,
      env: {
        ...process.env,
        NODE_TEST_CONTEXT: '',
        KOVO_TMPDIR: dir,
        KOVO_DATA_DIR: join(dir, 'data'),
        PATH: `${join(dir, 'bin')}:${process.env.PATH}`,
      },
      stdio: ['ignore', 'ignore', 'pipe'],
    },
  )
  let stderr = ''
  child.stderr?.on('data', (c: Buffer) => (stderr += c.toString()))
  await new Promise((res, rej) => child.once('error', rej).once('close', res))
  try {
    return JSON.parse(readFileSync(out, 'utf8')) as Report
  } catch (cause) {
    throw new Error(`no incident report:\n${stderr}`, { cause })
  }
}

describe('run-babysitter target liveness line', { concurrency: true }, () => {
  for (const engine of ['default', 'default-runcell', 'coordinator', 'solo'])
    test(`a dead target is caught live on the ${engine} arm`, async t => {
      const dir = caseDir(t)
      mkdirSync(join(dir, 'bin'))
      writeFileSync(join(dir, 'bin', 'kovo-bench'), '#!/bin/sh\nexit 1\n')
      chmodSync(join(dir, 'bin', 'kovo-bench'), 0o755)
      const report = await babysit(t, dir, [
        'scripts/arena-race.ts',
        ...['--local', '--skip-smoke', '--no-llm', '--engines', engine, '--apps', DEAD_TARGET],
        ...['--repo-dirs', `${DEAD_TARGET}=${SOURCE_REPO_DIR}`],
        ...['--run-dir', join(dir, 'run'), '--out', join(dir, 'race.json')],
      ])
      const first = report.attempts[0]?.anomalies[0]
      assert.equal(first?.kind, 'structural_code')
      assert.equal(first.code, 'TARGET_LIVENESS_LOST')
      const head = `[arena-race] ${engine}@${DEAD_TARGET}: TARGET_LIVENESS_LOST pre=`
      assert.ok(first.line.startsWith(head), first.line)
    })

  test('clean twin: the same words echoed without the producer head stay GREEN', async t => {
    const note = 'TARGET_LIVENESS_LOST pre=ok post=down(TypeError)'
    const lines = [
      `model text mentions ${note}`,
      `solo@app-a: ${note}`,
      `user@app-a.example: ${note}`,
      `target said: [arena-race] solo@app-a: ${note}`,
      `[arena-race] solo@app-a: bench said ${note}`,
      `[arena-race] solo@app-a: TWIN_CELL_FAILED`,
    ]
    const script = `for (const l of ${JSON.stringify(lines)}) { console.log(l); console.error(l) }`
    const report = await babysit(t, caseDir(t), ['-e', script])
    assert.deepEqual(report.attempts[0]?.anomalies, [])
    assert.equal(report.verdict, 'GREEN')
  })
})
