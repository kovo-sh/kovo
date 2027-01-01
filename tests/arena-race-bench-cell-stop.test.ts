/**
 * `default`-engine arena cells (`kovo-bench` child) honour the per-cell `--timeout-sec` deadline and the race-level
 * SIGTERM stop, read the bench `--out` from a sanitized temp path, and always remove it. Real-process: the actual
 * `scripts/arena-race.ts` runs end to end against a `kovo-bench` PATH shim.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { spawnSync } from 'node:child_process'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { sshArgv } from '../scripts/lib/arena-remote-argv.ts'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'

const ARENA = resolve(dirname(fileURLToPath(import.meta.url)), '../scripts/arena-race.ts')

/** The source checkout every raced target needs. */
const repoOf = (target: string) => ['--repo-dirs', `${target}=${SOURCE_REPO_DIR}`]

interface Race {
  readonly code: number | null
  readonly elapsedMs: number
  readonly doc: { readonly results: ReadonlyArray<Record<string, unknown>> }
}

/** A temp dir with a `kovo-bench` shim (`body` is its sh script) that first records its `--out` argument. */
function benchShim(t: TestContext, body: string): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-arena-bench-stop-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'bin'))
  const shim = join(dir, 'bin', 'kovo-bench')
  const record = `while [ $# -gt 0 ]; do [ "$1" = --out ] && OUT="$2"; shift; done\nprintf %s "$OUT" > "${dir}/out-path"\n`
  writeFileSync(shim, `#!/bin/sh\n${record}${body}\n`)
  chmodSync(shim, 0o755)
  return dir
}

async function race(
  t: TestContext,
  dir: string,
  args: readonly string[],
  onBenchStarted?: (signal: (sig: NodeJS.Signals) => void) => void,
): Promise<Race> {
  const out = join(dir, 'race.json')
  const started = Date.now()
  const { child } = spawnDisposable(
    t,
    process.execPath,
    [ARENA, '--local', '--skip-smoke', '--run-dir', join(dir, 'run'), '--out', out, ...args],
    {
      cwd: dir,
      stdio: ['ignore', 'ignore', 'pipe'],
      env: {
        ...process.env,
        PATH: `${join(dir, 'bin')}:${process.env.PATH}`,
        KOVO_DATA_DIR: join(dir, 'data'),
      },
    },
  )
  let stderr = ''
  child.stderr?.on('data', (chunk: Buffer) => (stderr += chunk.toString()))
  const watch =
    onBenchStarted === undefined
      ? null
      : setInterval(() => {
          if (!existsSync(join(dir, 'out-path'))) return
          clearInterval(watch!)
          onBenchStarted(sig => child.kill(sig))
        }, 20)
  const code = await new Promise<number | null>(done => child.once('close', c => done(c)))
  if (watch !== null) clearInterval(watch)
  assert.ok(existsSync(out), `race wrote --out (stderr: ${stderr})`)
  const doc = JSON.parse(readFileSync(out, 'utf8')) as Race['doc']
  return { code, elapsedMs: Date.now() - started, doc }
}

const benchOutPath = (dir: string): string => readFileSync(join(dir, 'out-path'), 'utf8')

// Each case owns its mkdtemp dir, data dir and port, so the real-process races overlap safely.
describe('arena-race default-engine bench cell stop', { concurrency: true }, () => {
  test('--timeout-sec stops a hung bench child: stopReason wall_clock, temp out removed', async t => {
    const dir = benchShim(t, 'exec sleep 60')
    const r = await race(t, dir, [
      '--engines',
      'default',
      '--apps',
      'hung',
      ...repoOf('hung'),
      '--timeout-sec',
      '1',
    ])
    checkPerfBudget({
      file: import.meta.filename,
      name: 'timeout-sec-stop',
      ms: r.elapsedMs,
      budgetMs: 8_000,
    })
    assert.equal(r.doc.results.length, 1)
    assert.equal(r.doc.results[0]!.stopReason, 'wall_clock')
    assert.equal(r.doc.results[0]!.cellFailed, true)
    assert.equal(existsSync(benchOutPath(dir)), false)
  })

  test('SIGTERM reaches the race while the bench runs: stopReason signal, exit 1', async t => {
    const dir = benchShim(t, 'exec sleep 60')
    const r = await race(
      t,
      dir,
      ['--engines', 'default', '--apps', 'hung', ...repoOf('hung')],
      signal => signal('SIGTERM'),
    )
    checkPerfBudget({
      file: import.meta.filename,
      name: 'sigterm-stop',
      ms: r.elapsedMs,
      budgetMs: 8_000,
    })
    assert.equal(r.code, 1, 'an interrupted race exits 1')
    assert.equal(r.doc.results[0]!.stopReason, 'signal')
  })

  test('URL target: bench out path is one sanitized /tmp segment, parsed, then removed', async t => {
    const result = {
      confirmedCount: 2,
      nonAuthzConfirmedCount: 0,
      distinct2xxOps: 5,
      twoXxRate: 0.5,
      turnsUsed: 3,
      spendUsd: 0.25,
      elapsedSec: 1,
      stopReason: 'budget',
    }
    const dir = benchShim(t, `printf '%s' '${JSON.stringify(result)}' > "$OUT"`)
    const target = await listenDisposable(t, (_req, res) => res.end('ok'))
    const url = `${target.origin}/app/x`
    const r = await race(t, dir, ['--engines', 'default', '--apps', url, ...repoOf(url)])
    const outPath = benchOutPath(dir)
    assert.equal(dirname(outPath), '/tmp', `sanitized out path ${outPath}`)
    assert.ok(outPath.endsWith(`-default-http___127.0.0.1_${target.port}_app_x.json`), outPath)
    assert.equal(existsSync(outPath), false, 'bench out removed after the cell')
    assert.equal(r.doc.results[0]!.confirmedCount, 2)
    assert.equal(r.doc.results[0]!.stopReason, 'budget')
  })
})

// Remote cells run as `ssh <node> -- <argv>`: ssh space-joins the argv and the remote shell re-splits it, so the
// real `sshArgv` output fed through a real `sh -c` must reach the process as the exact original argv.
test('every remote bench argv element survives the remote shell re-split verbatim', () => {
  const argv = [
    'printf',
    '%s\\n',
    '--profile-filter',
    'OpenRouter DeepSeek V4.1 Flash',
    '--playback-cassettes',
    "/runs/it's here/*.har",
    '--repo-dir',
    '/src/app a; echo pwned $HOME `id`',
    '',
  ]
  const [bin, node, sep, remote, ...rest] = sshArgv('node-a', argv)
  assert.deepEqual([bin, node, sep, rest], ['ssh', 'node-a', '--', []])
  const r = spawnSync('sh', ['-c', remote!], { encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  assert.deepEqual(r.stdout.split('\n').slice(0, -1), argv.slice(2))
})
