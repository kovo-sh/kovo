import assert from 'node:assert/strict'
import {
  execFile,
  execFileSync,
  type ChildProcess,
  type ExecFileException,
} from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { createInterface } from 'node:readline'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const mergeStream = fileURLToPath(new URL('../scripts/merge-stream.sh', import.meta.url))
const scratchPrefix = fileURLToPath(new URL('../.kovo-merge-stream-test-', import.meta.url))
const traceGate = 'printf "%s %s\n" "$KOVO_GATE_BASE_REF" "$(git rev-parse HEAD)" >> "$GATE_TRACE"'

function setup(t: TestContext) {
  const scratch = mkdtempSync(scratchPrefix)
  t.after(() => rmSync(scratch, { recursive: true, force: true }))
  const repo = join(scratch, 'repo')
  const shims = join(scratch, 'bin')
  const scheduler = join(scratch, 'scheduler.mjs')
  const poolTrace = join(scratch, 'pool-trace')
  const gateTrace = join(scratch, 'gate-trace')
  const lock = join(repo, '.git', 'kovo-dispatch-merge.lock')
  mkdirSync(repo)
  mkdirSync(shims)
  writeFileSync(poolTrace, '')
  writeFileSync(gateTrace, '')

  const env = Object.fromEntries(
    Object.entries(process.env).filter(([key]) => !/^(?:_?KOVO_|GIT_)/.test(key)),
  )
  Object.assign(env, {
    CI: '0',
    GITHUB_ACTIONS: 'false',
    GATE_TRACE: gateTrace,
    POOL_TRACE: poolTrace,
    HEADROOM_FIXTURE: scratch,
    REAL_AWK: execFileSync('sh', ['-c', 'command -v awk'], { encoding: 'utf8' }).trim(),
    PATH: `${shims}:${process.env.PATH}`,
    TMPDIR: scratch,
    KOVO_GATE_STATE_DIR: scratch,
    KOVO_MERGE_LOCK_WAIT_SEC: '3',
    KOVO_POOL_SCHEDULER_BIN: scheduler,
    KOVO_NO_REMOTE_SYNC: '1',
  })
  writeFileSync(join(scratch, 'loadavg'), '2.00 2.00 2.00 1/1 1\n')
  writeFileSync(join(scratch, 'meminfo'), 'MemAvailable: 12582912 kB\n')
  writeFileSync(join(shims, 'nproc'), '#!/bin/sh\necho 4\n', { mode: 0o755 })
  writeFileSync(
    join(shims, 'awk'),
    `#!/bin/bash
if [[ "\${@: -2:1}" == /proc/loadavg && "\${@: -1}" == /proc/meminfo ]]; then
  set -- "\${@:1:$#-2}" "$HEADROOM_FIXTURE/loadavg" "$HEADROOM_FIXTURE/meminfo"
fi
exec "$REAL_AWK" "$@"
`,
    { mode: 0o755 },
  )
  writeFileSync(
    scheduler,
    String.raw`import { appendFileSync } from 'node:fs'
const [command, ...args] = process.argv.slice(2)
if (command === 'pick') {
  appendFileSync(process.env.POOL_TRACE, 'pick\n')
  console.log(JSON.stringify({ action: 'place', local: false, host: 'kovo-worker-1' }))
} else if (command === 'remote-gate') {
  appendFileSync(process.env.POOL_TRACE, args.slice(0, 2).join(' ') + '\n')
} else {
  process.exitCode = 2
}
`,
  )

  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, env, encoding: 'utf8' }).trim()
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 'Merge gate fixture')
  git('config', 'user.email', 'merge-gate@example.com')
  git('config', 'core.hooksPath', '.no-hooks')
  const base = git('commit-tree', git('write-tree'), '-m', 'main')
  git('update-ref', 'refs/heads/main', base)
  git('update-ref', '--no-deref', 'HEAD', base)
  for (const branch of ['first', 'second']) {
    writeFileSync(join(repo, branch), branch)
    git('add', branch)
    git(
      'update-ref',
      `refs/heads/${branch}`,
      git('commit-tree', git('write-tree'), '-p', base, '-m', branch),
    )
    git('rm', '-fq', branch)
  }

  function run(branch: string, mode: string, gate = traceGate, overrides: NodeJS.ProcessEnv = {}) {
    const args = [
      mergeStream,
      branch,
      '--remote-gate',
      mode,
      '--gate-cmd',
      gate,
      '--verbose',
      '--json',
      '--skip-ci-check',
      '--skip-kernel-review',
      '--no-warm-slot',
    ]
    let child!: ChildProcess
    const done = new Promise<{ error: ExecFileException | null; stdout: string; stderr: string }>(
      resolve => {
        child = execFile(
          'bash',
          args,
          { cwd: repo, env: { ...env, ...overrides }, timeout: 4000 },
          (error, stdout, stderr) => resolve({ error, stdout, stderr }),
        )
      },
    )
    t.after(() => {
      child.stdin?.end()
      child.kill()
    })
    return { child, done }
  }

  return { base, git, run, gateTrace, poolTrace, lock }
}

async function waitForStderr(child: ChildProcess, pattern: RegExp) {
  const lines = createInterface({ input: child.stderr! })
  try {
    for await (const line of lines) {
      if (pattern.test(line)) return
    }
    assert.fail(`merge-stream exited before emitting ${pattern}`)
  } finally {
    lines.close()
  }
}

test(
  'auto gates locally with headroom and uses the remote pool when local-first is disabled',
  { timeout: 4500 },
  async t => {
    const { base, git, run, gateTrace, poolTrace } = setup(t)
    const local = await run('first', 'auto').done
    assert.ifError(local.error)
    assert.equal(
      local.stderr.match(/^merge-stream: gate=local \(local headroom ok\)$/gm)?.length,
      1,
    )
    assert.equal(readFileSync(poolTrace, 'utf8'), '')
    assert.equal(readFileSync(gateTrace, 'utf8'), `${base} ${git('rev-parse', 'first')}\n`)

    const remote = await run('second', 'auto', 'exit 9', { KOVO_GATE_LOCAL_FIRST: '0' }).done
    assert.ifError(remote.error)
    assert.doesNotMatch(remote.stderr, /gate=local/)
    assert.equal(readFileSync(poolTrace, 'utf8'), 'pick\n--host kovo-worker-1\n')
    assert.equal(git('show', 'main:second'), 'second')
  },
)

test('concurrent main merges gate once each on successive bases', { timeout: 4500 }, async t => {
  const { base, git, run, gateTrace, lock } = setup(t)
  const first = run('first', 'local', `${traceGate}; echo 'gate ready'; read -r release`)
  const firstReady = waitForStderr(first.child, /^gate ready$/)
  const firstSha = git('rev-parse', 'first')
  let second: ReturnType<typeof run>
  try {
    await firstReady
    second = run('second', 'local')
    await waitForStderr(second.child, /waiting for merge lock/)
    assert.equal(readFileSync(gateTrace, 'utf8'), `${base} ${firstSha}\n`)
  } finally {
    first.child.stdin?.end('release\n')
  }

  const results = await Promise.all([first.done, second.done])
  for (const result of results) {
    assert.ifError(result.error)
    assert.doesNotMatch(result.stderr, /BASE_MOVED/)
    assert.equal(JSON.parse(result.stdout).status, 'PASS')
  }
  const main = git('rev-parse', 'main')
  assert.equal(readFileSync(gateTrace, 'utf8'), `${base} ${firstSha}\n${firstSha} ${main}\n`)
  assert.equal(git('show', 'main:first'), 'first')
  assert.equal(git('show', 'main:second'), 'second')
  assert.equal(existsSync(lock), false)
})

test(
  'a failed gate releases the merge lock for the next main merge',
  { timeout: 4500 },
  async t => {
    const { base, git, run, lock } = setup(t)
    const failed = await run('first', 'local', 'exit 7').done
    assert.equal(failed.error?.code, 7)
    assert.equal(JSON.parse(failed.stdout).status, 'GATE_FAILED')
    assert.equal(git('rev-parse', 'main'), base)
    assert.equal(existsSync(lock), false)

    const next = await run('second', 'local').done
    assert.ifError(next.error)
    assert.equal(git('rev-parse', 'main'), git('rev-parse', 'second'))
  },
)
