/**
 * A pool-placed R3-05 reviewer session's files come back whole however large the session's output is
 * (scripts/lib/kernel-post-review-pool-session.mts, kernel-post-review-node-session.mts):
 *   - the node sends stdout / dispatch log / verdict as bounded part lines plus ONE small frame, so a multi-MB
 *     transcript is more lines, never one giant line, and the host's log holds every byte;
 *   - a part lost or garbled in transit (or a cut frame) is a typed infra fault (`session_<kind>`), never a verdict;
 *   - the transport that carries it (pool-remote-run `spawnStreamingPromise`, `remote-exec --json` puts the job's
 *     stdout on the same sink as its stderr lines) never splices a stderr line into a stdout line spanning pipe chunks.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { type TestContext, test } from 'node:test'
import { runPooledRedblue } from '../scripts/lib/kernel-post-review-pool-session.mts'
import { SESSION_FRAME, SESSION_PART } from '../scripts/lib/kernel-post-review-node-session.mts'
import { schedulerPool, type VerifierPool } from '../scripts/lib/post-land-pool-verifier.mts'
import { spawnStreamingPromise } from '../scripts/lib/pool-remote-run.mts'

const ROOT = resolve(import.meta.dirname, '..')
const FAKE_POOL = join(ROOT, 'tests', 'helpers', 'fake-pool-scheduler.mts')
/** The stand-in session's stdout: one newline-free line of several MB, a multi-byte char, then a closing marker. */
const BIG_LINE_CHARS = 3 << 20
const TAIL = 'é-END-OF-SESSION-OUTPUT'

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-kr-large-out-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const wt = join(dir, 'wt')
  const env = {
    ...process.env,
    ...{ GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid', GIT_COMMITTER_NAME: 't' },
    ...{ GIT_COMMITTER_EMAIL: 't@example.invalid', GIT_CONFIG_GLOBAL: '/dev/null' },
    GIT_CONFIG_NOSYSTEM: '1',
    HOME: dir,
    KOVO_CYBER_ENV_FILE: join(dir, 'absent-cyber.env'),
    KOVO_REDBLUE_DISPATCH_BIN: join(dir, 'stand-in.mjs'),
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: wt, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  mkdirSync(join(wt, 'tests'), { recursive: true })
  git('init', '-q', '-b', 'main')
  writeFileSync(join(wt, 'tests/kernel-property-fn-fp-fuzzer.test.ts'), '')
  writeFileSync(join(wt, 'kernel.txt'), 'v0\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  writeFileSync(join(wt, 'kernel.txt'), 'v1\n')
  git('commit', '-q', '-am', 'kernel change')
  const head = git('rev-parse', 'HEAD')
  // The session: a huge unterminated stdout line, then a failed exit (no verdict; one session is enough).
  writeFileSync(
    env.KOVO_REDBLUE_DISPATCH_BIN,
    `process.stdout.write('x'.repeat(${BIG_LINE_CHARS}) + ${JSON.stringify(TAIL)})\nprocess.exitCode = 1\n`,
  )
  const logDir = join(dir, 'logs')
  const argv = [
    ...['--worktree', wt, '--base', base, '--bypass-id', 'k-large-out', '--max-rounds', '1'],
    ...['--max-fuzz-fixes', '0', '--fuzz-attested', head, '--log-dir', logDir],
  ]
  return { env, argv, logDir, pool: { ...schedulerPool(wt, FAKE_POOL), env } }
}

/** A pool whose remote-exec output is rewritten in transit (a lost or cut line). */
function mangled(pool: VerifierPool, edit: (stderr: string) => string): VerifierPool {
  return {
    ...pool,
    scheduler: async args => {
      const r = await pool.scheduler(args)
      return args[0] === 'remote-exec' ? { ...r, stderr: edit(r.stderr) } : r
    },
  }
}

/**
 * The dispatch host's own HOME, as the fake pool's children inherit it (runChild spawns with process.env): a
 * `~/.local/bin/node` and a mise `node` shim that exit 1 (a host mise config whose shim fails, e.g. on a tool it cannot
 * resolve) and a `~/.config/kovo/anthropic-env.sh` that exits 1. Restored after the test.
 */
function brokenHostHome(t: TestContext) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-kr-host-home-'))
  const failing = '#!/bin/sh\necho "host shim: no version resolved" >&2\nexit 1\n'
  for (const bin of ['.local/bin/node', '.local/share/mise/shims/node']) {
    mkdirSync(dirname(join(home, bin)), { recursive: true })
    writeFileSync(join(home, bin), failing)
    chmodSync(join(home, bin), 0o755)
  }
  mkdirSync(join(home, '.config/kovo'), { recursive: true })
  writeFileSync(join(home, '.config/kovo/anthropic-env.sh'), 'exit 1\n', { mode: 0o600 })
  const prior = process.env.HOME
  process.env.HOME = home
  t.after(() => {
    if (prior === undefined) delete process.env.HOME
    else process.env.HOME = prior
    rmSync(home, { recursive: true, force: true })
  })
}

test('a multi-MB session stdout comes back whole: small frame, bounded part lines, the full log on the host', async t => {
  const { env, argv, logDir, pool } = fixture(t)
  let nodeOutput = ''
  const spy: VerifierPool = {
    ...pool,
    scheduler: async args => {
      const r = await pool.scheduler(args)
      if (args[0] === 'remote-exec') nodeOutput += r.stderr
      return r
    },
  }
  const lines: string[] = []
  const res = await runPooledRedblue({ argv, env, pool: spy, say: l => void lines.push(l) })
  assert.equal(res.transportFault, null, lines.join('\n'))
  assert.ok(
    lines.some(l => l.includes('R305_POOL_REVIEW_SESSION role=')),
    lines.join('\n'),
  )
  // Structure, not a cap: the frame and every part line stay far below the session's own output size.
  const framed = nodeOutput
    .split('\n')
    .filter(l => l.startsWith(`${SESSION_FRAME} `) || l.startsWith(`${SESSION_PART} `))
  assert.ok(framed.length > 1)
  for (const l of framed) assert.ok(l.length < BIG_LINE_CHARS / 100, `line of ${l.length} chars`)
  const logs = readdirSync(logDir).filter(f => f.endsWith('.stdout.log'))
  assert.ok(logs.length > 0, readdirSync(logDir).join(','))
  const log = readFileSync(join(logDir, logs[0]!), 'utf8')
  assert.ok(
    log.includes(`${'x'.repeat(BIG_LINE_CHARS)}${TAIL}`),
    `host log has ${log.length} chars`,
  )
})

test('a session part lost in transit is a typed infra fault, never a verdict', async t => {
  const { env, argv, pool } = fixture(t)
  let dropped = false
  const lossy = mangled(pool, stderr =>
    stderr
      .split('\n')
      .filter(l => dropped || !l.startsWith(`${SESSION_PART} `) || !(dropped = true))
      .join('\n'),
  )
  const res = await runPooledRedblue({ argv, env, pool: lossy, say: () => {} })
  assert.equal(dropped, true)
  assert.match(
    res.transportFault ?? '',
    /^session_incomplete_file: session file stdout part 0\/\d+ missing/,
  )
  assert.notEqual(res.exit, 0)
})

test('a frame cut mid-line in transit is a typed infra fault', async t => {
  const { env, argv, pool } = fixture(t)
  const cut = mangled(pool, stderr =>
    stderr
      .split('\n')
      .map(l => (l.startsWith(`${SESSION_FRAME} `) ? l.slice(0, l.length - 12) : l))
      .join('\n'),
  )
  const res = await runPooledRedblue({ argv, env, pool: cut, say: () => {} })
  assert.match(res.transportFault ?? '', /^session_(unparsable|malformed)_frame: /)
})

test('one sink for stdout and stderr lines: a stdout line spanning pipe chunks is never split by a stderr line', async () => {
  // The remote job's shape: a long stdout line written in pieces while the job script prints stderr lines
  // (the `\n<marker>` after the session ends) — remote-exec --json passes both to its one stderr.
  const child = `
const piece = 'y'.repeat(64 * 1024)
let n = 0
const step = () => {
  if (n === 0) process.stdout.write('BEGIN ')
  if (n < 24) { process.stdout.write(piece); process.stderr.write('\\nMARK\\n'); n++; setTimeout(step, 1); return }
  process.stdout.write(' END\\n')
}
step()
`
  let sink = ''
  const shared = { write: (c: string | Uint8Array) => void (sink += String(c)) }
  const swallowed: string[] = []
  const res = await spawnStreamingPromise(process.execPath, ['-e', child], {
    stdout: shared,
    stderr: shared,
    onStderrLine: line => (line === 'MARK' ? Boolean(swallowed.push(line)) : false),
  })
  assert.equal(res.code, 0)
  assert.equal(swallowed.length, 24)
  const big = sink.split('\n').filter(l => l.startsWith('BEGIN '))
  assert.equal(big.length, 1)
  assert.equal(big[0], `BEGIN ${'y'.repeat(24 * 64 * 1024)} END`)
})

test('the fake node never runs on the dispatch host HOME: a failing host node shim or anthropic-env.sh is not its node', async t => {
  brokenHostHome(t)
  const { env, argv, pool } = fixture(t)
  const lines: string[] = []
  const res = await runPooledRedblue({ argv, env, pool, say: l => void lines.push(l) })
  assert.equal(res.transportFault, null, lines.join('\n'))
  assert.ok(
    lines.some(l => l.includes('R305_POOL_REVIEW_SESSION role=')),
    lines.join('\n'),
  )
})

test('a node session driver that exits nonzero names its own stderr in the fault, never the framed payload', async t => {
  const { env, argv, pool } = fixture(t)
  const failed = mangled(pool, stderr =>
    [
      '[r305-node-session] fatal: Error: boom',
      ...stderr.split('\n').map(l => (l.endsWith(' rc=0') ? `${l.slice(0, -1)}1` : l)),
    ].join('\n'),
  )
  const res = await runPooledRedblue({ argv, env, pool: failed, say: () => {} })
  assert.match(
    res.transportFault ?? '',
    /^node session driver exited 1 on fake-node-1: .*\[r305-node-session\] fatal: Error: boom/,
  )
  assert.ok(!res.transportFault?.includes(SESSION_PART), res.transportFault?.slice(0, 400))
  assert.ok(!res.transportFault?.includes(SESSION_FRAME), res.transportFault?.slice(0, 400))
  assert.notEqual(res.exit, 0)
})
