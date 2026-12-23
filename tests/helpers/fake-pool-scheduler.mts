/**
 * A `scripts/pool-scheduler.mjs` stand-in for real-process tests (`KOVO_R305_POOL_SCHEDULER_BIN`): the same
 * `pick` / `remote-exec` / `release` CLI, no ssh, no ledger.
 *   - pick: `{ action: 'place', node: 'fake-node-1' }` (`--node-name <n>`: node <n>); KOVO_FAKE_POOL_PICK=wait:<n> answers `{ action: 'wait' }` to
 *     the first n picks (counted in KOVO_FAKE_POOL_LOG) and then places; KOVO_FAKE_POOL_PICK=local places on `local`;
 *   - remote-exec: `git archive <--base-ref>` of `--repo` into a temp dir (the node's clean checkout), `bash -c
 *     <--cmd>` (or `bash <--cmd-file>`) there with the command's stdout + stderr on this process's stderr (the real transport's stream), then
 *     one JSON summary line on stdout. The node is another machine: it runs with its OWN fresh empty `HOME` and this
 *     process's `node` first on `PATH`, never the dispatch host's HOME (the node prelude puts `$HOME/.local/bin` and
 *     `$HOME/.local/share/mise/shims` first on PATH and sources `$HOME/.config/kovo/anthropic-env.sh`: a host's mise
 *     shim or credential file must never decide which `node` the fake node runs or how it exits);
 *   - release: `{ released: true }`.
 * Every invocation's argv is appended as one JSON line to KOVO_FAKE_POOL_LOG (when set), a `--cmd-file` path as its text.
 */
import { spawnSync } from 'node:child_process'
import { appendFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'

const argv = process.argv.slice(2)
const flag = (name: string): string => {
  const at = argv.indexOf(name)
  const v = at >= 0 ? argv[at + 1] : undefined
  if (v === undefined) throw new Error(`fake pool-scheduler: ${argv[0]} needs ${name}`)
  return v
}
// The caller deletes its `--cmd-file` after the run: the log carries that file's text in place of its path.
const logged = argv.map((a, i) => (argv[i - 1] === '--cmd-file' ? readFileSync(a, 'utf8') : a))
if (process.env.KOVO_FAKE_POOL_LOG)
  appendFileSync(process.env.KOVO_FAKE_POOL_LOG, `${JSON.stringify(logged)}\n`)
const out = (v: unknown) => void process.stdout.write(`${JSON.stringify(v)}\n`)

/** Picks so far, this one included (the log line above is already appended). */
const picksSoFar = (): number => {
  const log = process.env.KOVO_FAKE_POOL_LOG
  if (!log)
    throw new Error('fake pool-scheduler: KOVO_FAKE_POOL_PICK=wait:<n> needs KOVO_FAKE_POOL_LOG')
  return readFileSync(log, 'utf8')
    .split('\n')
    .filter(l => l.startsWith('["pick"')).length
}

if (argv[0] === 'pick') {
  const mode = process.env.KOVO_FAKE_POOL_PICK ?? ''
  const waits = mode.startsWith('wait:') ? Number(mode.slice('wait:'.length)) : 0
  if (waits > 0 && picksSoFar() <= waits) out({ action: 'wait', reason: 'pool_saturated' })
  else if (mode === 'local') out({ action: 'place', node: 'local', host: 'local', leaseId: null })
  else {
    const at = argv.indexOf('--node-name') // a pinned pick places on exactly that node
    const node = at >= 0 ? (argv[at + 1] ?? 'fake-node-1') : 'fake-node-1'
    out({ action: 'place', node, host: node, leaseId: null })
  }
} else if (argv[0] === 'release') {
  out({ released: true })
} else if (argv[0] === 'remote-exec') {
  const node = mkdtempSync(join(tmpdir(), 'kovo-fake-node-'))
  const dir = join(node, 'checkout')
  const home = join(node, 'home')
  mkdirSync(dir)
  mkdirSync(home)
  try {
    const archive = spawnSync('git', ['-C', flag('--repo'), 'archive', flag('--base-ref')], {
      maxBuffer: 64 << 20,
    })
    if (archive.status !== 0) throw new Error(`git archive: ${String(archive.stderr)}`)
    spawnSync('tar', ['-x', '-C', dir], { input: archive.stdout })
    // `--cmd-file` runs the file itself: its size never reaches an argv string (MAX_ARG_STRLEN), as over ssh stdin.
    const shell = argv.includes('--cmd-file') ? [flag('--cmd-file')] : ['-c', flag('--cmd')]
    const r = spawnSync('bash', shell, {
      cwd: dir,
      env: {
        ...process.env,
        HOME: home,
        PATH: `${dirname(process.execPath)}:${process.env.PATH ?? ''}`,
      },
      stdio: ['ignore', 2, 2],
    })
    out({ ok: r.status === 0, host: flag('--host') })
  } finally {
    rmSync(node, { recursive: true, force: true })
  }
} else {
  process.stderr.write(`fake pool-scheduler: unsupported ${argv[0]}\n`)
  process.exitCode = 2
}
