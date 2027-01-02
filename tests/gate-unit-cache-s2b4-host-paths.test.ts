/**
 * GATE-CACHE-S2b-4 twins (`scripts/lib/gate-unit-cache-host-paths.mts`): each a real traced unit root over a synthetic
 * checkout (`tests/helpers/gate-unit-tracer-fixture.ts`), cacheable twin beside its fail-closed twin.
 *
 *   git:       a temp repo under the unit's own scratch (a `~/.cache/kovo/tmp`-style root), driven with `-C` from the
 *              checkout cwd, `/dev/null` config paths and a revision range, is cacheable; git against a repo the unit
 *              did not create (directly or through `..`) taints.
 *   flock:     the fd form is cacheable; the command form taints.
 *   /proc:     `/proc/meminfo`, `/proc/self/*` runtime leaves and the keyed `/proc/version` are cacheable;
 *              `/proc/1/environ`, `/proc/self/environ` and `/etc/hosts` taint.
 *   /dev/shm:  a mount-point probe plus the unit's own `/dev/shm` temp dir is cacheable; listing `/dev/shm` or reading
 *              a file the unit did not create there taints.
 *   fd links:  `/proc/self/fd/<n>/<file>` is classified as the file the descriptor points at.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'

import { admitFlock, hostPath } from '../scripts/lib/gate-unit-cache-host-paths.mts'
import { ownedDirPrefix } from '../src/server/runtime/sandbox/owned-shm-dir.ts'
import { entries, twin, type Twin } from './helpers/gate-unit-tracer-fixture.ts'

const scratch = mkdtempSync(join(tmpdir(), 'gate-unit-s2b4-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const LINUX_PROC = existsSync('/proc/self/stat') && existsSync('/proc/version')
const SHM = existsSync('/dev/shm')
const FLOCK = spawnSync('flock', ['--version']).status === 0

/** A cacheable twin: the first run records, the second (nothing changed) is a hit. */
function assertCacheable(t: Twin, env: Readonly<Record<string, string>> = {}): void {
  assert.deepEqual(t.run(env), { would: 'miss', reason: 'no_entry' }, t.lines.join('\n'))
  assert.equal(entries(t).length, 1)
  assert.equal(t.run(env).would, 'hit', t.lines.join('\n'))
}

// A runner-style scratch root (`$KOVO_TMPDIR`, by default `~/.cache/kovo/tmp`), shaped like it under the test's tmp.
const kovoTmp = join(scratch, '.cache', 'kovo', 'tmp')
mkdirSync(kovoTmp, { recursive: true })
const GIT_ENV = `{ ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' }`

test('git: a temp repo the unit made under its scratch root, driven with -C from the checkout cwd, is cacheable', () => {
  const t = twin(
    scratch,
    'git-own',
    `import { execFileSync } from 'node:child_process'
import { mkdtempSync } from 'node:fs'
import { join } from 'node:path'
const repo = mkdtempSync(join(process.env.KOVO_TMPDIR, 'repo-'))
const git = (...a) => execFileSync('git', ['-C', repo, '-c', 'core.hooksPath=/dev/null', ...a], { env: ${GIT_ENV} })
git('init', '-q')
git('-c', 'user.name=a', '-c', 'user.email=a@example.invalid', 'commit', '-q', '--allow-empty', '-m', 'one')
git('log', '--oneline', 'HEAD..HEAD')
`,
  )
  assertCacheable(t, { KOVO_TMPDIR: kovoTmp })
})

test('git: a repo the unit did not create taints, by -C and through a .. escape from its own dir', () => {
  const ext = join(scratch, 'ext-repo')
  execFileSync('git', ['init', '-q', ext])
  const direct = twin(
    scratch,
    'git-ext',
    `import { execFileSync } from 'node:child_process'
execFileSync('git', ['-C', ${JSON.stringify(ext)}, 'status', '--short'])
`,
  )
  assert.deepEqual(direct.run(), { would: 'uncacheable', reason: 'untraced_child:git' })
  const escape = twin(
    scratch,
    'git-escape',
    `import { execFileSync } from 'node:child_process'
import { mkdtempSync } from 'node:fs'
import { join } from 'node:path'
const own = mkdtempSync(join(process.env.KOVO_TMPDIR, 'own-'))
execFileSync('git', ['-C', own, '-C', '../../../../ext-repo', 'status', '--short'])
`,
  )
  assert.deepEqual(escape.run({ KOVO_TMPDIR: kovoTmp }), {
    would: 'uncacheable',
    reason: 'untraced_child:git',
  })
  assert.deepEqual(entries(direct), [])
})

test(
  'flock: the fd form on a lock the unit opened is cacheable, the command form taints',
  { skip: !FLOCK },
  () => {
    const fdForm = twin(
      scratch,
      'flock-fd',
      `import { spawnSync } from 'node:child_process'
import { mkdtempSync, openSync } from 'node:fs'
import { join } from 'node:path'
const fd = openSync(join(mkdtempSync(join(process.env.KOVO_TMPDIR, 'lock-')), 'l'), 'w')
const r = spawnSync('flock', ['-n', '-E', '75', '3'], { stdio: ['ignore', 'ignore', 'inherit', fd] })
if (r.status !== 0) process.exit(1)
`,
    )
    assertCacheable(fdForm, { KOVO_TMPDIR: kovoTmp })
    const cmdForm = twin(
      scratch,
      'flock-cmd',
      `import { spawnSync } from 'node:child_process'
import { mkdtempSync } from 'node:fs'
import { join } from 'node:path'
spawnSync('flock', [join(mkdtempSync(join(process.env.KOVO_TMPDIR, 'lock-')), 'l'), 'true'])
`,
    )
    assert.deepEqual(cmdForm.run({ KOVO_TMPDIR: kovoTmp }), {
      would: 'uncacheable',
      reason: 'untraced_child:flock',
    })
  },
)

test('admitFlock admits only one descriptor positional; option values are their own tokens', () => {
  for (const ok of [
    ['3'],
    ['-n', '-E', '75', '3'],
    ['-w', '1.5', '-s', '9'],
    ['--wait=2', '-u', '4'],
    ['-x', '3'],
  ]) {
    assert.equal(admitFlock(ok), true, ok.join(' '))
  }
  // More than one positional is util-linux's `<file> <command>` form: a lock file opened relative to cwd + a PATH lookup.
  for (const bad of [
    ['3', '4'],
    ['-n', '3', '4'],
    ['-E', '75', '3', '1'],
    [],
    ['-n'],
    ['-w'],
    ['-w', 'x', '3'],
    ['-w', '5'],
    ['--wait=x', '3'],
    ['lockfile'],
    ['-c', 'true', '3'],
    ['--version'],
  ]) {
    assert.equal(admitFlock(bad), false, bad.join(' '))
  }
})

test(
  '/proc runtime facts are cacheable and /proc/version is keyed by its bytes',
  { skip: !LINUX_PROC },
  () => {
    const t = twin(
      scratch,
      'proc-ok',
      `import { readFileSync, readlinkSync, existsSync } from 'node:fs'
readFileSync('/proc/meminfo')
readFileSync('/proc/self/stat')
readFileSync('/proc/self/status')
readFileSync('/proc/self/cgroup')
readFileSync('/proc/' + process.pid + '/cmdline')
readlinkSync('/proc/self/exe')
if (existsSync('/proc/self/ns/pid')) readlinkSync('/proc/self/ns/pid')
readFileSync('/proc/version')
`,
    )
    assertCacheable(t)
    const [file] = entries(t)
    const path = join(t.cache, 'gate-unit-cache', file as string)
    const entry = JSON.parse(readFileSync(path, 'utf8')) as {
      reads: { kind: string; fact?: string; digest?: string }[]
    }
    const version = createHash('sha256').update(readFileSync('/proc/version')).digest('hex')
    assert.deepEqual(
      entry.reads.filter(r => r.kind === 'host'),
      [{ kind: 'host', fact: '/proc/version', digest: version }],
    )
    // Another kernel build: the stored fact no longer re-derives, so the entry is a miss.
    for (const r of entry.reads) if (r.kind === 'host') r.digest = '0'.repeat(64)
    writeFileSync(path, JSON.stringify(entry))
    assert.deepEqual(t.run(), { would: 'miss', reason: 'read_changed:host:/proc/version' })
  },
)

test(
  '/proc reads of another process, the environ dump, and /etc/hosts stay fail-closed',
  { skip: !LINUX_PROC },
  () => {
    for (const [name, path] of [
      ['proc-pid1', '/proc/1/environ'],
      ['proc-environ', '/proc/self/environ'],
      ['etc-hosts', '/etc/hosts'],
    ] as const) {
      const t = twin(
        scratch,
        name,
        `import { readFileSync } from 'node:fs'
try { readFileSync(${JSON.stringify(path)}) } catch {}
`,
      )
      assert.deepEqual(t.run(), { would: 'uncacheable', reason: `outside_tree:${path}` })
      assert.deepEqual(entries(t), [])
    }
  },
)

test(
  '/dev/shm: a mount-point probe plus the unit own temp dir there is cacheable',
  { skip: !SHM },
  () => {
    const t = twin(
      scratch,
      'shm-own',
      `import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
const root = existsSync('/dev/shm') && statSync('/dev/shm').isDirectory() ? realpathSync('/dev/shm') : null
const dir = mkdtempSync(join(root, 'kovo-s2b4-'))
writeFileSync(join(dir, 'x'), 'x')
readFileSync(join(dir, 'x'))
rmSync(dir, { recursive: true })
`,
    )
    assertCacheable(t)
  },
)

test('/dev/shm: a listing or a file the unit did not create there taints', { skip: !SHM }, () => {
  const foreign = mkdtempSync(ownedDirPrefix('/dev/shm/kovo-s2b4-foreign-'))
  after(() => rmSync(foreign, { recursive: true, force: true }))
  writeFileSync(join(foreign, 'f'), 'f')
  const listing = twin(
    scratch,
    'shm-list',
    `import { readdirSync } from 'node:fs'\nreaddirSync('/dev/shm')\n`,
  )
  assert.deepEqual(listing.run(), { would: 'uncacheable', reason: 'outside_tree:/dev/shm' })
  const file = twin(
    scratch,
    'shm-foreign',
    `import { readFileSync } from 'node:fs'\nreadFileSync(${JSON.stringify(join(foreign, 'f'))})\n`,
  )
  assert.deepEqual(file.run(), {
    would: 'uncacheable',
    reason: `outside_tree:${join(foreign, 'f')}`,
  })
})

test(
  'fd links: /proc/self/fd/<n>/<file> is the file the descriptor points at',
  { skip: !LINUX_PROC },
  () => {
    const t = twin(
      scratch,
      'fd-link',
      `import { openSync, readFileSync } from 'node:fs'
const fd = openSync('data', 'r')
readFileSync('/proc/self/fd/' + fd + '/input.txt')
`,
      { 'data/input.txt': 'one' },
    )
    assert.deepEqual(t.run(), { would: 'miss', reason: 'no_entry' }, t.lines.join('\n'))
    writeFileSync(join(t.root, 'data', 'input.txt'), 'two')
    assert.deepEqual(t.run(), { would: 'miss', reason: 'read_changed:data/input.txt' })
    const closed = twin(
      scratch,
      'fd-closed',
      `import { readFileSync } from 'node:fs'\ntry { readFileSync('/proc/self/fd/9999/x') } catch {}\n`,
    )
    assert.deepEqual(closed.run(), {
      would: 'uncacheable',
      reason: 'outside_tree:/proc/self/fd/9999/x',
    })
  },
)

test('hostPath: probes vs contents, own pid vs another pid', () => {
  assert.deepEqual(hostPath('/dev/shm', 42, 'probe'), { kind: 'runtime' })
  assert.deepEqual(hostPath('/dev/shm', 42, 'read'), { kind: 'none' })
  assert.deepEqual(hostPath('/dev/shm/sem.x', 42, 'probe'), { kind: 'none' })
  assert.deepEqual(hostPath('/proc/42/stat', 42, 'read'), { kind: 'runtime' })
  assert.deepEqual(hostPath('/proc/43/stat', 42, 'read'), { kind: 'none' })
  assert.deepEqual(hostPath('/proc/self/root/etc/hosts', 42, 'read'), { kind: 'none' })
  assert.deepEqual(hostPath('/proc/self/fd/7/a/b', 42, 'read'), {
    kind: 'link',
    link: '/proc/self/fd/7',
    rest: 'a/b',
  })
})
