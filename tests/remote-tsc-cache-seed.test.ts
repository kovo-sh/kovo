/**
 * Remote job-worktree tsc seed cache (scripts/lib/remote-tsc-cache-seed.mts): the built single-line commands run in a
 * real `sh` against the real scripts/lib/tsc-seed.mts installer/publisher, over two job worktrees whose node_modules
 * resolve to DIFFERENT realpaths (so an install must re-anchor, not byte-copy).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  REMOTE_TSC_SEED_KEEP,
  buildRemoteTscPublishCmd,
  buildRemoteTscSeedCmd,
  remoteTscCachePath,
  type RemoteTscCacheRoot,
} from '../scripts/lib/remote-tsc-cache-seed.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const TSC_SEED_CLI = join(REPO_ROOT, 'scripts', 'lib', 'tsc-seed.mts')
const TS_VERSION = '5.9.9-seedtest'
const SHA_A = 'a'.repeat(40)
const SHA_B = 'b'.repeat(40)

const scratch = mkdtempSync(join(tmpdir(), 'remote-tsc-cache-seed-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

/** A job worktree: tsc-seed CLI at the repo path, node_modules -> its own shared dep tree with `typescript`. */
function makeWorktree(name: string): string {
  const wt = join(scratch, name, 'wt')
  const deps = join(scratch, `${name}-deps`, 'node_modules')
  mkdirSync(join(deps, 'typescript'), { recursive: true })
  writeFileSync(join(deps, 'typescript', 'package.json'), JSON.stringify({ version: TS_VERSION }))
  mkdirSync(join(wt, 'scripts', 'lib'), { recursive: true })
  mkdirSync(join(wt, 'src'), { recursive: true })
  symlinkSync(TSC_SEED_CLI, join(wt, 'scripts', 'lib', 'tsc-seed.mts'))
  symlinkSync(deps, join(wt, 'node_modules'))
  return wt
}

/** The buildinfo tsc would write in `<wt>/.kovo`: one root file + one node_modules file (realpath-relative). */
function writeBuildinfo(wt: string): void {
  mkdirSync(join(wt, '.kovo'), { recursive: true })
  const libRel = `../../../${wt.split('/').at(-2)}-deps/node_modules/typescript/lib/lib.d.ts`
  const info = { version: TS_VERSION, fileNames: [libRel, '../src/a.ts'], program: {} }
  writeFileSync(join(wt, '.kovo', 'tsc.tsbuildinfo'), JSON.stringify(info))
}

function runSh(cmd: string): { code: number | null; stdout: string; stderr: string } {
  assert.ok(!cmd.includes('\n'), 'built command must be a single line')
  const r = spawnSync('sh', ['-c', cmd], { encoding: 'utf8' })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}

function runShAsync(t: TestContext, cmd: string): Promise<{ code: number | null; stdout: string }> {
  return new Promise(resolve => {
    const { child } = spawnDisposable(t, 'sh', ['-c', cmd], {
      stdio: ['ignore', 'pipe', 'inherit'],
    })
    let stdout = ''
    child.stdout?.setEncoding('utf8').on('data', d => (stdout += d))
    child.on('close', code => resolve({ code, stdout }))
  })
}

const rootAt = (path: string): RemoteTscCacheRoot => ({ kind: 'absolute', path })

describe('remote-tsc-cache-seed: per-SHA seed cache for remote job worktrees', () => {
  test('remoteTscCachePath is deterministic and keyed by the sha12', () => {
    assert.equal(
      remoteTscCachePath({ cacheDir: '/c/kovo/', baseSha: SHA_A }),
      `/c/kovo/tsc-seed/${'a'.repeat(12)}.tsbuildinfo`,
    )
    assert.throws(() => remoteTscCachePath({ cacheDir: '/c', baseSha: 'abc123' }), /full lowercase/)
    assert.throws(() => remoteTscCachePath({ cacheDir: 'rel/c', baseSha: SHA_A }), /absolute/)
  })

  test('publish when missing is atomic; seed when cached re-anchors into another worktree', () => {
    const cache = join(scratch, 'cache-roundtrip')
    const a = makeWorktree('job-a')
    const b = makeWorktree('job-b')
    const seed = remoteTscCachePath({ cacheDir: cache, baseSha: SHA_A })

    const miss = runSh(
      buildRemoteTscSeedCmd({ remoteWorktreeDir: b, cacheRoot: rootAt(cache), baseSha: SHA_A }),
    )
    assert.equal(miss.code, 0, miss.stderr)
    assert.equal(miss.stdout.trim(), 'remote-tsc-seed: miss')
    assert.ok(!existsSync(join(b, '.kovo', 'tsc.tsbuildinfo')))

    const noBuild = runSh(
      buildRemoteTscPublishCmd({ remoteWorktreeDir: b, cacheRoot: rootAt(cache), baseSha: SHA_A }),
    )
    assert.equal(noBuild.stdout.trim(), 'remote-tsc-seed: no_buildinfo')

    writeBuildinfo(a)
    const pub = runSh(
      buildRemoteTscPublishCmd({ remoteWorktreeDir: a, cacheRoot: rootAt(cache), baseSha: SHA_A }),
    )
    assert.equal(pub.code, 0, pub.stderr)
    assert.equal(pub.stdout.trim(), `remote-tsc-seed: published=${seed}`)
    assert.equal(
      readFileSync(seed, 'utf8'),
      readFileSync(join(a, '.kovo', 'tsc.tsbuildinfo'), 'utf8'),
    )
    assert.ok(existsSync(`${seed}.origin.json`))
    assert.equal(readFileSync(`${seed}.sha`, 'utf8').trim(), SHA_A)
    assert.deepEqual(
      readdirSync(dirname(seed)).filter(n => n.includes('.tmp.')),
      [],
      'no tmp leftovers',
    )

    const mtime = statSync(seed).mtimeMs
    const again = runSh(
      buildRemoteTscPublishCmd({ remoteWorktreeDir: a, cacheRoot: rootAt(cache), baseSha: SHA_A }),
    )
    assert.equal(again.stdout.trim(), 'remote-tsc-seed: present')
    assert.equal(statSync(seed).mtimeMs, mtime, 'an existing seed is never overwritten')

    const hit = runSh(
      buildRemoteTscSeedCmd({ remoteWorktreeDir: b, cacheRoot: rootAt(cache), baseSha: SHA_A }),
    )
    assert.equal(hit.code, 0, hit.stderr)
    assert.equal(hit.stdout.trim(), `remote-tsc-seed: installed=${seed}`)
    const installed = JSON.parse(readFileSync(join(b, '.kovo', 'tsc.tsbuildinfo'), 'utf8')) as {
      fileNames: string[]
    }
    assert.deepEqual(installed.fileNames, [
      '../../../job-b-deps/node_modules/typescript/lib/lib.d.ts',
      '../src/a.ts',
    ])
  })

  test('a seed from another TypeScript version is rejected, never installed', () => {
    const cache = join(scratch, 'cache-tsver')
    const a = makeWorktree('job-tsver-a')
    const b = makeWorktree('job-tsver-b')
    writeBuildinfo(a)
    runSh(
      buildRemoteTscPublishCmd({ remoteWorktreeDir: a, cacheRoot: rootAt(cache), baseSha: SHA_A }),
    )
    writeFileSync(
      join(scratch, 'job-tsver-b-deps', 'node_modules', 'typescript', 'package.json'),
      JSON.stringify({ version: '9.0.0' }),
    )
    const r = runSh(
      buildRemoteTscSeedCmd({ remoteWorktreeDir: b, cacheRoot: rootAt(cache), baseSha: SHA_A }),
    )
    assert.equal(r.code, 0)
    assert.equal(r.stdout.trim(), 'remote-tsc-seed: rejected')
    assert.match(r.stderr, /ts_version_mismatch/)
    assert.ok(!existsSync(join(b, '.kovo', 'tsc.tsbuildinfo')))
  })

  test('the cache keeps only the newest REMOTE_TSC_SEED_KEEP seeds (with their sidecars)', () => {
    const cache = join(scratch, 'cache-prune')
    const dir = join(cache, 'tsc-seed')
    mkdirSync(dir, { recursive: true })
    const total = REMOTE_TSC_SEED_KEEP + 2
    const names: string[] = []
    for (let i = 0; i < total; i++) {
      const name = `${i.toString(16).padStart(12, '0')}.tsbuildinfo`
      names.push(name)
      for (const suffix of ['', '.origin.json', '.sha']) {
        writeFileSync(join(dir, `${name}${suffix}`), '{}')
        utimesSync(join(dir, `${name}${suffix}`), 1_000 + i, 1_000 + i)
      }
    }
    writeFileSync(join(dir, 'unrelated.tsbuildinfo'), '{}')
    const wt = makeWorktree('job-prune')
    const r = runSh(
      buildRemoteTscSeedCmd({ remoteWorktreeDir: wt, cacheRoot: rootAt(cache), baseSha: SHA_B }),
    )
    assert.equal(r.code, 0, r.stderr)
    assert.equal(r.stdout.trim(), 'remote-tsc-seed: miss')
    const left = new Set(readdirSync(dir))
    for (const [i, name] of names.entries()) {
      const kept = i >= total - REMOTE_TSC_SEED_KEEP
      for (const suffix of ['', '.origin.json', '.sha'])
        assert.equal(left.has(`${name}${suffix}`), kept, `${name}${suffix}`)
    }
    assert.ok(left.has('unrelated.tsbuildinfo'), 'only <sha12>.tsbuildinfo names are pruned')
  })

  test('hostile worktree paths are quoted, never evaluated; bad inputs fail before any shell', () => {
    const cache = join(scratch, "cache q'$(touch PWNED)")
    const parent = join(scratch, "it's $(touch PWNED) `touch PWNED2` $HOME")
    mkdirSync(parent, { recursive: true })
    const a = makeWorktree(join(parent.slice(scratch.length + 1), 'a'))
    const b = makeWorktree(join(parent.slice(scratch.length + 1), 'b'))
    writeBuildinfo(a)
    const pub = runSh(
      buildRemoteTscPublishCmd({ remoteWorktreeDir: a, cacheRoot: rootAt(cache), baseSha: SHA_A }),
    )
    assert.equal(pub.code, 0, pub.stderr)
    assert.match(pub.stdout, /published=/)
    const hit = runSh(
      buildRemoteTscSeedCmd({ remoteWorktreeDir: b, cacheRoot: rootAt(cache), baseSha: SHA_A }),
    )
    assert.match(hit.stdout, /installed=/, hit.stderr)
    assert.ok(existsSync(join(b, '.kovo', 'tsc.tsbuildinfo')))
    for (const probe of [scratch, process.cwd()])
      for (const n of ['PWNED', 'PWNED2']) assert.ok(!existsSync(join(probe, n)), `${probe}/${n}`)

    const base = { cacheRoot: rootAt(cache), baseSha: SHA_A }
    assert.throws(
      () => buildRemoteTscSeedCmd({ ...base, remoteWorktreeDir: '/x\ny' }),
      /line break/,
    )
    assert.throws(() => buildRemoteTscSeedCmd({ ...base, remoteWorktreeDir: 'wt' }), /absolute/)
    assert.throws(
      () => buildRemoteTscPublishCmd({ ...base, remoteWorktreeDir: a, baseSha: `${SHA_A}; rm` }),
      /full lowercase/,
    )
  })

  test('remote_default cache root resolves KOVO_TSC_CACHE_DIR on the remote side', () => {
    const cmd = buildRemoteTscSeedCmd({
      remoteWorktreeDir: makeWorktree('job-default'),
      cacheRoot: { kind: 'remote_default' },
      baseSha: SHA_A,
    })
    const root = join(scratch, 'remote-root')
    const r = spawnSync('sh', ['-c', cmd], {
      encoding: 'utf8',
      env: { ...process.env, KOVO_TSC_CACHE_DIR: root },
    })
    assert.equal(r.stdout.trim(), 'remote-tsc-seed: miss', r.stderr)
    assert.ok(existsSync(join(root, 'tsc-seed', '.lock')))
  })

  test('concurrent publishes of one SHA serialize on flock: exactly one publisher wins', async t => {
    const cache = join(scratch, 'cache-race')
    const wts = [0, 1, 2, 3].map(i => makeWorktree(`job-race-${i}`))
    for (const wt of wts) writeBuildinfo(wt)
    const results = await Promise.all(
      wts.map(wt =>
        runShAsync(
          t,
          buildRemoteTscPublishCmd({
            remoteWorktreeDir: wt,
            cacheRoot: rootAt(cache),
            baseSha: SHA_A,
          }),
        ),
      ),
    )
    assert.deepEqual(
      results.map(r => r.code),
      [0, 0, 0, 0],
    )
    const outs = results.map(r => r.stdout.trim()).sort()
    assert.equal(outs.filter(o => o.includes('published=')).length, 1, outs.join(' | '))
    assert.equal(outs.filter(o => o === 'remote-tsc-seed: present').length, 3, outs.join(' | '))
    const seed = remoteTscCachePath({ cacheDir: cache, baseSha: SHA_A })
    assert.equal(JSON.parse(readFileSync(seed, 'utf8')).version, TS_VERSION)
  })
})
