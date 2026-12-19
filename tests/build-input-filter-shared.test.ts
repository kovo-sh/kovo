/**
 * build/ stamp reuse reads ONE build-input classifier (scripts/lib/build-inputs.mts) on every path: merge-stream.sh
 * build_stamp_matches (bash, via the CLI), merge-batch-build-cache buildReusable (TS), the remote gate link lines
 * (remote-bundle-fetch.mts, sh). A server-only change (src/server/**, src/actions*.ts) is bundled into the SSR
 * build, so it must invalidate a stamped build/ everywhere; a docs-only diff still reuses it.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPTS = join(REPO_ROOT, 'scripts')
const SHARED = join(SCRIPTS, 'lib', 'build-inputs.mts')
const lib = (f: string) => import(pathToFileURL(join(SCRIPTS, 'lib', f)).href)
const { BUILD_INPUT_RE_SRC, isBuildInputPath } = await lib('build-inputs.mts')
const { remoteSharedBuildLinkLines } = await lib('remote-bundle-fetch.mts')
const { buildReusable } = await lib('merge-batch-build-cache.mts')
const { resolveKovoTmpDir } = await lib('kovo-tmpdir.mjs')

const ROOT = realpathSync(mkdtempSync(join(resolveKovoTmpDir(), 'build-input-filter-')))
after(() => rmSync(ROOT, { recursive: true, force: true }))

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, ...args], { env: GIT_ENV, encoding: 'utf8' }).trim()

/** A repo with a stamped build/ at `base` and one child commit of `base` per changed file. */
function fixture(files: readonly string[]) {
  const repo = join(ROOT, 'repo')
  mkdirSync(repo)
  git(repo, 'init', '-q', '-b', 'main')
  writeFileSync(join(repo, '.gitignore'), '/build/\n/wt-*/\n')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-qm', 'base')
  const base = git(repo, 'rev-parse', 'HEAD')
  const tips = new Map<string, string>()
  for (const f of files) {
    git(repo, 'checkout', '-q', '--detach', base)
    mkdirSync(dirname(join(repo, f)), { recursive: true })
    writeFileSync(join(repo, f), `// ${f}\n`)
    git(repo, 'add', '-A')
    git(repo, 'commit', '-qm', `edit ${f}`)
    tips.set(f, git(repo, 'rev-parse', 'HEAD'))
  }
  git(repo, 'checkout', '-q', '--detach', base)
  mkdirSync(join(repo, 'build', 'server'), { recursive: true })
  mkdirSync(join(repo, 'build', 'client'))
  writeFileSync(join(repo, 'build', 'server', 'server.js'), '//\n')
  writeFileSync(join(repo, 'build', '.kovo-build-sha'), `${base}\n`)
  return { repo, base, tips }
}

/** merge-stream.sh's own classifier + stamp check, sourced verbatim into a real bash process. */
function mergeStreamStampMatches(repo: string, sha: string, scriptDir = SCRIPTS) {
  const src = readFileSync(join(SCRIPTS, 'merge-stream.sh'), 'utf8')
  const fn = (name: string) => {
    const m = new RegExp(`^${name}\\(\\) \\{\\n[\\s\\S]*?^\\}\\n`, 'm').exec(src)
    assert.ok(m, `merge-stream.sh defines ${name}()`)
    return m[0]
  }
  const v = (name: string) => {
    const m = new RegExp(`^${name}=.*$`, 'm').exec(src)
    assert.ok(m, `merge-stream.sh defines ${name}`)
    return m[0]
  }
  const script = [
    'set -euo pipefail',
    `REPO_ROOT=${JSON.stringify(repo)}`,
    `SCRIPT_DIR=${JSON.stringify(scriptDir)}`,
    v('BUILD_INPUT_RE'),
    v('BUILD_STAMP_NAME'),
    fn('diff_touches_build_input'),
    fn('build_stamp_matches'),
    `if build_stamp_matches "$REPO_ROOT/build" ${sha}; then echo reuse; else echo rebuild; fi`,
  ].join('\n')
  const r = spawnSync('bash', ['-c', script], { cwd: repo, encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  return { verdict: r.stdout.trim(), stderr: r.stderr }
}

/** The remote gate link lines (pool-scheduler) run by sh against a gate worktree of `sha`. */
function remoteGateLinks(repo: string, base: string, sha: string) {
  const wt = join(repo, `wt-${sha.slice(0, 8)}`)
  git(repo, 'worktree', 'add', '-q', '--detach', wt, sha)
  const script = ['set -eu', ...remoteSharedBuildLinkLines()].join('\n')
  const r = spawnSync('sh', ['-c', script], {
    encoding: 'utf8',
    env: { ...process.env, REMOTE_REPO: repo, WT: wt, SHA: sha, BASE_SHA: base },
  })
  assert.equal(r.status, 0, r.stderr)
  return existsSync(join(wt, 'build', 'server', 'server.js')) ? 'reuse' : 'rebuild'
}

describe('one shared build-input classifier for build/ stamp reuse', () => {
  const INVALIDATING = [
    'src/server/x.ts',
    'src/actions.ts',
    'src/actions-triage.ts',
    'src/routes/r.tsx',
    'package-lock.json',
  ]
  const REUSING = ['docs/a.md', 'scripts/x.mjs', 'tests/y.test.ts']

  it('the CLI prints exactly the exported ERE (bash and TS read the same pattern)', () => {
    const out = execFileSync(process.execPath, [SHARED, '--ere'], { encoding: 'utf8' }).trim()
    assert.equal(out, BUILD_INPUT_RE_SRC)
    for (const f of INVALIDATING) assert.equal(isBuildInputPath(f), true, f)
    for (const f of REUSING) assert.equal(isBuildInputPath(f), false, f)
  })

  it('server/action diffs invalidate the stamp on the bash, TS and remote-gate paths; docs-only diffs reuse', () => {
    const { repo, base, tips } = fixture([...INVALIDATING, ...REUSING])
    for (const [file, tip] of tips) {
      const want = INVALIDATING.includes(file) ? 'rebuild' : 'reuse'
      assert.equal(mergeStreamStampMatches(repo, tip).verdict, want, `merge-stream.sh: ${file}`)
      assert.equal(
        buildReusable(repo, base, tip).ok ? 'reuse' : 'rebuild',
        want,
        `merge-batch: ${file}`,
      )
      assert.equal(remoteGateLinks(repo, base, tip), want, `remote gate: ${file}`)
    }
  })

  it('merge-stream.sh fails closed (rebuild) when the shared classifier is unreadable', () => {
    rmSync(join(ROOT, 'repo'), { recursive: true, force: true })
    const { repo, tips } = fixture(['docs/a.md'])
    const empty = join(ROOT, 'no-scripts')
    mkdirSync(empty)
    const r = mergeStreamStampMatches(repo, tips.get('docs/a.md') as string, empty)
    assert.equal(r.verdict, 'rebuild')
    assert.match(r.stderr, /every change counts as a build input/)
  })

  it('drift guard: no scripts/ file defines its own build-input regex literal', () => {
    const offenders: string[] = []
    const walk = (dir: string) => {
      for (const e of readdirSync(dir, { withFileTypes: true })) {
        const p = join(dir, e.name)
        if (e.isDirectory()) {
          if (e.name !== 'node_modules') walk(p)
          continue
        }
        if (!/\.(sh|bash|mjs|mts|ts|js)$/.test(e.name) || p === SHARED) continue
        readFileSync(p, 'utf8')
          .split('\n')
          .forEach((line, i) => {
            const legacy = /UI_BUILD_INPUT|src\\?\/\((?:components|routes)/.test(line)
            const ownClassifier =
              /\^\(?(?:\?:)?src\\?\//.test(line) && /vite|package(?:\\*\.|-lock)/.test(line)
            if (legacy || ownClassifier)
              offenders.push(`${relative(REPO_ROOT, p)}:${i + 1}: ${line.trim()}`)
          })
      }
    }
    walk(SCRIPTS)
    assert.deepEqual(
      offenders,
      [],
      'read scripts/lib/build-inputs.mts instead of a local build-input pattern',
    )
    const ms = readFileSync(join(SCRIPTS, 'merge-stream.sh'), 'utf8')
    assert.match(ms, /node "\$\{SCRIPT_DIR\}\/lib\/build-inputs\.mts" --ere/)
    for (const f of [
      'lib/remote-bundle-fetch.mts',
      'lib/merge-batch-build-cache.mts',
      'sync-remote-main.mjs',
    ])
      assert.match(
        readFileSync(join(SCRIPTS, f), 'utf8'),
        /from '\.\/(?:lib\/)?build-inputs\.mts'/,
        f,
      )
  })
})
