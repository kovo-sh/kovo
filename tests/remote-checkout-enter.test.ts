/**
 * scripts/lib/remote-checkout-enter.sh: the one remote checkout-entry primitive (`kovo_checkout_enter`) shared by
 * scripts/sync-remote-main.mjs, scripts/sync-warm-farm.sh and scripts/pool-join.sh.
 *
 * 1. The primitive itself (sourced into `sh`): refusals are typed, discovery is pinned, nothing falls back to $HOME.
 * 2. Real processes against a fake node whose $HOME is itself a git repo (ssh/scp PATH shims run the remote script
 *    locally under that HOME): sync-remote-main.mjs and sync-warm-farm.sh refuse, and HOME's repo keeps its HEAD,
 *    reflog, index, refs and git-dir entries byte for byte.
 * 3. Static guard: every git invocation inside a remote command string of the three scripts runs after
 *    `kovo_checkout_enter` (and never re-targets another dir with `git -C` / `--git-dir` / `GIT_DIR=`).
 * Scratch lives under KOVO_TMPDIR (else ~/.cache/kovo/tmp), never /tmp.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PRIMITIVE = join(REPO_ROOT, 'scripts/lib/remote-checkout-enter.sh')
const SYNC_MAIN = join(REPO_ROOT, 'scripts/sync-remote-main.mjs')
const WARM_FARM = join(REPO_ROOT, 'scripts/sync-warm-farm.sh')
const POOL_JOIN = join(REPO_ROOT, 'scripts/pool-join.sh')
const SCRATCH_ROOT = process.env.KOVO_TMPDIR || join(homedir(), '.cache', 'kovo', 'tmp')
const PRIMITIVE_SH = readFileSync(PRIMITIVE, 'utf8').trimEnd()

const GIT_ENV: NodeJS.ProcessEnv = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
for (const k of [
  'GIT_DIR',
  'GIT_WORK_TREE',
  'GIT_CEILING_DIRECTORIES',
  'GIT_INDEX_FILE',
  'KOVO_COMPUTE_POOL',
  'KOVO_SYNC_REPO',
])
  delete GIT_ENV[k]

function tempDir(t: TestContext): string {
  mkdirSync(SCRATCH_ROOT, { recursive: true })
  const d = mkdtempSync(join(SCRATCH_ROOT, 'remote-checkout-enter-'))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, ...args], {
    env: { ...GIT_ENV, GIT_CEILING_DIRECTORIES: dirname(cwd) },
    encoding: 'utf8',
  }).trim()
function repoWithCommit(dir: string, file = 'README.md'): string {
  mkdirSync(dir, { recursive: true })
  git(dir, 'init', '-q', '-b', 'main')
  writeFileSync(join(dir, file), `${file}\n`)
  git(dir, 'add', '-A')
  git(dir, 'commit', '-q', '-m', `add ${file}`)
  return git(dir, 'rev-parse', 'HEAD')
}
function writeExec(path: string, lines: string[]): void {
  writeFileSync(path, `${lines.join('\n')}\n`)
  chmodSync(path, 0o755)
}

/** Run `kovo_checkout_enter <dir>` in `sh` with HOME=<home>; prints rc / reason / cwd / ceiling. */
function enter(home: string, dir: string) {
  const report = `printf 'rc=%s err=%s pwd=%s ceil=%s\\n' "$rc" "$KOVO_CHECKOUT_ERR" "$(pwd -P)" "$GIT_CEILING_DIRECTORIES"`
  const script = `${PRIMITIVE_SH}\nkovo_checkout_enter "$1"; rc=$?\n${report}`
  const r = spawnSync('sh', ['-c', script, 'sh', dir], {
    env: { ...GIT_ENV, HOME: home, GIT_DIR: join(home, '.git') },
    encoding: 'utf8',
  })
  const kv: Record<string, string> = Object.fromEntries(
    r.stdout
      .trim()
      .split(' ')
      .map(p => [p.slice(0, p.indexOf('=')), p.slice(p.indexOf('=') + 1)]),
  )
  return { rc: kv.rc, err: kv.err, pwd: kv.pwd, ceil: kv.ceil, stderr: r.stderr }
}

describe('remote-checkout-enter: the primitive', () => {
  test('enters a checkout that is its own repo root and pins discovery to it (inherited GIT_DIR dropped)', t => {
    const root = tempDir(t)
    const home = join(root, 'home')
    repoWithCommit(home)
    const repo = join(home, 'guardian-lab', 'repo')
    repoWithCommit(repo)
    const r = enter(home, repo)
    assert.deepEqual([r.rc, r.err, r.pwd, r.ceil], ['0', '', repo, dirname(repo)], r.stderr)
    const bare = join(home, 'bare.git')
    git(home, 'init', '-q', '--bare', bare)
    assert.equal(enter(home, bare).rc, '0', 'a bare repo enters at its git dir')
  })

  test('refusals are typed and never fall back to the enclosing $HOME repo', t => {
    const root = tempDir(t)
    const home = join(root, 'home')
    repoWithCommit(home)
    const nonRepo = join(home, 'guardian-lab', 'repo')
    mkdirSync(nonRepo, { recursive: true })
    const linked = join(home, 'linked')
    symlinkSync(home, linked)
    const gitfile = join(home, 'gitfile')
    mkdirSync(gitfile)
    writeFileSync(join(gitfile, '.git'), `gitdir: ${join(home, '.git')}\n`)
    const sub = join(home, 'sub')
    repoWithCommit(sub)
    const cases: [string, string, string][] = [
      [join(root, 'absent'), '3', 'checkout-missing'],
      [nonRepo, '4', 'checkout-not-repo'],
      [home, '6', 'checkout-contains-home'],
      [`${home}/.`, '6', 'checkout-contains-home'],
      [linked, '6', 'checkout-contains-home'],
      [root, '6', 'checkout-contains-home'],
      [gitfile, '7', 'checkout-toplevel-mismatch'],
      [join(sub, '.git'), '7', 'checkout-toplevel-mismatch'],
    ]
    for (const [dir, rc, err] of cases) {
      const r = enter(home, dir)
      assert.deepEqual([r.rc, r.err], [rc, err], `${dir}: ${r.stderr}`)
      assert.match(r.stderr, new RegExp(`^checkout_enter=${err} dir=`, 'm'))
    }
    assert.equal(
      enter(join(root, 'no-such-home'), nonRepo).err,
      'checkout-contains-home',
      'unresolvable $HOME fails closed',
    )
  })
})

/** A fake node whose $HOME is itself a git repo (commit, reflog, staged index), plus a local source repo on main. */
function homeRepoNode(t: TestContext) {
  const root = tempDir(t)
  const home = join(root, 'node-home')
  repoWithCommit(home, 'dotfile')
  writeFileSync(join(home, 'staged'), 'x\n')
  git(home, 'add', 'staged')
  const local = join(root, 'local')
  repoWithCommit(local, 'package-lock.json')
  const bin = join(root, 'bin')
  mkdirSync(bin)
  const log = join(root, 'calls.log')
  // ssh: drop `-o X` pairs up to `--`, log the host, run the remote command locally under the fake node HOME.
  writeExec(join(bin, 'ssh'), [
    '#!/usr/bin/env bash',
    'while [[ $# -gt 0 && "$1" != "--" ]]; do shift; done; shift',
    `echo "ssh $1" >> ${JSON.stringify(log)}; shift`,
    'HOME="$FAKE_HOME" exec sh -c "$1"',
  ])
  writeExec(join(bin, 'scp'), ['#!/bin/sh', `echo "scp $*" >> ${JSON.stringify(log)}`, 'exit 1'])
  const localHome = join(root, 'local-home')
  mkdirSync(localHome)
  const env: NodeJS.ProcessEnv = {
    ...GIT_ENV,
    HOME: localHome,
    FAKE_HOME: home,
    KOVO_SSH_BIN: join(bin, 'ssh'),
    KOVO_SCP_BIN: join(bin, 'scp'),
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_TMPDIR: join(root, 'scratch'),
    KOVO_SYNC_REPO: local,
  }
  const gitDir = join(home, '.git')
  const sha256 = (p: string) => createHash('sha256').update(readFileSync(p)).digest('hex')
  const snapshot = () => ({
    head: readFileSync(join(gitDir, 'HEAD'), 'utf8'),
    headSha: git(home, 'rev-parse', 'HEAD'),
    reflog: readFileSync(join(gitDir, 'logs', 'HEAD'), 'utf8'),
    index: sha256(join(gitDir, 'index')),
    refs: git(home, 'for-each-ref'),
    gitDirEntries: readdirSync(gitDir).sort(),
    status: git(home, 'status', '--porcelain', '--untracked-files=no'), // the arranged checkout dirs are untracked
  })
  const calls = () => (existsSync(log) ? readFileSync(log, 'utf8').trim().split('\n') : [])
  return { root, home, local, env, snapshot, calls }
}

describe('remote-checkout-enter: a node whose $HOME is a git repo is never synced into', () => {
  test('sync-remote-main.mjs refuses (typed error, query only) and leaves the HOME repo untouched', t => {
    const n = homeRepoNode(t)
    const checkout = join(n.home, 'guardian-lab', 'repo')
    const before = n.snapshot()
    const run = () =>
      spawnSync(
        process.execPath,
        [SYNC_MAIN, '--host', 'fakehost', '--remote-repo', '~/guardian-lab/repo', '--json'],
        {
          env: n.env,
          encoding: 'utf8',
          timeout: 15_000,
        },
      )
    const layouts: [string, () => void, string][] = [
      [
        'non-repo dir under HOME',
        () => mkdirSync(checkout, { recursive: true }),
        'remote_repo_missing',
      ],
      [
        'symlink to HOME',
        () => (rmSync(checkout, { recursive: true }), symlinkSync(n.home, checkout)),
        'remote_checkout_contains_home',
      ],
      [
        'gitfile into HOME/.git',
        () => (
          rmSync(checkout),
          mkdirSync(checkout),
          writeFileSync(join(checkout, '.git'), `gitdir: ${join(n.home, '.git')}\n`)
        ),
        'remote_checkout_toplevel_mismatch',
      ],
    ]
    for (const [label, arrange, error] of layouts) {
      arrange()
      const r = run()
      assert.equal(r.status, 1, `${label}: ${r.stdout}${r.stderr}`)
      const res = JSON.parse(r.stdout)
      assert.deepEqual([res.results[0].status, res.results[0].error], ['ERROR', error], label)
      assert.deepEqual(n.snapshot(), before, `${label}: HOME repo untouched`)
    }
    assert.deepEqual(
      n.calls(),
      ['ssh fakehost', 'ssh fakehost', 'ssh fakehost'],
      'refused at the query: no bundle, no apply',
    )
  })

  test('sync-warm-farm.sh refuses with the typed reason and leaves the HOME repo untouched', t => {
    const n = homeRepoNode(t)
    const checkout = join(n.home, 'guardian-lab', 'repo')
    mkdirSync(checkout, { recursive: true })
    const before = n.snapshot()
    const run = (remoteRepo: string) =>
      spawnSync('bash', [WARM_FARM, '--host', 'kovo-worker-9', '--remote-repo', remoteRepo], {
        cwd: n.local,
        env: n.env,
        encoding: 'utf8',
        timeout: 15_000,
      })
    let r = run('~/guardian-lab/repo')
    assert.equal(r.status, 1, r.stdout + r.stderr)
    assert.match(
      r.stdout,
      /^sync-warm-farm: FAILED host=kovo-worker-9 reason=checkout-not-repo rc=4 /m,
    )
    r = run('~/.')
    assert.match(
      r.stdout,
      /^sync-warm-farm: FAILED host=kovo-worker-9 reason=checkout-contains-home rc=6 /m,
    )
    assert.deepEqual(n.snapshot(), before, 'HOME repo untouched')
    assert.deepEqual(n.calls(), ['ssh kovo-worker-9', 'ssh kovo-worker-9'], 'probe only: no apply')
  })
})

// ---------------------------------------------------------------------------------------------------------------
// Static guard.
// ---------------------------------------------------------------------------------------------------------------

/** A repo-touching git invocation (`git --version` is not one). */
const GIT_CALL_RE = /(?:^|[\s;&|({`!='"])git\s+(?!--version\b)/g
const RETARGET_RE =
  /\bgit\s+(?:-C|--git-dir|--work-tree)\b|--git-dir=|--work-tree=|(?:^|[\s;&|])(?:export\s+)?GIT_(?:DIR|WORK_TREE)=/
const ENTER_CALL = 'kovo_checkout_enter '

/** Violations in one remote command text: a git call before any entry marker, or a git call re-targeted elsewhere. */
function remoteTextViolations(text: string, markers: string[]): string[] {
  const body = text
    .split('\n')
    .filter(l => !l.trimStart().startsWith('#'))
    .join('\n')
  const gitAt = body.search(GIT_CALL_RE)
  if (gitAt < 0) return []
  const out: string[] = []
  const markerAt = Math.min(...markers.map(m => body.indexOf(m)).filter(i => i >= 0))
  if (!(markerAt < gitAt))
    out.push(
      `git before kovo_checkout_enter: ${body.slice(Math.max(0, gitAt - 60), gitAt + 40).trim()}`,
    )
  const retarget = RETARGET_RE.exec(body)
  if (retarget)
    out.push(
      `git re-targeted (${retarget[0]}): ${body.slice(Math.max(0, retarget.index - 40), retarget.index + 40).trim()}`,
    )
  return out
}

type ShWord = { lit: string }
type ShCommand = { name: string; words: ShWord[] }
/** Output-only commands: their arguments are messages, never remote command strings. */
const OUTPUT_COMMANDS = new Set(['emit', 'echo', 'printf', 'fail', 'die_usage'])
const SH_KEYWORDS = new Set([
  'if',
  'then',
  'else',
  'elif',
  'do',
  'while',
  'until',
  '!',
  '{',
  'local',
  'export',
])

/**
 * Quote-aware bash scanner: commands -> words, each word's text with every quoted / unquoted literal kept and every
 * command substitution `$(...)` replaced by a placeholder (its own commands are scanned recursively). Code inside `$()`
 * runs locally; text inside quotes (incl. `\$(` in double quotes) is what gets shipped to the remote shell. Unsupported
 * syntax (heredocs, backticks, unterminated quotes) throws: the guard fails closed instead of skipping text.
 */
function scanShell(src: string): ShCommand[] {
  const commands: ShCommand[] = []
  let i = 0
  const scanCode = (nested: boolean): void => {
    let words: ShWord[] = []
    let word: ShWord | null = null
    let depth = 0
    const endWord = () => {
      if (word) words.push(word)
      word = null
    }
    const endCommand = () => {
      endWord()
      const named = words.filter(
        w => !/^[A-Za-z_][A-Za-z0-9_]*=/.test(w.lit) && !SH_KEYWORDS.has(w.lit),
      )
      if (words.length) commands.push({ name: named[0]?.lit ?? '', words })
      words = []
    }
    const lit = (s: string) => ((word ??= { lit: '' }).lit += s)
    const substitution = () => {
      i += 2
      scanCode(true)
      lit('$(…)')
    }
    while (i < src.length) {
      const c = src[i]
      if (c === '\\') {
        if (src[i + 1] === '\n') i += 2
        else (lit(src[i + 1] ?? ''), (i += 2))
      } else if (c === "'" || (c === '$' && src[i + 1] === "'")) {
        const start = c === '$' ? i + 2 : i + 1
        const end = c === '$' ? findAnsiEnd(start) : src.indexOf("'", start)
        if (end < 0) throw new Error(`unterminated quote at ${start}`)
        lit(src.slice(start, end))
        i = end + 1
      } else if (c === '"') {
        i++
        for (;;) {
          if (i >= src.length) throw new Error('unterminated double quote')
          const d = src[i]
          if (d === '"') break
          if (d === '\\' && '$`"\\\n'.includes(src[i + 1] ?? ''))
            (lit(src[i + 1] === '\n' ? '' : src[i + 1]), (i += 2))
          else if (d === '$' && src[i + 1] === '(') substitution()
          else if (d === '`') throw new Error('backtick substitution is not supported by the guard')
          else (lit(d), i++)
        }
        i++
      } else if (c === '$' && src[i + 1] === '(') substitution()
      else if (c === '`') throw new Error('backtick substitution is not supported by the guard')
      else if (c === '#' && !word) i = src.includes('\n', i) ? src.indexOf('\n', i) : src.length
      else if (src.startsWith('<<<', i)) (lit('<<<'), (i += 3))
      else if (src.startsWith('<<', i)) throw new Error('heredoc is not supported by the guard')
      else if (c === '(') (endCommand(), depth++, i++)
      else if (c === ')') {
        if (nested && depth === 0) {
          endCommand()
          i++
          return
        }
        endCommand()
        depth--
        i++
      } else if (c === '\n' || c === ';' || c === '&' || c === '|') (endCommand(), i++)
      else if (c === ' ' || c === '\t') (endWord(), i++)
      else (lit(c), i++)
    }
    if (nested) throw new Error('unterminated $(...)')
    endCommand()
  }
  const findAnsiEnd = (from: number): number => {
    for (let j = from; j < src.length; j++) {
      if (src[j] === '\\') j++
      else if (src[j] === "'") return j
    }
    return -1
  }
  scanCode(false)
  return commands
}

/** Static guard over one shell script source: violations as human-readable strings. */
function shellGuardViolations(src: string): string[] {
  const commands = scanShell(src)
  const words = commands.filter(c => !OUTPUT_COMMANDS.has(c.name)).flatMap(c => c.words)
  // Entry variables: assignments whose value calls the primitive (`REMOTE_ENTER="...kovo_checkout_enter ..."`).
  const assigned = (w: ShWord) => /^([A-Za-z_][A-Za-z0-9_]*)=/.exec(w.lit)?.[1]
  const refs = (v: string) => [`\${${v}}`, `$${v}`]
  const entryVars = words.filter(w => w.lit.includes(ENTER_CALL)).map(assigned)
  const markers = [ENTER_CALL, ...entryVars.filter((v): v is string => !!v).flatMap(refs)]
  const out: string[] = []
  for (const w of words) {
    const found = remoteTextViolations(w.lit, markers)
    const fragment = assigned(w)
    if (!found.length || !fragment) {
      out.push(...found)
      continue
    }
    // A git fragment variable (`APPLY="git reset ..."`) is legal only when every word splicing it in has entered first
    // (a fragment spliced into another marker-less fragment therefore fails closed).
    out.push(...found.filter(v => !v.startsWith('git before kovo_checkout_enter'))) // re-targeting stays illegal
    for (const user of words.filter(
      u => assigned(u) !== fragment && refs(fragment).some(r => u.lit.includes(r)),
    )) {
      const refAt = Math.min(
        ...refs(fragment)
          .map(r => user.lit.indexOf(r))
          .filter(i => i >= 0),
      )
      const enterAt = Math.min(...markers.map(m => user.lit.indexOf(m)).filter(i => i >= 0))
      if (!(enterAt < refAt))
        out.push(
          `git fragment ${fragment} spliced in before kovo_checkout_enter: ${user.lit.slice(0, 80)}`,
        )
    }
  }
  return out
}

/** Functions of sync-remote-main.mjs whose output is sent over ssh as a remote shell script. */
const JS_REMOTE_BUILDERS = new Set(['buildQueryScript', 'buildApplyScript'])

/** Static guard over sync-remote-main.mjs: every string with a git command lives in a remote builder that enters first. */
function jsGuardViolations(src: string): string[] {
  const sf = ts.createSourceFile(
    'sync-remote-main.mjs',
    src,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.JS,
  )
  const out: string[] = []
  const firstEnter = new Map<string, number>()
  const firstGit = new Map<string, number>()
  const owner = (node: ts.Node): string => {
    for (let p: ts.Node | undefined = node.parent; p; p = p.parent)
      if (ts.isFunctionDeclaration(p)) return p.name?.text ?? '<anonymous>'
    return '<module>'
  }
  const visit = (node: ts.Node): void => {
    if (
      ts.isStringLiteralLike(node) ||
      ts.isTemplateHead(node) ||
      ts.isTemplateMiddle(node) ||
      ts.isTemplateTail(node)
    ) {
      const fn = owner(node)
      const text = node.text
      if (text.includes(ENTER_CALL) && !firstEnter.has(fn)) firstEnter.set(fn, node.getStart())
      if (text.search(GIT_CALL_RE) >= 0) {
        if (!JS_REMOTE_BUILDERS.has(fn))
          out.push(`git command string outside a remote builder (${fn}): ${text.slice(0, 80)}`)
        if (!firstGit.has(fn)) firstGit.set(fn, node.getStart())
        if (RETARGET_RE.test(text)) out.push(`git re-targeted in ${fn}: ${text.slice(0, 80)}`)
      }
    }
    if (ts.isIdentifier(node) && node.text === 'REMOTE_CHECKOUT_ENTER_SH')
      firstEnter.set(`${owner(node)}#fn`, node.getStart())
    ts.forEachChild(node, visit)
  }
  visit(sf)
  for (const [fn, gitAt] of firstGit) {
    if (!JS_REMOTE_BUILDERS.has(fn)) continue // already reported: outside a remote builder
    if (!firstEnter.has(`${fn}#fn`)) out.push(`${fn} does not ship REMOTE_CHECKOUT_ENTER_SH`)
    if (!((firstEnter.get(fn) ?? Infinity) < gitAt))
      out.push(`${fn}: a git command string precedes kovo_checkout_enter`)
  }
  return out
}

describe('remote-checkout-enter: static guard (every remote git call goes through the primitive)', () => {
  test('sync-warm-farm.sh and pool-join.sh: no remote git invocation before kovo_checkout_enter', () => {
    for (const file of [WARM_FARM, POOL_JOIN])
      assert.deepEqual(shellGuardViolations(readFileSync(file, 'utf8')), [], file)
  })

  test('sync-remote-main.mjs: git strings only in remote builders, after the shipped primitive + entry call', async () => {
    assert.deepEqual(jsGuardViolations(readFileSync(SYNC_MAIN, 'utf8')), [])
    // The builders' real output, over every shape: primitive shipped verbatim once, then entry before any git.
    const m = await import(pathToFileURL(SYNC_MAIN).href)
    const sha = 'a'.repeat(40)
    const outputs = [
      m.buildQueryScript({ repoDir: '~/guardian-lab/repo', branch: 'main', tmpDir: '/scratch' }),
    ]
    for (const checkedOut of ['refs/heads/main', 'detached'])
      for (const remoteBundle of ['/s/x.bundle', null])
        for (const drift of [
          [false, false],
          [true, true],
        ])
          outputs.push(
            m.buildApplyScript({
              repoDir: '/srv/repo',
              branch: 'main',
              remoteBundle,
              bundleRef: remoteBundle ? 'refs/kovo-sync/h-1' : null,
              oldSha: sha,
              targetSha: 'b'.repeat(40),
              checkedOut,
              drift,
              stamp: ['x', 'y'],
            }),
          )
    for (const script of outputs) {
      assert.equal(
        script.split(PRIMITIVE_SH).length,
        2,
        'the primitive is shipped verbatim exactly once',
      )
      assert.deepEqual(
        remoteTextViolations(script.replace(PRIMITIVE_SH, ''), [ENTER_CALL]),
        [],
        script,
      )
    }
  })

  test('the guard rejects the pre-primitive entry forms (raw cd, git -C, a git string outside a builder)', () => {
    assert.notDeepEqual(
      shellGuardViolations(`remote "cd \${REMOTE_CD} && git rev-parse HEAD"\n`),
      [],
    )
    assert.notDeepEqual(
      shellGuardViolations(
        `X_SH='set -e; cd "$repo_dir"; git fetch -q b'\nremote_step x "$X_SH"\n`,
      ),
      [],
    )
    assert.notDeepEqual(
      shellGuardViolations(`V='kovo_checkout_enter "$d" && git -C "$other" log'\n`),
      [],
    )
    assert.deepEqual(
      shellGuardViolations(
        `E="kovo_checkout_enter \${D} || exit"\nremote "\${E}; git rev-parse HEAD"\nemit "git init -b main"\n`,
      ),
      [],
    )
    assert.deepEqual(
      shellGuardViolations('LOCAL="$(git rev-parse HEAD)"; git bundle create x HEAD\n'),
      [],
      'local git is code, not a remote string',
    )
    const js = (body: string) =>
      `export function buildQueryScript() { ${body} }\nfunction other() { return 'git fetch x' }\n`
    const outside = 'git command string outside a remote builder (other): git fetch x'
    assert.deepEqual(
      jsGuardViolations(
        js(
          "return [REMOTE_CHECKOUT_ENTER_SH, 'kovo_checkout_enter d || exit 8', 'git log'].join()",
        ),
      ),
      [outside],
    )
    assert.deepEqual(
      jsGuardViolations(js("return ['cd d && git -C d rev-parse --git-dir'].join()")).sort(),
      [
        'buildQueryScript does not ship REMOTE_CHECKOUT_ENTER_SH',
        'buildQueryScript: a git command string precedes kovo_checkout_enter',
        outside,
        'git re-targeted in buildQueryScript: cd d && git -C d rev-parse --git-dir',
      ],
    )
    // Fragments: spliced in after the entry is fine, before it (or into a marker-less fragment) is not.
    const frag = 'APPLY="git reset -q --hard x"\n'
    assert.deepEqual(
      shellGuardViolations(`${frag}E="kovo_checkout_enter d || exit"\nS="\${E}; \${APPLY}"\n`),
      [],
    )
    assert.equal(shellGuardViolations(`${frag}S="cd d; \${APPLY}"\n`).length, 1)
    assert.equal(
      shellGuardViolations(`${frag}F="\${APPLY}"\nE="kovo_checkout_enter d"\nS="\${E}; \${F}"\n`)
        .length,
      1,
    )
  })
})
