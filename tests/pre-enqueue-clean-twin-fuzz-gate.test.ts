/**
 * S2 shift-left clean-twin gate wiring (`scripts/lib/pre-enqueue-clean-twin-fuzz.mts`), real processes end to end:
 * - base-pinned grader `extraBasePaths`: the base's helper is what the base grader reads, never the candidate's;
 * - `PRE_ENQUEUE_CLEAN_TWIN_FUZZ`: a scratch repo whose base fuzzer exits as told (0 pass, 1 / 2 `static`, 75 / 3
 *   inconclusive), and a non-kernel diff runs nothing;
 * - the R3-05 closed loop: a kernel P0 fix (a `Fixes-kernel-review:` trailer or a `Fixes-post-merge:` P0 id)
 *   passes with a registered `Mutator-family:` / `Bmc-family:` trailer or a mutator / BMC family diff and fails closed
 *   without (or with an unknown name, or a single-case pin); a host branch ref is never consulted (pmr-3bee25ff84d1: a pool node holds no such ref);
 * - the gate's own grader (`cleanTwinFuzzGrader`), its argv unchanged, materialized from this checkout's HEAD runs the
 *   real fuzzer over this checkout's `src` (0 FP, no lane vacuous): the base paths it materializes hold everything the
 *   fuzzer reads. Its base is HEAD with a small corpus (`tests/helpers/clean-twin-small-corpus.ts`): the kernel against
 *   the whole corpus is `tests/pre-enqueue-clean-twin-fuzz.test.ts`.
 * Selection: HEAD is read from the git dir (`headOf`), never by a git process over the repo, so the graph selector
 * runs this file only for a diff in its import closure (the kernel, the base-pinned materializer, the gate's fuzzer
 * inputs; pinned by `tests/pre-enqueue-clean-twin-fuzz-selection.test.ts`). A materialization break outside that
 * closure is caught by the live pre-enqueue gate itself.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, before, test } from 'node:test'
import { basePinnedGraderCmd, runBasePinnedGrader } from '../scripts/lib/base-pinned-grader.mts'
import { CORPUS_REL } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { cleanTwinFuzzGrader } from '../scripts/lib/clean-twin-fuzz-grader.mts'
import {
  CLEAN_TWIN_FUZZ_TAG,
  cleanTwinFuzzFailure,
} from '../scripts/lib/pre-enqueue-clean-twin-fuzz.mts'
import { PROOF_GT_REPLAY_TIMEOUT_MS } from '../scripts/lib/pre-enqueue-proof-gt-replay.mts'
import { SMALL_CORPUS } from './helpers/clean-twin-small-corpus.ts'
import { smallPoolEnv } from './helpers/small-fuzz-run.ts'

const REPO = resolve(import.meta.dirname, '..')
const { NODE_TEST_CONTEXT: _parent, ...baseEnv } = process.env
const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-ct-fuzz-gate-')))
after(() => rmSync(root, { recursive: true, force: true }))

const gitEnv = {
  ...baseEnv,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
  KOVO_TMPDIR: root,
}
const git = (cwd: string, args: string[]) => {
  const r = spawnSync('git', ['-C', cwd, ...args], { env: gitEnv, encoding: 'utf8' })
  return { code: r.status ?? 1, stdout: String(r.stdout ?? '').trim(), stderr: String(r.stderr) }
}

/** A scratch repo whose `main` holds a stub base fuzzer reading a base helper and the candidate kernel. */
const STUB_FUZZER = `import { appendFileSync, readFileSync } from 'node:fs'
const read = p => readFileSync(new URL('../' + p, import.meta.url), 'utf8').trim()
appendFileSync(process.env.FUZZ_RUNS, process.argv.slice(2).join(' ') + ' helper=' + read('tests/helpers/seed.txt') +
  ' corpus=' + read('tests/parity/corpus/c.json') + ' kernel=' + read('src/server/kernel/k.txt') + '\\n')
const exit = Number(process.env.FUZZ_EXIT)
if (exit === 1) process.stderr.write('CLEAN_TWIN_FP {"bmc":{"cell":3}}\\n')
process.exit(exit)
`
const repo = join(root, 'repo')
mkdirSync(repo)
const put = (rel: string, body: string) => {
  mkdirSync(dirname(join(repo, rel)), { recursive: true })
  writeFileSync(join(repo, rel), body)
}
const sh = (...args: string[]): string => {
  const r = git(repo, args)
  assert.equal(r.code, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout
}
sh('init', '-q', '-b', 'main')
put('scripts/kernel-clean-twin-fuzzer.mts', STUB_FUZZER)
put('tests/helpers/seed.txt', 'base-helper\n')
put('tests/parity/corpus/c.json', 'base-corpus\n')
put('src/server/kernel/k.txt', 'v1\n')
sh('add', '-A')
sh('commit', '-q', '-m', 'base')
const MAIN = sh('rev-parse', 'HEAD')

/** One case: a branch off `main` (`case/<name>`) plus its pre-enqueue merge, `ref` optionally naming the branch tip. */
interface CaseSpec {
  readonly name: string
  readonly message: string
  readonly extra?: readonly string[]
  readonly ref?: string
}
const FIX = 'Fixes-kernel-review: review-abc'
const KERNEL_P0 = 'kernel-review-sample-01-p0-0123456789'
const PMR_FIX = 'Fixes-post-merge: pmr-0123456789ab'
const CASES: readonly CaseSpec[] = [
  { name: 'extra', message: 'plain kernel change' },
  { name: 'exits', message: 'kernel change, no R3-05 fix' },
  { name: 'no-link', message: `fix kernel FP\n\n${FIX}` },
  {
    name: 'unknown',
    message: `fix\n\n${FIX}\nMutator-family: notARealMutator`,
  },
  {
    name: 'by-ref',
    message: 'kernel change without trailer',
    // Placement parity: a host-held fix ref at the branch tip.
    ref: 'refs/heads/agents/fix-p0-kernel-r305-sample',
  },
  {
    name: 'by-pmr',
    message: `fix\n\nFixes-post-merge: ${KERNEL_P0}`,
  },
  { name: 'by-pmr-8rule', message: `fix\n\n${PMR_FIX}` },
  { name: 'pmr-unknown', message: `fix\n\n${PMR_FIX}\nMutator-family: notARealMutator` },
  { name: 'pmr-mutator', message: `fix\n\n${PMR_FIX}\nMutator-family: markBodyCut` },
  { name: 'pmr-bmc', message: `fix\n\n${PMR_FIX}\nBmc-family: state_race` },
  {
    name: 'pmr-diff',
    message: `fix\n\n${PMR_FIX}`,
    extra: ['scripts/lib/clean-twin-mutators-r305-z.mts'],
  },
  { name: 'linked', message: `fix\n\n${FIX}\nMutator-family: markBodyCut` },
  {
    name: 'diff',
    message: `fix\n\n${FIX}`,
    extra: ['scripts/lib/clean-twin-mutators-r305-z.mts'],
  },
  { name: 'bmc-linked', message: `fix\n\n${FIX}\nBmc-family: state_race` },
  { name: 'bmc-unknown', message: `fix\n\n${FIX}\nBmc-family: not_a_family` },
  {
    name: 'bmc-mixed',
    message: `fix\n\n${FIX}\nMutator-family: markBodyCut\nBmc-family: not_a_family`,
  },
  { name: 'bmc-pin', message: `fix\n\n${FIX}\nBmc-pin: clean-twin-bmc-state_race-0123456789ab-fp` },
  {
    name: 'bmc-diff',
    message: `fix\n\n${FIX}`,
    extra: ['scripts/lib/clean-twin-bmc-family-sample.mts'],
  },
  // The engine and the corpus pin teach the checker no new class.
  {
    name: 'bmc-engine-diff',
    message: `fix\n\n${FIX}`,
    extra: ['scripts/lib/clean-twin-bmc.mts', 'tests/parity/corpus/clean-twin-bmc-x-fp.json'],
  },
]

/**
 * Detached worktrees of the pre-enqueue merge of each case branch off `main`: the branch rewrites the fuzzer to exit 0,
 * the helper and the corpus (base-pinned: never read), and changes the kernel plus `extra` paths, in one commit
 * `message`; the merge commit has parents (`main`, tip) and the tip's tree. Every commit is written by one
 * `git fast-import` stream (the work tree and index of `repo` stay untouched on `main`).
 */
const trees = new Map<string, { wt: string; changedFiles: readonly string[] }>()
before(() => {
  const data = (body: string) => `data ${Buffer.byteLength(body)}\n${body}\n`
  const who = `t <t@example.invalid> ${Math.floor(Date.now() / 1000)} +0000`
  const files = (c: CaseSpec): [string, string][] => [
    ['scripts/kernel-clean-twin-fuzzer.mts', 'process.exit(0)\n'],
    ['tests/helpers/seed.txt', 'candidate-helper\n'],
    ['tests/parity/corpus/c.json', 'candidate-corpus\n'],
    ['src/server/kernel/k.txt', `v2-${c.name}\n`],
    ...(c.extra ?? []).map((p): [string, string] => [p, `${c.name}\n`]),
  ]
  const commit = (ref: string, mark: number, message: string, c: CaseSpec, merge?: number) =>
    `commit ${ref}\nmark :${mark}\ncommitter ${who}\n${data(`${message}\n`)}from ${MAIN}\n` +
    (merge === undefined ? '' : `merge :${merge}\n`) +
    files(c)
      .map(([p, body]) => `M 100644 inline ${p}\n${data(body)}`)
      .join('') +
    '\n'
  const merges = (i: number) => `refs/ct-fuzz-gate/merged/${CASES[i]!.name}`
  const stream = CASES.map(
    (c, i) =>
      commit(`refs/heads/case/${c.name}`, 2 * i + 1, c.message, c) +
      (c.ref ? `reset ${c.ref}\nfrom :${2 * i + 1}\n\n` : '') +
      commit(merges(i), 2 * i + 2, 'pre-enqueue merge', c, 2 * i + 1),
  ).join('')
  const marks = join(root, 'case-marks')
  const imported = spawnSync(
    'git',
    ['-C', repo, 'fast-import', '--quiet', `--export-marks=${marks}`],
    {
      env: gitEnv,
      encoding: 'utf8',
      input: stream,
    },
  )
  assert.equal(imported.status, 0, `git fast-import: ${imported.stderr}`)
  const sha = new Map(
    readFileSync(marks, 'utf8')
      .trim()
      .split('\n')
      .map(l => l.split(' ') as [string, string]),
  )
  for (const [i, c] of CASES.entries()) {
    const wt = join(root, `wt-${c.name}`)
    sh('worktree', 'add', '-q', '--detach', wt, sha.get(`:${2 * i + 2}`)!)
    trees.set(c.name, { wt, changedFiles: ['src/server/kernel/k.txt', ...(c.extra ?? [])] })
  }
  // The merges were never on a ref: each stays reachable only through its worktree's HEAD.
  const dropped = spawnSync('git', ['-C', repo, 'update-ref', '--stdin'], {
    env: gitEnv,
    encoding: 'utf8',
    input: CASES.map((_, i) => `delete ${merges(i)}\n`).join(''),
  })
  assert.equal(dropped.status, 0, `git update-ref --stdin: ${dropped.stderr}`)
})
const mergedTree = (name: string) => {
  const t = trees.get(name)
  assert.ok(t, `no case ${name}`)
  return t
}

function gate(t: { wt: string; changedFiles: readonly string[] }, exit: number) {
  const runs = join(root, `runs-${Math.random().toString(36).slice(2)}`)
  writeFileSync(runs, '')
  const lines: string[] = []
  const verdict = cleanTwinFuzzFailure(
    t.wt,
    { main: MAIN, changedFiles: t.changedFiles },
    {
      env: { ...gitEnv, FUZZ_EXIT: String(exit), FUZZ_RUNS: runs },
      git,
      log: l => lines.push(l),
    },
  )
  return { verdict, lines, runs: readFileSync(runs, 'utf8').trim() }
}

test('extraBasePaths materializes the base copy of each extra path; a bad path is refused', () => {
  const t = mergedTree('extra')
  const runs = join(root, 'extra-runs')
  writeFileSync(runs, '')
  const grader = {
    base: MAIN,
    entry: 'scripts/kernel-clean-twin-fuzzer.mts',
    args: ['--fast'],
    subject: ['src'],
    extraBasePaths: ['tests/helpers', 'tests/parity/corpus'],
  }
  const env = { ...gitEnv, FUZZ_EXIT: '0', FUZZ_RUNS: runs }
  const r = runBasePinnedGrader(grader, {
    cwd: t.wt,
    env,
    timeoutMs: 60_000,
    maxBufferBytes: 1 << 20,
  })
  assert.equal(r.status, 0, r.stderr)
  assert.equal(
    readFileSync(runs, 'utf8').trim(),
    '--fast helper=base-helper corpus=base-corpus kernel=v2-extra',
  )
  assert.throws(
    () => basePinnedGraderCmd({ ...grader, extraBasePaths: ['../etc'] }),
    /bad base path/,
  )
})

test('PRE_ENQUEUE_CLEAN_TWIN_FUZZ: exit 0 passes, 1 / 2 fail static, 75 / 3 are inconclusive', () => {
  const t = mergedTree('exits')
  const pass = gate(t, 0)
  assert.deepEqual(pass.verdict, { kind: 'conclusive', value: null })
  assert.equal(
    pass.runs,
    '--fast --allow-sealed-known-live helper=base-helper corpus=base-corpus kernel=v2-exits',
  )
  assert.match(
    pass.lines.join('\n'),
    new RegExp(`^${CLEAN_TWIN_FUZZ_TAG} elapsed_ms=\\d+ status=pass$`),
  )
  const fp = gate(t, 1)
  assert.equal(fp.verdict.kind, 'conclusive')
  const fail = fp.verdict.kind === 'conclusive' ? fp.verdict.value : null
  assert.equal(fail?.reason, 'static')
  assert.equal(fail?.firstError, 'CLEAN_TWIN_FP {"bmc":{"cell":3}}')
  assert.match(fp.lines[0]!, /status=fail exit=1$/)
  const vacuous = gate(t, 2)
  assert.equal(vacuous.verdict.kind === 'conclusive' && vacuous.verdict.value?.reason, 'static')
  for (const exit of [75, 3]) {
    const r = gate(t, exit)
    assert.equal(r.verdict.kind, 'inconclusive', `exit ${exit}`)
    assert.match(r.lines[0]!, /status=inconclusive fault=/)
  }
  const docs = gate({ wt: t.wt, changedFiles: ['docs/x.md'] }, 1)
  assert.deepEqual(docs, { verdict: { kind: 'conclusive', value: null }, lines: [], runs: '' })
})

test('R3-05 closed loop: a kernel P0 fix must link a registered mutator, else it fails closed', () => {
  const missing = gate(mergedTree('no-link'), 0)
  const failure = missing.verdict.kind === 'conclusive' ? missing.verdict.value : null
  assert.equal(failure?.reason, 'static')
  assert.match(
    failure?.firstError ?? '',
    /R3-05 closed loop: .*Mutator-family: <name>.*\(none given\)/,
  )
  assert.equal(missing.runs, '', 'the fuzzer never runs for an unlinked fix')
  assert.match(missing.lines[0]!, /status=mutator_link_missing$/)

  const unknown = gate(mergedTree('unknown'), 0)
  assert.match(
    unknown.verdict.kind === 'conclusive' ? (unknown.verdict.value?.firstError ?? '') : '',
    /unknown: notARealMutator/,
  )
  // Placement parity: the verdict reads commit content only, so a host-held fix ref changes nothing.
  const byRef = gate(mergedTree('by-ref'), 0)
  assert.deepEqual(byRef.verdict, { kind: 'conclusive', value: null })
  // The dispatcher's kernel P0 fix-forward trailer identifies the fix on any node.
  const pmr = gate(mergedTree('by-pmr'), 0)
  assert.match(
    pmr.verdict.kind === 'conclusive' ? (pmr.verdict.value?.firstError ?? '') : '',
    new RegExp(`kernel P0 fix \\(Fixes-post-merge: ${KERNEL_P0}\\).*\\(none given\\)`),
  )
  const linked = gate(mergedTree('linked'), 0)
  assert.deepEqual(linked.verdict, { kind: 'conclusive', value: null })
  assert.match(linked.runs, /kernel=v2-linked$/)
  const diff = gate(mergedTree('diff'), 0)
  assert.deepEqual(diff.verdict, { kind: 'conclusive', value: null })
})

test('R3-05 closed loop: a kernel-lane `Fixes-post-merge: pmr-…` fix must link a mutator or BMC family', () => {
  for (const [name, why] of [
    ['by-pmr-8rule', '\\(none given\\)'],
    ['pmr-unknown', '\\(unknown: notARealMutator\\)'],
  ] as const) {
    const r = gate(mergedTree(name), 0)
    const failure = r.verdict.kind === 'conclusive' ? r.verdict.value : null
    assert.equal(failure?.reason, 'static', name)
    assert.match(
      failure?.firstError ?? '',
      new RegExp(`kernel P0 fix \\(${PMR_FIX}\\).*${why}`),
      name,
    )
    assert.match(r.lines[0]!, /status=mutator_link_missing$/)
    assert.equal(r.runs, '', `${name}: the fuzzer never runs for an unlinked fix`)
  }
  for (const name of ['pmr-mutator', 'pmr-bmc', 'pmr-diff']) {
    const r = gate(mergedTree(name), 0)
    assert.deepEqual(r.verdict, { kind: 'conclusive', value: null }, name)
    assert.match(r.runs, new RegExp(`kernel=v2-${name}$`))
  }
  // The same unlinked trailer on a non-kernel diff: nothing runs, nothing is refused.
  const nonKernel = gate({ wt: mergedTree('by-pmr-8rule').wt, changedFiles: ['docs/x.md'] }, 1)
  assert.deepEqual(nonKernel, { verdict: { kind: 'conclusive', value: null }, lines: [], runs: '' })
})

test('R3-05 closed loop: a BMC family trailer or diff links the fix; a pin, the engine or an unknown id never does', () => {
  for (const name of ['bmc-linked', 'bmc-diff']) {
    const r = gate(mergedTree(name), 0)
    assert.deepEqual(r.verdict, { kind: 'conclusive', value: null }, name)
    assert.match(r.runs, new RegExp(`kernel=v2-${name}$`))
  }
  for (const [name, why] of [
    ['bmc-unknown', /Bmc-family: <id>.*\(unknown: not_a_family\)/],
    ['bmc-mixed', /\(unknown: not_a_family\)/],
    ['bmc-pin', /\(none given\)/],
    ['bmc-engine-diff', /\(none given\)/],
  ] as const) {
    const r = gate(mergedTree(name), 0)
    assert.match(
      r.verdict.kind === 'conclusive' ? (r.verdict.value?.firstError ?? '') : '',
      why,
      name,
    )
    assert.equal(r.runs, '', `${name}: the fuzzer never runs for an unlinked fix`)
  }
})

/**
 * This checkout's HEAD commit and object store, read from its git dir alone (a linked worktree's `.git` pointer file,
 * `commondir`, loose or packed refs): no git process runs over the repo, so this suite stays a graph-selected one
 * (module doc).
 */
function headOf(repo: string): { readonly sha: string; readonly objects: string } {
  const dotGit = join(repo, '.git')
  const pointer = statSync(dotGit).isFile() && /^gitdir: (.+)$/m.exec(readFileSync(dotGit, 'utf8'))
  const gitDir = pointer ? resolve(repo, pointer[1]!.trim()) : dotGit
  const commonFile = join(gitDir, 'commondir')
  const common = existsSync(commonFile)
    ? resolve(gitDir, readFileSync(commonFile, 'utf8').trim())
    : gitDir
  const objects = join(common, 'objects')
  const head = readFileSync(join(gitDir, 'HEAD'), 'utf8').trim()
  if (!head.startsWith('ref: ')) return { sha: head, objects }
  const ref = head.slice('ref: '.length)
  const loose = [gitDir, common].map(d => join(d, ref)).find(f => existsSync(f))
  if (loose) return { sha: readFileSync(loose, 'utf8').trim(), objects }
  const packed = join(common, 'packed-refs')
  const line = existsSync(packed)
    ? readFileSync(packed, 'utf8')
        .split('\n')
        .find(l => l.endsWith(` ${ref}`))
    : undefined
  assert.ok(line, `HEAD names ${ref}, which has no loose or packed ref under ${common}`)
  return { sha: line.slice(0, line.indexOf(' ')), objects }
}

/** A commit in `store` whose tree is `head`'s with the parity corpus cut to `keep`. */
function withCorpus(
  store: string,
  head: { readonly sha: string; readonly objects: string },
  keep: readonly string[],
): string {
  const env = { ...gitEnv, GIT_ALTERNATE_OBJECT_DIRECTORIES: head.objects }
  const run = (args: string[], input = ''): string => {
    const r = spawnSync('git', ['-C', store, ...args], {
      env,
      encoding: 'utf8',
      input,
      maxBuffer: 64 << 20,
    })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout
  }
  run(['init', '-q'])
  run(['read-tree', head.sha])
  const kept = new Set(keep)
  const corpus = run(['ls-files', '-z', '--', CORPUS_REL]).split('\0').filter(Boolean)
  const cut = corpus.filter(f => !kept.has(f))
  run(['update-index', '-z', '--force-remove', '--stdin'], cut.join('\0'))
  return run(['commit-tree', run(['write-tree']).trim(), '-m', 'small corpus']).trim()
}

test("the gate's grader, materialized from HEAD, runs the real fuzzer over this checkout's src", () => {
  const head = headOf(REPO)
  assert.match(head.sha, /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/, 'HEAD is a full commit sha')
  const store = join(root, 'small-corpus')
  mkdirSync(store)
  const keep = SMALL_CORPUS.map(name => `${CORPUS_REL}/${name}`)
  const base = withCorpus(store, head, keep)
  const r = runBasePinnedGrader(cleanTwinFuzzGrader(base), {
    cwd: REPO,
    env: {
      ...smallPoolEnv(gitEnv),
      GIT_ALTERNATE_OBJECT_DIRECTORIES: join(store, '.git', 'objects'),
    },
    timeoutMs: PROOF_GT_REPLAY_TIMEOUT_MS,
    maxBufferBytes: 64 << 20,
  })
  assert.equal(r.status, 0, r.stderr)
  assert.match(
    r.stdout,
    /OK fixtures=[1-9]\d* applied=[1-9]\d* skipped=\d+ fp=0 .*bmc_checked=[1-9]\d* bmc_unrealized=0 .*elapsedMs=\d+/,
  )
})
