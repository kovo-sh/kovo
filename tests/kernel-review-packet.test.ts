/**
 * THROUGHPUT-LAYER2-D-R305-REVIEW-PACKET: the host-assembled R3-05 context map.
 *   - deterministic bytes for the same refs, built from git objects at head (not the working tree);
 *   - direct importers resolve relative specifiers (`.js` → `.ts`, re-exports, dynamic import) onto changed files;
 *   - tests that import or name a changed file; corpus pins whose parsed `covers.files` list one;
 *   - the byte ceiling truncates with an omission line + telemetry; a bad ref surfaces `unavailable`;
 *   - the real dispatcher chain hands the reviewer the UNCHANGED brief + packet with the same pinned argv/effort.
 * Hermetic: temp git repos; the reviewer session is a spawn shim, git is real.
 */
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  buildKernelReviewPacket,
  KERNEL_REVIEW_PACKET_MAX_BYTES,
  kernelReviewPacketLogLine,
} from '../scripts/lib/kernel-review-packet.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const krv = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-kernel-review.mjs')).href
)) as {
  runKernelReviewChain: (job: object, deps: object) => { ok: boolean; reason?: string }
  buildKernelReviewPrompt: (o: object) => string
  buildReviewerArgv: (o: object) => string[]
  KERNEL_REVIEW_MODEL: string
}

const K1 = 'src/server/kernel/alpha.ts'
const K2 = 'src/server/kernel/beta.ts'
const MANIFEST = 'scripts/kernel-manifest.json'
const BRANCH = 'agents/feat'

function cleanEnv(root: string): NodeJS.ProcessEnv {
  const {
    NODE_TEST_CONTEXT: _ctx,
    KOVO_STATE_DIR: _s,
    KOVO_GATE_STATE_DIR: _g,
    KOVO_DATA_DIR: _d,
    GIT_DIR: _gd,
    GIT_WORK_TREE: _gw,
    GIT_INDEX_FILE: _gi,
    ...rest
  } = process.env
  return {
    ...rest,
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_GATE_STATE_DIR: join(root, 'gate'),
    KOVO_POOL_OFF: '1',
    GIT_AUTHOR_NAME: 'packet-test',
    GIT_AUTHOR_EMAIL: 'packet@test.local',
    GIT_COMMITTER_NAME: 'packet-test',
    GIT_COMMITTER_EMAIL: 'packet@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
}

const pin = (id: string, files: string[], note = '') =>
  JSON.stringify({ id, side: 'fp', note, covers: { files }, expected: { confirmed: false } })

/** A JSON-routed FP pin (composite, or proofReceipt carrying its receipt object) covering `files`. */
const routedPin = (id: string, files: string[], via: 'composite' | 'proofReceipt') =>
  JSON.stringify({
    id,
    side: 'fp',
    covers: { files },
    expected: { confirmed: false },
    paths: { [via]: true },
    ...(via === 'proofReceipt' ? { proofReceipt: { exchanges: [] } } : {}),
  })

const PARITY_PIN_TEST = 'tests/kernel-parity-pin.test.ts'
/** Minimal parity pin test: `caseVerdict` routes a regex family plus id-keyed table keys (literal + spread). */
const paritySource = (tableKeys: readonly string[], spread = "['fp-spread-routed']") =>
  [
    'const TENANCY_CASE_RE = /^v10-tenancy-canary-/',
    'const TENANCY_PINS: Readonly<Record<string, object>> = {',
    ...tableKeys.map(k => `  '${k}': { mode: 'read' },`),
    `  ...Object.fromEntries(${spread}.map(id => [id, { mode: 'read' } satisfies object])),`,
    '}',
    'const isTenancyCase = (id: string): boolean => TENANCY_CASE_RE.test(id) || id in TENANCY_PINS',
    'function caseVerdict(c: { id: string; paths: { composite?: boolean } }): string {',
    "  if (isTenancyCase(c.id)) return 'tenancy'",
    "  if (c.paths.composite) return 'composite'",
    "  return 'proof_receipt'",
    '}',
    'void caseVerdict',
    '',
  ].join('\n')

/** main: kernel {K1, K2} + importers/tests/pins; agents/feat changes K1 only. */
function setup(t: TestContext, extraPins = 0) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-krpacket-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const env = cleanEnv(root)
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (file: string, text: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), text)
  }
  const commit = (msg: string) => {
    git('add', '-A')
    git('commit', '-q', '--allow-empty', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  mkdirSync(repo)
  git('init', '-q', '-b', 'main')
  write(MANIFEST, JSON.stringify({ version: 1, files: [K1, K2] }))
  write(K1, "import { b } from './beta.ts'\nexport const a = b\n")
  write(K2, 'export const b = 0\n')
  write('src/server/consumer.ts', "import { a } from './kernel/alpha.ts'\nexport const c = a\n")
  write('scripts/lib/tool.mts', "export { a } from '../../src/server/kernel/alpha.js'\n")
  write('worker/lazy.mjs', "export const load = () => import('../src/server/kernel/alpha')\n")
  write('src/server/beta-only.ts', "import { b } from './kernel/beta.ts'\nexport const d = b\n")
  write('tests/alpha.test.ts', "import { a } from '../src/server/kernel/alpha.ts'\nvoid a\n")
  write('tests/names-alpha.test.ts', `const P = '${K1}'\nvoid P\n`)
  write('tests/beta.test.ts', "import { b } from '../src/server/kernel/beta.ts'\nvoid b\n")
  write('tests/parity/corpus/fp-alpha.json', pin('fp-alpha', [K1]))
  write('tests/parity/corpus/fp-beta.json', pin('fp-beta', [K2]))
  write('tests/parity/corpus/fp-mention.json', pin('fp-mention', [K2], `see ${K1}`))
  write(PARITY_PIN_TEST, paritySource([]))
  for (let i = 0; i < extraPins; i++)
    write(`tests/parity/corpus/fp-bulk-${String(i).padStart(4, '0')}.json`, pin(`b${i}`, [K1]))
  const main = commit('base')
  git('checkout', '-q', '-b', BRANCH)
  write(K1, "import { b } from './beta.ts'\nexport const a = b + 1\nexport const z = 2\n")
  const head = commit('feat: kernel change')
  return { root, repo, env, git, write, commit, main, head }
}

const build = (s: ReturnType<typeof setup>, kernelFiles = [K1]) =>
  buildKernelReviewPacket({ cwd: s.repo, baseRef: 'main', headRef: BRANCH, kernelFiles })

describe('kernel review packet assembly', { concurrency: true }, () => {
  test('maps line delta, direct importers, tests and covering corpus pins deterministically', t => {
    const s = setup(t)
    const p = build(s)
    assert.equal(p.kind, 'packet')
    if (p.kind !== 'packet') return
    assert.deepEqual(p.omitted, { importers: 0, tests: 0, corpusPins: 0 })
    assert.equal(p.bytes, Buffer.byteLength(p.markdown))
    const lines = p.markdown.split('\n')
    const section = (title: string) => {
      const at = lines.findIndex(l => l.startsWith(`### ${title}`))
      assert.ok(at >= 0, `section ${title}`)
      const end = lines.indexOf('', at)
      return lines.slice(at + 1, end)
    }
    assert.deepEqual(section('Changed kernel files'), [`- \`${K1}\` (+2/-1)`])
    assert.deepEqual(section('Direct importers'), [
      '- `scripts/lib/tool.mts` → alpha.ts',
      '- `src/server/consumer.ts` → alpha.ts',
      '- `worker/lazy.mjs` → alpha.ts',
    ])
    assert.deepEqual(section('Tests'), [
      '- `tests/alpha.test.ts` → alpha.ts',
      '- `tests/names-alpha.test.ts` → alpha.ts',
    ])
    // fp-mention names K1 in prose only; its covers.files is K2 → not a covering pin.
    assert.deepEqual(section('Parity corpus pins'), [
      '- `tests/parity/corpus/fp-alpha.json` → alpha.ts',
    ])
    // Built from git objects at head: an uncommitted working-tree importer never leaks in.
    s.write('src/server/dirty.ts', "import { a } from './kernel/alpha.ts'\n")
    const again = build(s, [K1, K1])
    assert.equal(again.kind === 'packet' && again.markdown, p.markdown, 'same refs → same bytes')
    assert.ok(
      p.markdown.includes('NOT a verdict') && p.markdown.includes('author your own rejecting FP'),
      'advisory framing keeps the reviewer duties',
    )
  })

  test('the byte ceiling truncates with an omission line and telemetry', t => {
    const s = setup(t, 600)
    const p = build(s)
    assert.equal(p.kind, 'packet')
    if (p.kind !== 'packet') return
    assert.ok(p.bytes <= KERNEL_REVIEW_PACKET_MAX_BYTES, `${p.bytes} bytes`)
    assert.ok(p.omitted.corpusPins > 0 && p.omitted.corpusPins < 601, `${p.omitted.corpusPins}`)
    const omission = `- … ${p.omitted.corpusPins} more omitted (packet byte ceiling); list them: `
    assert.ok(p.markdown.includes(omission), 'omission line names the count + reproduce command')
    const log = kernelReviewPacketLogLine('feat', p)
    assert.ok(
      log.includes(`truncated=true`) && log.includes(`omitted_corpus_pins=${p.omitted.corpusPins}`),
    )
  })

  test('closest-pin hint never offers a base the head parity test routes by id, prefixed or not', t => {
    const s = setup(t)
    // The branch adds a prefix-free id-keyed table entry; the host checkout's parity test never saw it.
    s.write(PARITY_PIN_TEST, paritySource(['fp-table-routed']))
    s.write('tests/parity/corpus/fp-self.json', routedPin('fp-self', [K1], 'composite'))
    for (const id of ['fp-table-routed', 'fp-spread-routed', 'v10-tenancy-canary-x-fp'])
      s.write(`tests/parity/corpus/${id}.json`, routedPin(id, [K1], 'proofReceipt'))
    s.commit('pins')
    const p = build(s)
    assert.equal(p.kind, 'packet', p.kind === 'unavailable' ? p.reason : '')
    const lines = p.markdown.split('\n')
    const at = lines.indexOf('### Scaffold your rejecting FP corpus pin')
    const hint = lines.slice(at + 1, lines.indexOf('', at))
    assert.ok(hint[1]?.includes('--from fp-self --id'), hint.join('\n'))
    assert.deepEqual(
      hint.filter(l => l.startsWith('- ')),
      ['- `fp-self` (covers 1 file(s))'],
    )
  })

  test('a head without corpus candidates can build a packet without the parity test', t => {
    const s = setup(t)
    s.git('rm', '-qr', PARITY_PIN_TEST, 'tests/parity/corpus')
    s.commit('no parity corpus or test')
    const p = build(s)
    assert.equal(p.kind, 'packet', p.kind === 'unavailable' ? p.reason : '')
    assert.ok(p.markdown.includes(`- \`${K1}\` (+2/-1)`))
    assert.ok(p.markdown.includes('- (no FP pin covers a changed file;'))
  })

  test('with corpus candidates, missing or unparseable head routing fails closed with the reason', t => {
    const s = setup(t)
    s.write(PARITY_PIN_TEST, paritySource([], 'SHARED_IDS'))
    s.commit('dynamic table keys')
    const p = build(s)
    assert.equal(p.kind, 'unavailable')
    if (p.kind !== 'unavailable') return
    assert.equal(p.reason, `${PARITY_PIN_TEST}: TENANCY_PINS has a non-static key`)
    s.git('rm', '-q', PARITY_PIN_TEST)
    s.commit('no parity test')
    const gone = build(s)
    assert.equal(gone.kind, 'unavailable')
    assert.equal(gone.reason, `git cat-file: ${BRANCH}:${PARITY_PIN_TEST} missing`)
  })

  test('an unresolvable ref surfaces `unavailable` with the git reason', t => {
    const s = setup(t)
    const p = buildKernelReviewPacket({
      cwd: s.repo,
      baseRef: 'main',
      headRef: 'agents/missing',
      kernelFiles: [K1],
    })
    assert.equal(p.kind, 'unavailable')
    if (p.kind !== 'unavailable') return
    assert.ok(p.reason.startsWith('git diff exited 128'), p.reason)
    assert.ok(p.markdown.includes('map importers, tests and corpus pins yourself'))
    assert.ok(kernelReviewPacketLogLine('feat', p).includes('status=unavailable'))
  })
})

describe('dispatcher wiring keeps R3-05 independence and effort', () => {
  test('the real chain sends the unchanged brief + packet with the pinned argv at --effort high', t => {
    const s = setup(t)
    const sessions: Array<{ args: string[]; prompt: string }> = []
    const say: string[] = []
    const spawn = (cmd: string, args: string[], opts: SpawnSyncOptions) => {
      const line = [cmd, ...args].join(' ')
      if (cmd === 'git') return spawnSync(cmd, args, { ...opts, env: s.env })
      if (line.includes('kernel-format-equivalence.ts'))
        return { status: 1, stdout: '', stderr: '' }
      if (line.includes('scripts/dispatch-worker.mjs')) {
        const prompt = readFileSync(args[args.indexOf('--prompt-file') + 1]!, 'utf8')
        sessions.push({ args, prompt })
      }
      return { status: 0, stdout: '', stderr: '' }
    }
    const job = {
      stream: 'feat',
      branch: BRANCH,
      localWorktree: s.repo,
      baseSha: s.main,
      reviewModel: 'opus',
      reviewEffort: 'high',
    }
    krv.runKernelReviewChain(job, {
      repoRoot: s.repo,
      env: s.env,
      say: (l: string) => say.push(l),
      spawnSync: spawn,
      exists: () => true,
    })
    assert.ok(sessions.length >= 1, say.join('\n'))
    const { args, prompt } = sessions[0]!
    const promptFile = args[args.indexOf('--prompt-file') + 1]
    const pinned = krv.buildReviewerArgv({ worktree: s.repo, promptFile, effort: 'high' })
    assert.deepEqual(args, pinned, 'reviewer argv (model pin, effort, mode) is untouched')
    const brief = krv.buildKernelReviewPrompt({
      stream: 'feat',
      branch: BRANCH,
      kernelFiles: [K1],
      fixesTrailers: [],
      worktree: s.repo,
      reviewerModel: krv.KERNEL_REVIEW_MODEL,
    })
    const packet = build(s)
    assert.equal(packet.kind, 'packet')
    assert.ok(prompt.startsWith(brief), 'brief verbatim first')
    assert.ok(prompt.endsWith(packet.markdown), 'packet appended last')
    const receipt = prompt.slice(brief.length, prompt.length - packet.markdown.length)
    assert.match(receipt, /^## Host-precomputed deterministic checks \(receipt at `[0-9a-f]{12}`\)/)
    const logged = `[kovo-dispatch] KERNEL_REVIEW_PACKET job=feat status=ok bytes=${Buffer.byteLength(packet.markdown)} `
    assert.ok(
      say.some(l => l.startsWith(logged)),
      say.join('\n'),
    )
  })
})
