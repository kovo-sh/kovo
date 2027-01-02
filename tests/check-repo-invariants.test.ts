/**
 * Negative controls for the single-pass repo invariants runner (`scripts/check-repo-invariants.mts`): every
 * auto-discovered `scripts/static-invariants/<rule>.mts` FAILS on its own violating fixture and PASSES on its clean
 * fixture, over fresh temp trees only (never the checkout). The CLI is exercised as a real process end to end.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import {
  createRepoContext,
  INVARIANTS_DIR,
  invariantOf,
  loadInvariants,
  ruleModuleNames,
  runInvariants,
  shardRuleModules,
  type FixtureFiles,
} from '../scripts/check-repo-invariants.mts'
import { fileCacheStats } from '../scripts/lib/static-check-file-cache.mts'
import { scanBrokerBodyReads } from '../scripts/static-invariants/broker-body-truncation-union-guard.mts'
import {
  rawRedLockDeletes,
  rawShellRedLockMutations,
} from '../scripts/static-invariants/main-red-lock-delete-guard.mts'
import { propMirrorEffectLines } from '../scripts/static-invariants/no-prop-mirror-effect.mts'
import { kisReaderViolations } from '../scripts/static-invariants/single-kis-reader-guard.mts'

const RUNNER = fileURLToPath(new URL('../scripts/check-repo-invariants.mts', import.meta.url))
/** Fixture trees carry the real layer schema, so layer-DAG rules resolve layers exactly as on the checkout. */
const LAYER_MAP = readFileSync(new URL('../scripts/layer-map.json', import.meta.url), 'utf8')
const scratch = mkdtempSync(join(tmpdir(), 'kovo-static-invariants-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

let trees = 0
function tree(files: FixtureFiles): string {
  const root = join(scratch, `t${(trees += 1)}`)
  for (const [rel, text] of Object.entries({ 'scripts/layer-map.json': LAYER_MAP, ...files })) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

const rules = await loadInvariants()

describe('static-invariants negative controls', () => {
  test('discovery finds every rule module', () => {
    assert.ok(rules.length >= 41, `expected the migrated rule set, got ${rules.length}`)
    assert.equal(new Set(rules.map(r => r.id)).size, rules.length)
  })

  for (const rule of rules) {
    test(`${rule.id}: violating fixture fails, clean fixture passes`, () => {
      const base = { kind: 'files', files: rule.fixtures.base ?? {} } as const
      const bad = runInvariants([rule], createRepoContext(tree(rule.fixtures.violating), base))
      assert.equal(bad.ok, false, `${rule.id} must reject its violating fixture`)
      assert.ok(bad.rules[0]!.violations.length > 0)
      assert.ok(
        !bad.rules[0]!.violations.some(v => v.startsWith('threw:')),
        bad.rules[0]!.violations.join('\n'),
      )
      const good = runInvariants([rule], createRepoContext(tree(rule.fixtures.clean), base))
      assert.deepEqual(good.rules[0]!.violations, [], `${rule.id} must accept its clean fixture`)
    })
  }

  // The whole-fixture control above passes on one hit, so a dead sub-rule would hide behind its neighbours.
  for (const id of [
    'closed-union-exhaustiveness',
    'kernel-wire-plane-invariants',
    'no-silent-truncation-or-clip',
    'no-swallowed-host-failure',
    'verdict-producers-in-kernel',
  ])
    test(`${id}: every planted file is flagged by itself`, () => {
      const rule = rules.find(r => r.id === id)!
      const { clean, violating } = rule.fixtures
      const found = runInvariants([rule], createRepoContext(tree(violating))).rules[0]!.violations
      const planted = Object.keys(violating).filter(rel => violating[rel] !== clean[rel])
      assert.ok(planted.length > 0)
      const missed = planted.filter(rel => !found.some(v => v.startsWith(`${rel}:`)))
      assert.deepEqual(missed, [], found.join('\n'))
    })

  test('a rule that throws is a violation (fail closed), never a pass', () => {
    const rule = rules.find(r => r.id === 'run-duration-single-wall-clock')!
    const report = runInvariants([rule], createRepoContext(join(scratch, 'absent-tree')))
    assert.equal(report.ok, false)
    assert.match(report.rules[0]!.violations[0]!, /^threw: walk root src is absent/)
  })

  test('the wire-key fold rule reads the one exact ledger and never a kernel pin', () => {
    const rule = rules.find(r => r.id === 'no-plain-object-wire-key-fold')!
    const fold = (name: string, write = 'out[k] = v') =>
      `export function ${name}(pairs: Iterable<[string, string]>) {\n` +
      `  const out: Record<string, string> = {}\n  const sink = out\n` +
      `  for (const [k, v] of pairs) ${write}\n  return sink\n}\n`
    const pin = { symbol: 'old', binding: 'out', uses: ['out[k] ='] }
    const violations = (rel: string, text: string) => {
      const ledger = JSON.stringify({ version: 2, folds: { [rel]: [pin] } })
      const root = tree({ [rel]: text, 'scripts/plain-object-wire-keys-baseline.json': ledger })
      return runInvariants([rule], createRepoContext(root)).rules[0]!.violations
    }
    const rel = 'src/server/protocol/decoder.ts'
    assert.deepEqual(violations(rel, fold('old')), [])
    // Same per-file count, another fold: the pin of the fixed one does not carry over.
    assert.match(violations(rel, fold('fresh')).join(), /decoder\.ts:4 folds runtime keys/)
    // A second fold is reported alone, beside the pinned one.
    assert.match(violations(rel, fold('old') + fold('fresh')).join(), /decoder\.ts:10 folds/)
    // A write through an alias of the pinned binding is not the pinned fold.
    const aliased = fold('old', '{ out[k] = v; sink[k] = v }')
    assert.match(violations(rel, aliased).join(), /decoder\.ts:4 folds/)
    for (const kernel of ['kernel/x.ts', 'proof-kernel/x.ts', 'oracle-spec.ts']) {
      const found = violations(`src/server/${kernel}`, fold('old'))
      assert.equal(found.length, 2, found.join('\n'))
      assert.match(found[0]!, /pins kernel file/)
      assert.match(found[1]!, /folds runtime keys/)
    }
  })

  test('the verification-surface lock reports each of its four rules and nothing on the clean surface', () => {
    const rule = rules.find(r => r.id === 'verification-surface-hygiene')!
    const violations = (files: FixtureFiles) =>
      runInvariants([rule], createRepoContext(tree(files))).rules[0]!.violations
    const kinds = violations(rule.fixtures.violating).map(v => v.split(':')[0]!)
    assert.deepEqual(kinds.sort(), [
      ...['cohort-leak', 'cohort-leak', 'eval-spec'],
      ...['metamorphic-suite', 'metamorphic-suite', 'shrinker'],
    ])
    const spec = 'scripts/flash-dx-evals/decision-points.mts'
    const { [spec]: _gone, ...rest } = rule.fixtures.clean
    const renamed = violations({ ...rest, 'scripts/flash-dx-evals/renamed.mts': 'export {}\n' })
    assert.equal(renamed.length, 2, renamed.join('\n'))
    assert.match(renamed.join('\n'), /decision-points\.mts is absent/)
  })

  test('the prop-mirror detector flags a saved-value mirror and ignores reset or derived effects', () => {
    const parse = (src: string) =>
      ts.createSourceFile('f.tsx', src, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
    const mirror = `function F({ saved }) {
      const [v, setV] = useState(saved); const [n, setN] = useState('')
      useEffect(() => { setV(saved); setN(saved.notes) }, [saved, saved.notes])
    }`
    assert.deepEqual(propMirrorEffectLines(parse(mirror)), [3])
    const reset = `function F({ id }) {
      const [open, setOpen] = useState(false)
      useEffect(() => { setOpen(false) }, [id])
      useEffect(() => { setOpen(o => !o) }, [id])
      useEffect(() => { document.title = id }, [id])
    }`
    assert.deepEqual(propMirrorEffectLines(parse(reset)), [])
  })

  test('the main-red lock detector flags raw writes / deletes in every shape and accepts the primitive', () => {
    const flagged = [
      `const paths = { lockFile: join(d, 'main-red.lock') }\nfunction rm1(lockFile) { rmSync(lockFile, { force: true }) }`,
      `const lockFile = join(opts.stateDir, 'main-red.lock')\nif (ok) { try { unlinkSync(lockFile) } catch {} }`,
      `unlinkSync(join(dir, 'main-red.lock'))`,
      `fs.rmSync(redLock, { force: true })`,
      `await fsp.unlink(opts.redLockPath)`,
      `rmSync(paths['lockFile'])\nconst paths = {}\npaths.lockFile = join(gate, 'main-red.lock')`,
      `const paths = { lockFile: join(d, 'main-red.lock') }\nwriteFileAtomic(paths.lockFile, body, 0o644)`,
      `const lockFile = join(d, 'main-red.lock')\nlinkSync(tmp, lockFile)`,
      `export function writeMainRedLock(lockFile, req) { linkSync(tmp, lockFile) }`,
      `renameSync(tmp, join(dir, 'main-red.lock'))`,
      `renameSync(redLockFile, aside)`,
      `writeFileSync(opts.redLockPath, 'x')`,
    ]
    for (const src of flagged) assert.equal(rawRedLockDeletes(src).length, 1, src)
    const clean = [
      `const lockFile = join(d, 'main-red.lock')\nclearRedLockById(lockFile, id)`,
      `const lockFile = join(d, 'main-red.lock')\nstampRedLock(lockFile, body, 'create')`,
      `const lockFile = join(d, 'main-red.lock')\nunlinkSync(\`\${lockPath}.owner\`)`,
      `const lockFile = join(d, 'main-red.lock')\nreadFileSync(lockFile, 'utf8')`,
      `rmSync(tmpDir, { recursive: true, force: true })`,
      `const lock = join(d, 'queue.lock')\nfs.rmSync(lock, { force: true })`,
    ]
    for (const src of clean) assert.deepEqual(rawRedLockDeletes(src), [], src)
    const sh = 'LOCK_FILE="${STATE_DIR}/main-red.lock"\n'
    for (const line of [
      'printf x >"$LOCK_FILE"',
      'rm -f -- "$LOCK_FILE"',
      'mv -f -- "$tmp" "$LOCK_FILE"',
      'echo x > "${LOCK_FILE}"',
      'rm -f "$STATE_DIR/main-red.lock"',
    ])
      assert.equal(rawShellRedLockMutations(sh + line).length, 1, line)
    for (const line of [
      'red_lock_cli clear --file "$LOCK_FILE" --id "$id" >/dev/null',
      'printf x | red_lock_cli stamp --file "$LOCK_FILE" --mode replace >/dev/null',
      'red_lock_summary() { tr "\\n" "; " <"$LOCK_FILE" 2>/dev/null; }',
      '{ exec {fd}>>"$REF_LOCK_FILE"; }',
      '# rm -f "$LOCK_FILE" (comment)',
    ])
      assert.deepEqual(rawShellRedLockMutations(sh + line), [], line)
  })

  test('the KIS single-reader detector flags each bypass shape and ignores a stringify round trip', () => {
    const parse = (src: string) => ts.createSourceFile('f.mts', src, ts.ScriptTarget.Latest, true)
    const bad = [
      'const a = JSON.parse(row.snapshotJson)',
      'const b = JSON.parse(String(r.snapshot_json))',
      'const c = parseKernelInputSnapshot(row.snapshotJson)',
    ].join('\n')
    assert.deepEqual(kisReaderViolations('scripts/fixture.mts', parse(bad)), [
      '1: raw_json_parse_of_snapshot_json',
      '2: raw_json_parse_of_snapshot_json',
      '3: inline_only_read_of_store_row',
    ])
    const reader = 'src/server/verify/replay/kernel-input-snapshot.ts'
    assert.deepEqual(
      kisReaderViolations(
        reader,
        parse('function other(json: string) { return JSON.parse(json) }'),
      ),
      ['1: json_parse_outside_single_reader'],
    )
    const dump = parse('parseKernelInputSnapshot(JSON.stringify(dump))')
    assert.deepEqual(kisReaderViolations('scripts/fixture.mts', dump), [])
  })

  test('the broker body scanner flags un-narrowed capture reads and accepts narrowed ones', () => {
    const parse = (src: string) => ts.createSourceFile('x.ts', src, ts.ScriptTarget.Latest, true)
    const src = (narrow: string) => `
      import type { BrokerExchangeResult } from 'x'
      async function a(ctx: any) { const res = await ctx.broker.executeHttp({}); ${narrow}; return res.body }
      function b(e: { res: BrokerExchangeResult; n: number }) { const { res } = e; return res['body'] + e.res.body }
      function c(list: BrokerExchangeResult[]) { return list.length }
      function d(req: any) { return { ...req, onRawResponse: (raw: any) => { const { body } = raw } } }`
    const paths = (text: string) =>
      scanBrokerBodyReads(parse(text))
        .map(v => v.path)
        .sort()
    assert.deepEqual(paths(src('')), ['e.res', 'raw', 'res', 'res'])
    assert.deepEqual(paths(src('if (res.bodyTruncated) throw 0')), ['e.res', 'raw', 'res'])
    const viaHelper = `function f(r: BrokerExchangeResult) { const c = readCompleteBrokerBody(r); return r.body }`
    assert.deepEqual(paths(viaHelper), [])
  })

  test('discovery fails closed on an empty directory and on a malformed rule module', async () => {
    const empty = join(scratch, 'empty-rules')
    mkdirSync(empty)
    assert.throws(() => ruleModuleNames(empty), /no rule modules/)
    const bad = join(scratch, 'bad-rules')
    mkdirSync(bad)
    const broken = join(bad, 'broken.mts')
    writeFileSync(broken, "export const invariant = { id: 'other' }\n")
    assert.deepEqual(ruleModuleNames(bad), ['broken.mts'])
    const mod = (await import(pathToFileURL(broken).href)) as { invariant?: unknown }
    assert.throws(
      () => invariantOf('broken.mts', mod),
      /must export `invariant: RepoInvariant` with id 'broken'/,
    )
  })
})

describe('per-file scans come from the store', () => {
  const base = { kind: 'files', files: {} } as const
  const code = /\.[cm]?[jt]s$/
  let stores = 0
  const newStore = () => ({ kind: 'on', dir: join(scratch, `store${(stores += 1)}`) }) as const

  for (const id of [
    'c59-zero-wordlist-firewall',
    'caught-error-classes',
    'cli-images-pinned',
    'closed-union-exhaustiveness',
    'dead-witness-fields',
    'fast-tests-product-boundary',
    'generated-brief-writer',
    'no-bare-not-found-outcome',
    'no-bare-pid-liveness',
    'no-invented-test-script-caps',
    'no-target-app-brand-tokens',
    'no-vacuous-clean-twin',
  ])
    test(`${id}: an unchanged file is not scanned again, a changed one is, the verdict is the same`, () => {
      const rule = rules.find(r => r.id === id)!
      const { clean, violating } = rule.fixtures
      const root = tree(violating)
      const store = newStore()
      const cached = () => {
        const before = fileCacheStats()
        const found = rule.check(createRepoContext(root, base, store))
        const now = fileCacheStats()
        return { found, hits: now.hits - before.hits, misses: now.misses - before.misses }
      }
      const fresh = () => rule.check(createRepoContext(root, base))

      const violations = fresh()
      assert.ok(violations.length > 0)
      const first = cached()
      assert.deepEqual(first.found, violations)
      assert.ok(first.misses > 0)
      const second = cached()
      assert.deepEqual(second.found, violations, 'the second run still reports every violation')
      assert.equal(second.misses, 0)
      assert.ok(second.hits > 0)

      const planted = Object.keys(violating).filter(
        rel => code.test(rel) && violating[rel] !== clean[rel],
      )
      assert.ok(planted.length > 0)
      for (const rel of planted) {
        writeFileSync(join(root, rel), `// one line down\n${violating[rel]}`)
        const moved = cached()
        assert.ok(moved.misses > 0, `${rel} changed`)
        assert.deepEqual(moved.found, fresh(), rel)
        writeFileSync(join(root, rel), clean[rel] ?? 'export {}\n')
        assert.deepEqual(cached().found, fresh(), `${rel} repaired`)
      }
    })

  test('an import is resolved against the files of this run, not of the run that stored it', () => {
    const root = tree({ 'src/a.ts': "import { b } from './b.ts'\nexport const a = b\n" })
    const store = newStore()
    const target = () => createRepoContext(root, base, store).imports('src/a.ts')[0]!.resolved
    assert.equal(target(), null)
    writeFileSync(join(root, 'src/b.ts'), 'export const b = 1\n')
    const { misses } = fileCacheStats()
    assert.equal(target(), 'src/b.ts')
    assert.equal(fileCacheStats().misses, misses, 'src/a.ts itself is served from the store')
  })

  test('a fixture tree is scanned without the store', () => {
    const before = fileCacheStats()
    createRepoContext(tree({ 'src/a.ts': 'export {}\n' }), base).imports('src/a.ts')
    const now = fileCacheStats()
    assert.deepEqual([now.hits, now.misses], [before.hits, before.misses])
    assert.equal(now.bypassed, before.bypassed + 1)
  })
})

describe('rule parts (--shard k/n)', () => {
  const names = ruleModuleNames(INVARIANTS_DIR)

  test('the parts together hold every discovered rule exactly once', () => {
    for (const n of [1, 2, 3, 4, 7, names.length]) {
      const parts = Array.from({ length: n }, (_, i) => shardRuleModules(names, { k: i + 1, n }))
      assert.deepEqual(parts.flat().sort(), names, `n=${n}`)
      const sizes = parts.map(p => p.length)
      assert.ok(Math.max(...sizes) - Math.min(...sizes) <= 1, `n=${n}: ${sizes.join(' ')}`)
    }
  })

  test('a part without a rule throws', () => {
    const n = names.length + 1
    assert.throws(() => shardRuleModules(names, { k: n, n }), /holds none of the \d+ rule modules/)
  })
})

describe('check-repo-invariants CLI (real process)', () => {
  const cli = (...args: string[]) =>
    spawnSync(process.execPath, [RUNNER, ...args], { encoding: 'utf8', timeout: 30_000 })
  const rule = rules.find(r => r.id === 'run-duration-single-wall-clock')!

  test('exit 1 with a FAIL line on a violating tree, exit 0 on a clean tree', () => {
    const bad = cli('--root', tree(rule.fixtures.violating), '--only', rule.id)
    assert.equal(bad.status, 1, bad.stderr)
    assert.match(bad.stderr, /FAIL \[run-duration-single-wall-clock\] \S/)
    const good = cli('--root', tree(rule.fixtures.clean), '--only', rule.id, '--json')
    assert.equal(good.status, 0, good.stderr)
    const report = JSON.parse(good.stdout) as { ok: boolean; rules: Array<{ id: string }> }
    assert.equal(report.ok, true)
    assert.deepEqual(
      report.rules.map(r => r.id),
      [rule.id],
    )
  })

  test('a violating rule fails in exactly one part, so the whole run fails', () => {
    const root = tree(rule.fixtures.violating)
    const parts = [1, 2].map(k => cli('--root', root, '--shard', `${k}/2`, '--json'))
    type Report = { rules: Array<{ id: string; violations: string[] }> }
    const reports = parts.map(r => (JSON.parse(r.stdout) as Report).rules)
    assert.deepEqual(
      reports
        .flat()
        .map(r => r.id)
        .sort(),
      rules.map(r => r.id).sort(),
      'every rule ran in one part',
    )
    const owners = reports.map(rs => rs.filter(r => r.id === rule.id && r.violations.length > 0))
    assert.deepEqual(owners.map(o => o.length).sort(), [0, 1])
    assert.equal(parts[owners.findIndex(o => o.length === 1)]!.status, 1)
  })

  test('a part without a rule fails; an unknown part is a usage error', () => {
    const n = rules.length + 1
    const empty = cli('--shard', `${n}/${n}`)
    assert.equal(empty.status, 1)
    assert.match(empty.stderr, /holds none of the/)
    for (const bad of ['3/2', '0/2', 'x']) assert.equal(cli('--shard', bad).status, 2, bad)
    assert.equal(cli('--shard', '1/2', '--only', rule.id).status, 2)
  })

  test('an unknown rule id or argument is a usage error (exit 2)', () => {
    assert.equal(cli('--only', 'no-such-rule').status, 2)
    assert.equal(cli('--bogus').status, 2)
  })
})
