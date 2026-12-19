// @isolated: runCliInProcess changes cwd to each fixture to exercise the default scan and baseline paths.
/**
 * Bitter-Lesson factory: heuristic scanner (AST regex lines + frozen wordlists, `@syntactic-regex` exemption),
 * pain-weighted ranking over synthetic Gate-2 veto summaries, the shrink-only ratchet, the `$0`-replay gated
 * wave ledger, and the atomic live board. CLIs run against temp fixture trees; nothing
 * touches ~/.config or ~/runs.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  blPainScore,
  collectGate2Vetoes,
  rankBlClusters,
  scanBlDebt,
  scanBlHeuristicFiles,
} from '../scripts/lib/bl-audit-debt.mts'
import { main as factory } from '../scripts/bitter-lesson-factory.mts'
import { main as ratchet } from '../scripts/check-bl-heuristic-ratchet.mts'
import { runCliInProcess, type CliMain } from './helpers/run-cli-in-process.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RATCHET = join(ROOT, 'scripts', 'check-bl-heuristic-ratchet.mts')
const FACTORY = join(ROOT, 'scripts', 'bitter-lesson-factory.mts')
const NOW = '2026-12-13T12:00:00.000Z'
const { KOVO_GATE_BASE_REF: _base, ...ENV } = process.env
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

function tmp(prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}
function write(base: string, rel: string, text: string): void {
  mkdirSync(dirname(join(base, rel)), { recursive: true })
  writeFileSync(join(base, rel), text)
}
function run(main: CliMain, cwd: string, args: string[]) {
  return runCliInProcess(main, args, { cwd, env: { KOVO_GATE_BASE_REF: undefined } })
}

const SCANNED = [
  'export const A_RE = /a+/',
  "const b = s.replace(/x/g, '')",
  '// @syntactic-regex: wire-grammar',
  'const tagged = s.split(/,\\s*/)',
  'const sameLine = s.split(/;/) // @syntactic-regex: wire-grammar',
  "const path = 'a/b/' + x / 2 // not a regex",
  "const WORDS = new Set(['alpha', 'beta'])",
  'const MORE = Object.freeze([/^x/, `gamma`] as const)',
  "const SPREAD: ReadonlySet<string> = new Set<string>([...['a', 'b'], 'c'])",
  '// @syntactic-regex: lexer',
  "const TAGGED_WORDS = new Set(['delta'])",
  'const NUMS = new Set([200, 201])',
  "const MIXED = new Set([ident, 'x'])",
  'const EMPTY = new Set()',
  'const FROM = new Set(list)',
].join('\n')

/** `src/server` fixture: `hot/` (heavy heuristics, no vetoes) vs `pain/` (lighter, but declares live codes). */
function serverFixture(): string {
  const dir = tmp('bl-factory-')
  const lines = (n: number, tag: string) =>
    Array.from({ length: n }, (_, i) => `export const ${tag}${i}_RE = /${tag}${i}/`).join('\n')
  write(dir, 'src/server/hot/deep/a.ts', lines(12, 'H'))
  write(
    dir,
    'src/server/pain/core/b.ts',
    `${lines(8, 'P')}\nexport const code = 'probe_vetoed_here'\n`,
  )
  write(dir, 'src/server/pain/core/c.ts', "export const words = new Set(['w1', 'w2'])\n")
  write(dir, 'src/server/top.ts', lines(2, 'T'))
  write(dir, 'src/server/hot/deep/a.test.ts', lines(50, 'X'))
  return dir
}

describe('bitter-lesson factory', { concurrency: true }, () => {
  describe('bl heuristic scanner', { concurrency: true }, () => {
    it('counts regex lines and literal-only frozen wordlists; @syntactic-regex tags and tests are exempt', () => {
      const dir = tmp('bl-scan-')
      write(dir, 'srv/mod/x.ts', SCANNED)
      write(dir, 'srv/mod/x.test.ts', SCANNED)
      write(dir, 'srv/mod/__tests__/y.ts', SCANNED)
      write(dir, 'srv/top.ts', 'export const T_RE = 1\nexport const t = T_RE + 1\n')
      const files = scanBlHeuristicFiles(join(dir, 'srv'))
      assert.deepEqual(
        files.map(f => [f.file, f.regexHits, f.wordlistSets]),
        [
          ['mod/x.ts', 3, 3],
          ['top.ts', 1, 0],
        ],
        'a `_RE` declaration name alone never counts; its read does (naming convention)',
      )
      // `MORE` carries a regex literal line too: A_RE, replace(/x/g), Object.freeze([/^x/ ...]).
      const [mod] = scanBlDebt(join(dir, 'srv'))
      assert.deepEqual(mod, { subdir: 'mod', files: 1, loc: 15, regexHits: 3, wordlistSets: 3 })
    })

    it('counts AST regex definitions / references per line; template literals and path strings never hit', () => {
      const dir = tmp('bl-ast-')
      const templates = [
        'export const a = `${base}/foo/`',
        'export const b = `${x}/v1/${y}/items/`',
        "export const c = { u: `${o}/p/`, q: 'a/b/' }",
        'export const d = f(`${o}/p/`, `}/q/`)',
        'export const e = total / count / 2',
      ]
      const real = [
        'export const lit = /foo/i',
        "export const ctor = new RegExp(src, 'g')",
        "export const bare = RegExp('x')",
        'export const arrow = (s: string) => /a/.test(s)',
        'export const both = [/x/, /y/]',
      ]
      write(dir, 'srv/tpl/t.ts', templates.join('\n'))
      write(dir, 'srv/real/r.ts', real.join('\n'))
      const files = scanBlHeuristicFiles(join(dir, 'srv'))
      assert.deepEqual(
        files.map(f => [f.file, f.regexHits, f.regexDefinitions, f.regexReferences]),
        [
          ['real/r.ts', 5, 6, 0],
          ['tpl/t.ts', 0, 0, 0],
        ],
      )
    })
  })

  describe('bl pain-weighted ranker', { concurrency: true }, () => {
    it('cross-joins recent Gate-2 reject codes into the declaring cluster; stale / missing runs are inert', async t => {
      const dir = serverFixture()
      const root = join(dir, 'src/server')
      const runs = tmp('bl-runs-')
      write(
        runs,
        'shard/gate2-digest/app/vuln/overview.json',
        JSON.stringify({
          runs: [{ topRejectReasons: [{ reasonCode: 'probe_vetoed_here', count: 6 }] }],
        }),
      )
      write(
        runs,
        'shard/cell-1/summary.json',
        JSON.stringify({ findings: [{ rejectedBy: 'probe_vetoed_here' }] }),
      )
      write(runs, 'shard/cell-2/summary.json', '{not json')
      write(
        runs,
        'old/overview.json',
        JSON.stringify({ reasonCode: 'probe_vetoed_here', count: 1000 }),
      )
      const old = new Date('2026-01-01T00:00:00Z')
      utimesSync(join(runs, 'old/overview.json'), old, old)

      const nowMs = Date.parse(NOW)
      const vetoes = collectGate2Vetoes(runs, { nowMs })
      assert.equal(vetoes.summaryFiles, 2)
      assert.deepEqual(vetoes.codes, { probe_vetoed_here: 7 })
      assert.equal(vetoes.totalHits, 7)
      assert.equal(vetoes.errors.length, 1)
      assert.match(vetoes.errors[0]!, /^gate2_summary_unparsable:shard\/cell-2\/summary\.json:/)

      const ranked = rankBlClusters({ root, vetoes })
      assert.deepEqual(
        ranked.map(c => [c.cluster, c.regexHits, c.wordlistSets, c.liveVetoHits]),
        [
          ['pain/core', 8, 1, 7],
          ['hot/deep', 12, 0, 0],
          ['<root>', 2, 0, 0],
        ],
      )
      assert.equal(ranked[0]!.painScore, blPainScore(9, 7))
      assert.equal(ranked[0]!.painScore, 9 * (1 + Math.log2(8)))
      assert.deepEqual(ranked[0]!.vetoCodes, [{ code: 'probe_vetoed_here', hits: 7 }])
      assert.deepEqual(ranked[0]!.topFiles[0], {
        ...{ file: 'pain/core/b.ts', regexHits: 8, wordlistSets: 0, liveVetoHits: 7 },
      })

      const quiet = rankBlClusters({
        root,
        vetoes: collectGate2Vetoes(join(runs, 'absent'), { nowMs }),
      })
      assert.deepEqual(
        quiet.map(c => [c.cluster, c.liveVetoHits, c.painScore]),
        [
          ['hot/deep', 0, 12],
          ['pain/core', 0, 9],
          ['<root>', 0, 2],
        ],
      )

      const cli = await spawnAsync(
        t,
        process.execPath,
        [FACTORY, '--rank', '--json', '--runs-dir', runs, '--now', NOW, '--limit', '2'],
        { cwd: dir, env: ENV, signal: t.signal },
      )
      assert.equal(cli.status, 0, cli.stderr)
      const out = JSON.parse(cli.stdout)
      assert.equal(out.root, 'src/server')
      assert.equal(out.veto.totalHits, 7)
      assert.deepEqual(
        out.clusters.map((c: { cluster: string }) => c.cluster),
        ['pain/core', 'hot/deep'],
      )
    })
  })

  describe('bl shrink-only heuristic ratchet', { concurrency: true }, () => {
    it('passes on equal / shrink, fails closed with exact file:delta lines on growth, never raises', async t => {
      const dir = serverFixture()
      const missing = await spawnAsync(t, process.execPath, [RATCHET], {
        cwd: dir,
        env: ENV,
        signal: t.signal,
      })
      assert.equal(missing.status, 2, 'missing baseline fails closed')
      const init = await run(ratchet, dir, ['--write-baseline'])
      assert.equal(init.status, 0, init.stderr)
      const baseline = JSON.parse(
        readFileSync(join(dir, 'scripts/bl-heuristic-baseline.json'), 'utf8'),
      )
      assert.deepEqual(baseline.total, { regexHits: 22, wordlistSets: 1 })
      assert.deepEqual(baseline.subdirs, {
        '<root>': { regexHits: 2, wordlistSets: 0 },
        hot: { regexHits: 12, wordlistSets: 0 },
        pain: { regexHits: 8, wordlistSets: 1 },
      })
      const equal = await run(ratchet, dir, [])
      assert.equal(equal.status, 0, equal.stderr)
      assert.match(equal.stdout, /^PASS bl-heuristic ratchet: regexHits 22\/22, wordlistSets 1\/1/)

      write(dir, 'src/server/hot/deep/a.ts', 'export const H0_RE = /h/\n')
      const shrunk = await run(ratchet, dir, [])
      assert.equal(shrunk.status, 0, shrunk.stderr)
      assert.match(shrunk.stdout, /NOTE shrunk below baseline .*hot: regexHits -11/)

      write(
        dir,
        'src/server/pain/core/new.ts',
        "export const N_RE = /n/\nconst W = new Set(['x'])\n",
      )
      const grown = await run(ratchet, dir, [])
      assert.equal(grown.status, 1)
      assert.match(
        grown.stderr,
        /src\/server\/pain\/: regexHits 8 -> 9 \(\+1\), wordlistSets 1 -> 2 \(\+1\)/,
      )
      assert.match(
        grown.stderr,
        /^ {2}src\/server\/pain\/core\/new\.ts: regexHits \+1, wordlistSets \+1$/m,
      )
      assert.doesNotMatch(grown.stderr, /hot/)
      const raise = await run(ratchet, dir, ['--write-baseline'])
      assert.equal(raise.status, 1, 'write-baseline never raises an allowance')
      assert.deepEqual(
        JSON.parse(readFileSync(join(dir, 'scripts/bl-heuristic-baseline.json'), 'utf8')),
        baseline,
      )

      rmSync(join(dir, 'src/server/pain/core/new.ts'))
      const tighten = await run(ratchet, dir, ['--write-baseline'])
      assert.equal(tighten.status, 0, tighten.stderr)
      const tight = JSON.parse(
        readFileSync(join(dir, 'scripts/bl-heuristic-baseline.json'), 'utf8'),
      )
      assert.deepEqual(tight.subdirs.hot, { regexHits: 1, wordlistSets: 0 })
    })

    it('the committed scripts/bl-heuristic-baseline.json holds on this checkout', async () => {
      const r = await run(ratchet, ROOT, [])
      assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
      const json = await run(ratchet, ROOT, ['--json'])
      assert.equal(json.status, 0, json.stderr)
      const out = JSON.parse(json.stdout)
      assert.equal(out.ok, true)
      assert.deepEqual(out.growth, [], 'every subdir AST count stays <= the committed baseline')
      assert.match(out.provenance.commit, /^[0-9a-f]{40,64}$/)
      assert.equal(out.provenance.aggregation, 'ast-regex-definitions-and-references')
      assert.ok(Number.isFinite(Date.parse(out.provenance.timestamp)), out.provenance.timestamp)
    })

    it('--json records scan provenance; commit is null off-git, never guessed', async () => {
      const dir = serverFixture()
      assert.equal((await run(ratchet, dir, ['--write-baseline'])).status, 0)
      const before = Date.now()
      const r = await run(ratchet, dir, ['--json'])
      assert.equal(r.status, 0, r.stderr)
      const { provenance, current } = JSON.parse(r.stdout)
      assert.deepEqual(current, { regexHits: 22, wordlistSets: 1 })
      assert.equal(provenance.commit, null)
      assert.equal(provenance.aggregation, 'ast-regex-definitions-and-references')
      assert.ok(Date.parse(provenance.timestamp) >= before - 1000, provenance.timestamp)
    })
  })

  describe('bl factory wave ledger + live board', { concurrency: true }, () => {
    async function waveFixture() {
      const dir = serverFixture()
      assert.equal((await run(ratchet, dir, ['--write-baseline'])).status, 0)
      write(dir, 'src/server/pain/core/c.ts', 'export const words = 1\n')
      write(
        dir,
        'src/server/pain/core/b.ts',
        "export const P0_RE = /p/\nexport const code = 'probe_vetoed_here'\n",
      )
      const ledger = join(dir, 'state', 'bl-factory-ledger.json')
      const replay = (totals: Record<string, number>, incomplete = false) => {
        const p = join(dir, `replay-${Object.entries(totals).flat().join('-')}-${incomplete}.json`)
        const full = {
          replayed: 4,
          regressions: 0,
          cleanTwinFPs: 0,
          cleanTwinSnapshotsEvaluated: 2,
          ...totals,
        }
        writeFileSync(
          p,
          JSON.stringify({
            replayUnit: 'kernel_input_snapshot',
            apps: [],
            totals: full,
            incomplete,
          }),
        )
        return p
      }
      const record = (id: string, replayJson: string, cluster = 'pain') =>
        run(factory, dir, [
          ...['--record-wave', '--id', id, '--cluster', cluster, '--sha', 'abc1234def'],
          ...['--replay-json', replayJson, '--ledger', ledger, '--now', NOW],
        ])
      return { dir, ledger, replay, record }
    }

    it('--record-wave rejects dirty $0 replays and non-deleting waves; records clean waves atomically', async () => {
      const fx = await waveFixture()
      const clean = fx.replay({})
      const rejected = [
        [fx.replay({ regressions: 1 }), /regressions=1/],
        [fx.replay({ cleanTwinFPs: 2 }), /cleanTwinFPs=2/],
        [fx.replay({}, true), /incomplete replay/],
        [fx.replay({ replayed: 0 }), /replayed=0/],
        [fx.replay({ cleanTwinSnapshotsEvaluated: 0 }), /cleanTwinSnapshotsEvaluated=0/],
      ] as const
      const [none, ...dirty] = await Promise.all([
        fx.record('w0', clean, 'hot'),
        ...rejected.map(([p]) => fx.record('w1', p)),
      ])
      dirty.forEach((r, i) => {
        assert.equal(r.status, 1, r.stderr)
        assert.match(r.stderr, rejected[i]![1])
      })
      assert.equal(existsSync(fx.ledger), false, 'a rejected wave writes nothing')
      assert.equal(none.status, 1)
      assert.match(none.stderr, /no heuristic deleted in cluster 'hot'/)

      const ok = await fx.record('w1', clean)
      assert.equal(ok.status, 0, ok.stderr)
      const ledger = JSON.parse(readFileSync(fx.ledger, 'utf8'))
      assert.equal(ledger.schema, 'kovo.bl-factory-ledger/v1')
      assert.deepEqual(ledger.waves, [
        {
          ...{ id: 'w1', cluster: 'pain', sha: 'abc1234def', recordedAt: NOW },
          replay: { replayed: 4, regressions: 0, cleanTwinFPs: 0, cleanTwinSnapshotsEvaluated: 2 },
          delta: {
            cluster: { regexHits: -7, wordlistSets: -1 },
            total: { regexHits: -7, wordlistSets: -1 },
          },
          baseline: { digest: ledger.waves[0].baseline.digest, commit: null, priorWaveId: null },
        },
      ])
      assert.match(ledger.waves[0].baseline.digest, /^sha256:[0-9a-f]{64}$/)
      assert.deepEqual(readdirSync(dirname(fx.ledger)), ['bl-factory-ledger.json'], 'no tmp debris')
      assert.equal((await fx.record('w1', clean)).status, 1, 'duplicate wave id')
    })

    it('--render-live writes the Markdown board atomically', async () => {
      const fx = await waveFixture()
      assert.equal((await fx.record('w1', fx.replay({}))).status, 0)
      const board = join(fx.dir, 'out', 'bitter-lesson-factory.md')
      const r = await run(factory, fx.dir, [
        ...['--render-live', board, '--ledger', fx.ledger, '--now', NOW],
        ...['--runs-dir', join(fx.dir, 'no-runs')],
      ])
      assert.equal(r.status, 0, r.stderr)
      assert.deepEqual(JSON.parse(r.stdout), { rendered: board })
      assert.deepEqual(readdirSync(dirname(board)), ['bitter-lesson-factory.md'], 'no tmp debris')
      const md = readFileSync(board, 'utf8')
      assert.match(md, /^# Bitter-Lesson factory: live board\n/)
      assert.match(md, /\| regexHits \| 22 \| 15 \| -7 \| 7 \|/)
      assert.match(md, /\| wordlistSets \| 1 \| 0 \| -1 \| 1 \|/)
      // The fixture is not a git checkout, so the wave sha cannot be confirmed on HEAD: it stays active.
      assert.match(
        md,
        /## Active waves[^#]*\| w1 \| `pain` \| `abc1234def` \|[^\n]*\| -7 \/ -7 \|[^\n]*\| unknown \|/,
      )
      assert.match(md, /## Completed waves \(on HEAD\)\n\n_None\._/)
      assert.match(md, /## Top 10 ranked inversion clusters/)
      assert.match(md, /\| 1 \| `hot\/deep` \| 12\.0 \| 12 \| 0 \| 0 \|/)
    })
  })
})
