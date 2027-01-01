/**
 * check-worker-brief `LEASE_CALLER_GAP_WARNING` (FIX-NO-COMMITS c): a deletion brief's `must_not_exist` symbols whose
 * direct callers sit outside the brief lease (especially kernel / parity files) are reported before dispatch; a lease
 * covering every caller stays quiet. Hermetic: a throwaway git repo + a temp symbol-map cache; the CLI case spawns
 * the real script with HOME pointed at a temp dir (<5s, zero LLM / network).
 *
 * Also the sibling Deliverable Check gates (DESIGN-JAM-META-V2 option b): a `production_caller` rule fails closed when
 * the export is referenced only from tests, and a brief whose heading cites a `DESIGN-JAM-<ID>: <option>` authority
 * must carry (and pass) its manifest even on a non-cutover slug (`check-cutover-manifest.mts` real process).
 *
 * Also the dispatch-worker velocity preamble's validation contract (PERF-50 A2): the honest ~60-90s self-check runtime
 * + 600000ms tool timeout, `node --test` only (never vitest), the INCONCLUSIVE hand-off, the coordinator-owned checks
 * a worker must not re-run; and no coding or repair prompt asks for the simulation gate (the merge gate owns it).
 *
 * Also the drainer's kernel-lease classification (infra-a7057139de; gates opus routing, kernel review, allowKernel):
 * the compiled-once `kernelFileMatcher` / per-pass memoized `kernelLeaseOf` must agree with the old per-pair rule
 * (`leaseEntryOverlaps` against every kernel path, kept here as the oracle) on manifest entries, their dirs, and
 * fuzzed `**` / `*` / `?` / brace / trailing-`/` lease globs, and throw like it on unsupported glob shapes.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { scanLeaseCallerGaps } from '../scripts/lib/brief-lease-caller-gap.mts'
import {
  deliverableCheckRequirement,
  evaluateDeliverableCheck,
  parseDeliverableCheck,
  validateMustExistRules,
} from '../scripts/lib/cutover-manifest-check.mts'
import { forbiddenReason } from '../scripts/lib/claude-hooks.mts'
import { buildVelocityPreamble } from '../scripts/lib/dispatch-velocity-preamble.mts'
import {
  KERNEL_PATHS,
  kernelFileMatcher,
  kernelLeaseOf,
  leaseEntryOverlaps,
} from '../scripts/lib/coord-backlog-drainer-kernel.mts'
import { fastImportRepo, fixtureCommit } from './helpers/git-fixture-template.ts'
import { type CliMain, runCliInProcess } from './helpers/run-cli-in-process.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const greening = pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-greening.mjs')).href
const { buildGreeningDag, fileInLease } = (await import(greening)) as {
  buildGreeningDag: (o: { failures: object[]; prefix: string }) => { prompts: { text: string }[] }
  fileInLease: (file: string, lease: readonly string[]) => boolean
}
const { loadKernelManifest } = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-kernel-review.mjs')).href
)) as { loadKernelManifest(root: string): Set<string> }
const CHECK_WORKER_BRIEF = join(REPO_ROOT, 'scripts/check-worker-brief.mjs')
const { main: checkWorkerBrief } = (await import(pathToFileURL(CHECK_WORKER_BRIEF).href)) as {
  main: CliMain
}
const { buildHealPrompt } = await import('../scripts/lib/ci-heal-prompt.mts')
const { buildOpusReviewRepairPrompt, SEAM_CONTRACT_PREAMBLE } = (await import(
  '../scripts/lib/kovo-dispatch-velocity.mjs' as string
)) as {
  buildOpusReviewRepairPrompt: (branch: string, findings: object[]) => string
  SEAM_CONTRACT_PREAMBLE: string
}
const { buildFixBrief } = (await import('../scripts/run-babysitter.mjs' as string)) as {
  buildFixBrief: (o: object) => string
}
const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-lease-caller-gap-'))
  roots.push(d)
  return d
}

const FILES: Record<string, string> = {
  'src/lib/target.ts':
    'export function oldFn() {}\nexport interface Port { legacy(): void; keep: number }\nexport const kept = 1\n',
  'src/server/kernel/k.ts': "import { oldFn } from '../../lib/target'\noldFn()\n",
  'src/app/user.ts':
    "import { oldFn, type Port } from '../lib/target'\nexport const f = (p: Port) => (oldFn(), p.legacy())\n",
  'src/app/other.ts':
    "import { kept } from '../lib/target'\n// legacy is only named in a comment\nexport const y = kept\n",
  'tests/parity/p.test.ts': "import { kept } from '../../src/lib/target'\nvoid kept\n",
}

/** One committed repo for every case: the scans only read it (each caches its symbol map elsewhere). */
const repo = fastImportRepo(
  `${fixtureCommit('main', 'base', FILES)}done\n`,
  join(tmp(), 'repo'),
).repo

const brief = (lease: readonly string[], mustNotExist: readonly object[]) =>
  [
    '# Stream: retire old helper',
    '',
    'Raw-Facts / Subtraction: deletes the old helper.',
    '',
    '## Strictly Scoped File Lease',
    ...lease.map(p => `- \`${p}\``),
    '',
    '## Deliverable Check',
    '```json',
    JSON.stringify({ must_not_exist: mustNotExist }),
    '```',
    '',
  ].join('\n')

const CALL = { kind: 'call_pattern', glob: 'src/**/*.ts', callee: 'oldFn' }
const MEMBER = { kind: 'member', file: 'src/lib/target.ts', container: 'Port', name: 'legacy' }
const FILE = { kind: 'file', path: 'src/lib/target.ts' }

async function scan(lease: readonly string[], rules: readonly object[]) {
  return scanLeaseCallerGaps({
    briefText: brief(lease, rules),
    lease,
    inLease: f => fileInLease(f, lease),
    repoRoot: repo,
    cacheDir: join(tmp(), 'symbol-maps'),
  })
}

describe('scanLeaseCallerGaps', () => {
  it('flags an unleased kernel caller of a deleted call pattern as hard-fenced', async () => {
    const out = await scan(['src/lib/target.ts', 'src/app/**'], [CALL])
    assert.deepEqual(out, {
      kind: 'scanned',
      gaps: [
        {
          rule: 'call oldFn(...) in src/**/*.ts',
          unleased: ['src/server/kernel/k.ts'],
          fenced: ['src/server/kernel/k.ts'],
        },
      ],
    })
  })

  it('narrows a member deletion to importers that reference the member (AST, not comments)', async () => {
    const out = await scan(['src/lib/target.ts'], [MEMBER])
    assert.equal(out.kind, 'scanned')
    assert.deepEqual(out.kind === 'scanned' && out.gaps.map(g => g.unleased), [['src/app/user.ts']])
  })

  it('lists every direct importer of a deleted file, parity tests fenced', async () => {
    const out = await scan(['src/lib/target.ts'], [FILE])
    assert.equal(out.kind, 'scanned')
    const [gap] = out.kind === 'scanned' ? out.gaps : []
    assert.deepEqual(gap?.unleased, [
      'src/app/other.ts',
      'src/app/user.ts',
      'src/server/kernel/k.ts',
      'tests/parity/p.test.ts',
    ])
    assert.deepEqual(gap?.fenced, ['src/server/kernel/k.ts', 'tests/parity/p.test.ts'])
  })

  it('stays quiet when the lease covers every caller, and skips briefs without deletion rules', async () => {
    const all = ['src/**', 'tests/parity/**']
    assert.deepEqual(await scan(all, [CALL, MEMBER, FILE]), { kind: 'scanned', gaps: [] })
    const none = await scanLeaseCallerGaps({
      briefText: '# no manifest\n',
      lease: all,
      inLease: () => true,
      repoRoot: REPO_ROOT,
      cacheDir: join(tmp(), 'unused'),
    })
    assert.deepEqual(none, { kind: 'skipped', reason: 'no_deletion_rules' })
  })
})

describe('check-worker-brief CLI', () => {
  const invocation = (lease: readonly string[], ...flags: string[]) => {
    const file = join(tmp(), 'brief.md')
    writeFileSync(file, brief(lease, [CALL]))
    return { args: [file, '--repo-root', repo, ...flags], env: { HOME: tmp() } }
  }
  const run = (lease: readonly string[], ...flags: string[]) => {
    const { args, env } = invocation(lease, ...flags)
    return runCliInProcess(checkWorkerBrief, args, { env })
  }

  it('warns (advisory exit 0, real process; exit 1 under --strict-callers) on an unleased kernel caller', async t => {
    const { args, env } = invocation(['src/lib/target.ts', 'src/app/**'])
    const r = await spawnAsync(t, process.execPath, [CHECK_WORKER_BRIEF, ...args], {
      cwd: REPO_ROOT,
      env: { ...process.env, ...env },
      timeout: 30_000,
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(
      r.stderr,
      /LEASE_CALLER_GAP_WARNING call oldFn\(\.\.\.\) in src\/\*\*\/\*\.ts: 1 unleased direct caller\(s\): src\/server\/kernel\/k\.ts hard-fenced/,
    )
    const strict = await run(['src/lib/target.ts', 'src/app/**'], '--strict-callers')
    assert.equal(strict.status, 1)
  })

  it('stays quiet when every caller is leased', async () => {
    const r = await run(['src/**'], '--strict-callers')
    assert.equal(r.status, 0, r.stderr)
    assert.doesNotMatch(r.stderr, /LEASE_CALLER_GAP/)
  })
})

// ---------------------------------------------------------------------------------------------
// `production_caller` + Design-Jam Deliverable Check enforcement
// ---------------------------------------------------------------------------------------------

const EXPORTER =
  'export function mintWidget(): number {\n  return 1\n}\nexport type WidgetT = { a: 1 }\n'
const PC_RULE = { kind: 'production_caller', file: 'src/widget.ts', export: 'mintWidget' }
const JAM_HEAD = '# Stream: feat-widget (`DESIGN-JAM-WIDGET: a` — widget)'

function writeTree(files: Record<string, string>): string {
  const dir = tmp()
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), text)
  }
  return dir
}

function manifestBrief(rules: unknown[], heading = '# Stream: feat-widget'): string {
  const json = JSON.stringify({ must_exist: rules })
  return `${heading}\n\n## Goal\nship it\n\n## Deliverable Check\n\n\`\`\`json\n${json}\n\`\`\`\n`
}

async function evalRules(dir: string, rules: unknown[]) {
  const parsed = parseDeliverableCheck(manifestBrief(rules))
  if (parsed.kind !== 'present') throw new Error(`manifest not present: ${JSON.stringify(parsed)}`)
  return evaluateDeliverableCheck(parsed.manifest, dir)
}

describe('Deliverable Check production_caller rule', () => {
  it('passes on static, .js-specifier, table and destructured dynamic-import callers in src/', async () => {
    const callers = [
      "import { mintWidget as mint } from '../widget.ts'\nexport const x = mint()\n",
      "import { mintWidget } from '../widget.js'\nexport const table = { mintWidget }\n",
      "export async function go() {\n  const { mintWidget: m } = await import('../widget.ts')\n  return m()\n}\n",
      "import * as w from '../widget'\nexport const y = w.mintWidget()\n",
    ]
    for (const caller of callers) {
      const dir = writeTree({ 'src/widget.ts': EXPORTER, 'src/app/run.ts': caller })
      assert.deepEqual(await evalRules(dir, [PC_RULE]), [], caller)
    }
  })

  it('fails closed naming the gap when only tests reference the export', async () => {
    const dir = writeTree({
      'src/widget.ts': EXPORTER,
      'src/other.ts': 'export const y = 2\n',
      'src/widget.test.ts': "import { mintWidget } from './widget.ts'\nmintWidget()\n",
      'tests/widget.test.ts': "import { mintWidget } from '../src/widget.ts'\nmintWidget()\n",
    })
    const [f, ...rest] = await evalRules(dir, [PC_RULE])
    assert.deepEqual(rest, [])
    assert.equal(f?.code, 'DELIVERABLE_MISSING')
    assert.match(f!.detail, /no production caller: 0 of 1 non-test src\/\*\*\/\*\.ts files/)
    assert.match(f!.detail, /only test callers: src\/widget\.test\.ts:2/)
  })

  it('fails on import-only, type-only value and unexported symbols; type exports count type imports', async () => {
    const dir = writeTree({
      'src/widget.ts': EXPORTER,
      'src/a.ts': "import { mintWidget } from './widget.ts'\nexport const z = 1\n",
      'src/b.ts':
        "import type { WidgetT } from './widget.ts'\nexport const w: WidgetT = { a: 1 }\n",
      'src/c.ts':
        "import type { mintWidget } from './widget.ts'\nexport let m: typeof mintWidget | null = null\n",
    })
    assert.match((await evalRules(dir, [PC_RULE]))[0]!.detail, /no production caller/)
    assert.deepEqual(await evalRules(dir, [{ ...PC_RULE, export: 'WidgetT' }]), [])
    const unexported = writeTree({
      'src/widget.ts': 'function mintWidget() {}\nmintWidget()\n',
      'src/a.ts': "import { mintWidget } from './widget.ts'\nmintWidget()\n",
    })
    assert.equal(
      (await evalRules(unexported, [PC_RULE]))[0]?.detail,
      'src/widget.ts does not export mintWidget',
    )
  })

  it('honours callerGlob; schema stays strict and DAG `requires` never accepts the kind', async () => {
    const dir = writeTree({
      'scripts/lib/w.mts': EXPORTER,
      'scripts/run.mts': "import { mintWidget } from './lib/w.mts'\nmintWidget()\n",
    })
    const rule = { ...PC_RULE, file: 'scripts/lib/w.mts', callerGlob: 'scripts/**/*.mts' }
    assert.deepEqual(await evalRules(dir, [rule]), [])
    assert.match(
      (await evalRules(dir, [{ ...rule, callerGlob: 'src/**/*.ts' }]))[0]!.detail,
      /matched 0 non-test/,
    )
    assert.equal(
      parseDeliverableCheck(manifestBrief([{ ...PC_RULE, export: 'a-b', extra: 1 }])).kind,
      'invalid',
    )
    assert.equal(validateMustExistRules([PC_RULE], 'requires').length, 1)
  })
})

describe('Design-Jam Deliverable Check enforcement', () => {
  it('requires a block for cutover slugs and Design-Jam headings; legacy briefs stay optional', () => {
    assert.equal(
      deliverableCheckRequirement({ stream: 'feat-widget', brief: JAM_HEAD }).kind,
      'required',
    )
    assert.equal(
      deliverableCheckRequirement({ stream: 'app-cutover-r2', brief: '' }).kind,
      'required',
    )
    const prose = '# Stream: feat-widget\n\nmentions `DESIGN-JAM-WIDGET: a` in prose only'
    assert.equal(
      deliverableCheckRequirement({ stream: 'feat-widget', brief: prose }).kind,
      'optional',
    )
  })

  it('check-cutover-manifest (real process) fails a jam brief missing its block or dropping a deliverable', async t => {
    const dir = writeTree({
      'src/widget.ts': EXPORTER,
      'absent.md': `${JAM_HEAD}\n\n## Goal\nship it\n`,
      'dropped.md': manifestBrief([PC_RULE, { kind: 'file', path: 'src/dropped.ts' }], JAM_HEAD),
    })
    const cli = (b: string) =>
      spawnAsync(
        t,
        process.execPath,
        [
          join(REPO_ROOT, 'scripts/check-cutover-manifest.mts'),
          '--brief',
          join(dir, b),
          '--repo',
          dir,
          '--stream',
          'feat-widget',
        ],
        { cwd: REPO_ROOT, timeout: 30_000 },
      )
    const [absent, dropped] = await Promise.all([cli('absent.md'), cli('dropped.md')])
    assert.equal(absent.status, 1, absent.stderr)
    assert.match(
      absent.stderr,
      /Design-Jam stream \(`DESIGN-JAM-WIDGET: a`\) requires a "## Deliverable Check"/,
    )
    assert.equal(dropped.status, 1, dropped.stderr)
    assert.match(dropped.stderr, /DELIVERABLE_MISSING production_caller of mintWidget/)
    assert.match(dropped.stderr, /DELIVERABLE_MISSING file src\/dropped\.ts/)
  })

  it('check-worker-brief rejects a jam brief without a Deliverable Check', async () => {
    const file = join(tmp(), 'brief.md')
    writeFileSync(file, `${JAM_HEAD}\n\n## Goal\nship it\n`)
    const r = await runCliInProcess(checkWorkerBrief, [file], { env: { HOME: tmp() } })
    assert.equal(r.status, 1, r.stderr)
    assert.match(`${r.stdout}${r.stderr}`, /\[deliverable-check-required\]/)
  })
})

describe('dispatch-worker velocity preamble validation contract', () => {
  const preamble = (hasSelfCheck: boolean) =>
    buildVelocityPreamble({
      worktree: '/wt',
      readFile: p => {
        if (hasSelfCheck && p.endsWith('scripts/worker-self-check.sh'))
          return '#!/usr/bin/env bash\n'
        throw new Error(`ENOENT ${p}`)
      },
    }).text

  it('self-check checkout: honest runtime, node --test only, INCONCLUSIVE hand-off, coordinator-owned checks', () => {
    const text = preamble(true)
    assert.doesNotMatch(text, /~15s/)
    assert.match(
      text,
      /worker-self-check\.sh --fix` takes ~60-90s: run it with Bash `timeout: 600000`/,
    )
    assert.match(text, /This repo uses `node --test <file>` \(NEVER `npx vitest run`\)/)
    assert.deepEqual(text.match(/vitest/g), ['vitest'], 'vitest appears only in the NEVER rule')
    assert.match(
      text,
      /final `INCONCLUSIVE` line \(static ratchets exit 75 = no verdict, deferred to the merge gate\)/,
    )
    for (const check of ['check-contract-change', 'check-kis-flips', 'check-kernel-review'])
      assert.match(text, new RegExp(`coordinator-owned \`--base main\` checks \\(.*\`${check}\``))
  })

  it('names the session test command only in a checkout that has it', () => {
    const command = /run them with `node scripts\/session-tests\.mts <files>`.*free Mac/
    assert.doesNotMatch(preamble(true), /session-tests/)
    const { text } = buildVelocityPreamble({ worktree: '/wt', readFile: () => '' })
    assert.match(text, command)
  })

  it('no coding or repair prompt asks for the simulation gate; the preamble names the edited suites instead', () => {
    const file = 'src/lib/target.ts'
    const greeningDag = buildGreeningDag({
      failures: [
        { label: 'unit', status: 1, tail: [`${file}: error`], ratchet: null, pure: false },
      ],
      prefix: 'green',
    })
    assert.equal(greeningDag.prompts.length, 1)
    const preambles = { 'preamble, self-check': preamble(true), 'preamble, older': preamble(false) }
    const prompts: Record<string, string> = {
      ...preambles,
      seam: SEAM_CONTRACT_PREAMBLE,
      'opus repair': buildOpusReviewRepairPrompt('agents/x', [
        { severity: 'P0', ruleId: 'R1', file, line: 1, proof: 'unwired', edge: '' },
      ]),
      greening: greeningDag.prompts[0]!.text,
      'ci heal': buildHealPrompt({
        dossier: { runId: '1', headSha: 'c', url: '', failedJobs: [], suspectCommits: [] },
        attempt: 1,
        maxAttempts: 3,
        branch: 'main',
        stream: 'x',
      }),
      'worker-gate hook':
        forbiddenReason(['bash', 'scripts/worker-gate.sh'], () => assert.fail('no git needed')) ??
        '',
      babysitter: buildFixBrief({
        tag: 'run-x',
        command: ['node', 'scripts/widget.mts'],
        verdict: {
          verdict: 'ABORT_STRUCTURAL',
          rootCause: 'stall',
          fileLine: `${file}:1`,
          fixSummary: 'close it',
          recommendedFixLease: [file],
        },
        logPath: 'run.log',
      }),
    }
    for (const [name, text] of Object.entries(prompts)) {
      assert.doesNotMatch(text, /sim-gate/, name)
      assert.match(text, /worker-self-check\.sh --fix|node --test/, `${name} still names a check`)
    }
    for (const [name, text] of Object.entries(preambles))
      assert.match(
        text,
        /`tests\/sim\/`, `tests\/kernel-prop\/`, `tests\/chaos\/` or a `tests\/stateful-sim-\*` file, run that file with `node --test`; leave the full simulation gate to the merge gate\./,
        name,
      )
  })
})

describe('drainer kernel-lease matcher agrees with the per-pair oracle', () => {
  const manifest = [...loadKernelManifest(REPO_ROOT)]
  const kernelPaths = [...KERNEL_PATHS, ...manifest]
  const oracle = (file: string) => kernelPaths.some(path => leaseEntryOverlaps(file, path))
  const fuzz = (seed: number, count: number): string[] => {
    let s = seed
    const rand = (n: number) => ((s = (s * 1103515245 + 12345) >>> 0) >>> 8) % n
    const pick = <T>(xs: readonly T[]): T => xs[rand(xs.length)]
    const segs = manifest.flatMap(f => f.split('/'))
    const shapes = [
      () => '**',
      () => '*',
      (seg: string) => `${seg.slice(0, 1 + rand(seg.length))}*`,
      (seg: string) => seg.replace(/[a-z]/, '?'),
      (seg: string) => `{${seg},${pick(segs)}}`,
      () => pick(segs),
      (seg: string) => seg,
    ]
    return Array.from({ length: count }, () => {
      const base = pick(manifest).split('/')
      const parts = base.slice(0, 1 + rand(base.length)).map(seg => pick(shapes)(seg))
      return parts.join('/') + (rand(4) === 0 ? '/' : '')
    })
  }

  it('on sampled manifest entries, their dirs, hand-picked and fuzzed globs', () => {
    const fast = kernelFileMatcher(kernelPaths)
    const sampled = manifest.filter((_, i) => i % 8 === 0)
    const cases = [
      ...sampled,
      ...sampled.map(f => f.split('/').slice(0, -1).join('/')).filter(Boolean),
      'src/server/kernel',
      'src/server/kernel/',
      './src/server/proof-kernel/x.ts',
      'src/**',
      '**',
      'scripts/*.json',
      'scripts/lib/coord-backlog-drainer.mts',
      'tests/foo/',
      'src/server/{engine,kernel}/**',
      ...fuzz(7, 120),
    ]
    let hits = 0
    for (const file of cases) {
      const want = oracle(file)
      if (want) hits++
      assert.equal(fast(file), want, file)
    }
    assert.ok(hits > 0 && hits < cases.length, 'cases cover both verdicts')
    const lease = kernelLeaseOf(REPO_ROOT)
    for (const files of [
      ['src/server/kernel/'],
      ['scripts/lib/a.mts', 'tests/b.test.ts'],
      [],
      sampled.slice(0, 2),
    ])
      assert.equal(lease(files), files.some(oracle), JSON.stringify(files))
  })

  it('throws like the oracle on unsupported glob shapes', () => {
    const fast = kernelFileMatcher(kernelPaths)
    for (const bad of ['src/{a,{b,c}}/x.ts', 'src/a}/x.ts']) {
      assert.throws(() => oracle(bad))
      assert.throws(() => fast(bad))
    }
  })
})
