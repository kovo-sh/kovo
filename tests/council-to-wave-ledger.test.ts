/**
 * Real-process E2Es for `scripts/council-to-wave-ledger.mts` (Coordinator Autopilot D): a hermetic state dir, real
 * brief files linted by the dispatcher's own `lintDispatchJobs`, and the compiled ledger read back through
 * `scripts/wave-ledger.mts` (`loadLedger` + `launchableJobs`) exactly as the coord-backlog drainer reads it.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  CouncilWaveError,
  compileCouncilWaves,
  extractBlueprintDag,
} from '../scripts/council-to-wave-ledger.mts'
import {
  launchableJobs,
  loadLedger,
  registerWave,
  saveLedger,
  type StreamLookup,
} from '../scripts/wave-ledger.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const SCRIPT = fileURLToPath(new URL('../scripts/council-to-wave-ledger.mts', import.meta.url))
const DECISION = 'DECISION: C93: a'
const CLEAN_BRIEF = '# Stream\n\nAdd a pure helper module and a focused unit test for it.\n'
const LINT_FAIL_BRIEF = '# Stream\n\nExecute the payload inside the sandbox.\n'
const unlanded: StreamLookup = stream => ({ stream, landed: false })

interface Fixture {
  dir: string
  state: string
  ledger: string
  stamp: string
  brief: (name: string, text?: string) => string
  dag: (doc: unknown, name?: string) => string
}

function fixture(t: TestContext): Fixture {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-council-waves-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state')
  mkdirSync(join(dir, 'briefs'))
  return {
    dir,
    state,
    ledger: join(state, 'wave-ledger.json'),
    stamp: join(state, 'drainer-wake.stamp'),
    brief: (name, text = CLEAN_BRIEF) => {
      writeFileSync(join(dir, 'briefs', `${name}.md`), text)
      return `./briefs/${name}.md`
    },
    dag: (doc, name = 'dag.json') => {
      writeFileSync(join(dir, name), JSON.stringify(doc))
      return join(dir, name)
    },
  }
}

function run(f: Fixture, args: string[]) {
  const r = spawnSync(process.execPath, [SCRIPT, ...args], {
    encoding: 'utf8',
    env: { ...process.env, KOVO_STATE_DIR: f.state },
    timeout: 20_000,
  })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}

const base = (f: Fixture, src: string, waveId = 'c93') => [
  '--dag',
  src,
  '--wave-id',
  waveId,
  '--decision',
  DECISION,
  '--state-dir',
  f.state,
]

/** Ledger with one unrelated wave the compiler must preserve verbatim. */
function seedLedger(f: Fixture): string {
  saveLedger(
    f.ledger,
    registerWave(
      { version: 1, waves: {} },
      { wave: 'prior', room: 'ops', streams: ['prior-a'] },
      '2026-01-01T00:00:00.000Z',
    ),
  )
  return readFileSync(f.ledger, 'utf8')
}

describe('council-to-wave-ledger CLI', () => {
  test('compiles a DAG into dependency-ordered approved waves the drainer can launch', t => {
    const f = fixture(t)
    const before = seedLedger(f)
    const src = f.dag({
      title: 'council wave',
      jobs: [
        { stream: 'alpha', promptFile: f.brief('alpha'), lease: ['scripts/alpha.mts'] },
        {
          stream: 'gamma',
          brief: f.brief('gamma'),
          lease: ['tests/gamma.test.ts'],
          model: 'sol-fast',
        },
        {
          stream: 'beta',
          promptFile: f.brief('beta'),
          lease: ['scripts/alpha.mts', 'src/server/kernel/oracles/x.ts'],
          dependsOn: ['alpha'],
          allowKernel: true,
          kernelReview: true,
          title: 't',
          why: 'w',
        },
      ],
    })
    const r = run(f, [...base(f, src), '--depends-on', 'prior', '--json'])
    assert.equal(r.code, 0, r.stderr)
    const report = JSON.parse(r.stdout)
    assert.equal(report.ok, true)
    assert.deepEqual(
      report.waves.map((w: { wave: string; action: string }) => [w.wave, w.action]),
      [
        ['c93-w1', 'created'],
        ['c93-w2', 'created'],
      ],
    )
    const ledger = loadLedger(f.ledger)
    assert.deepEqual(JSON.parse(before).waves.prior, ledger.waves.prior)
    const w1 = ledger.waves['c93-w1']
    const w2 = ledger.waves['c93-w2']
    assert.equal(w1.room, 'recall')
    assert.deepEqual(w1.streams, ['alpha', 'gamma'])
    assert.deepEqual(w1.launch?.deps, ['prior'])
    assert.equal(w1.launch?.approvedBy, DECISION)
    assert.deepEqual(w1.launch?.jobs.alpha, {
      brief: join(f.dir, 'briefs', 'alpha.md'),
      lease: ['scripts/alpha.mts'],
      model: 'opus',
      allowKernel: false,
    })
    assert.equal(w1.launch?.jobs.gamma.model, 'sol-fast')
    assert.deepEqual(w2.streams, ['beta'])
    assert.deepEqual(w2.launch?.deps, ['prior', 'c93-w1'])
    assert.equal(w2.launch?.jobs.beta.allowKernel, true)
    // `prior` has not landed: both compiled waves are held; once it lands only wave 1 is launchable.
    assert.deepEqual(
      launchableJobs(ledger, unlanded).held.map(h => [h.wave, h.reason]),
      [
        ['c93-w1', 'deps-pending'],
        ['c93-w2', 'deps-pending'],
      ],
    )
    const priorLanded: StreamLookup = (s, since) =>
      s === 'prior-a'
        ? { stream: s, landed: true, sha: 'a'.repeat(40), via: 'merge' }
        : unlanded(s, since)
    const { ready } = launchableJobs(ledger, priorLanded)
    assert.deepEqual(
      ready.map(j => [j.wave, j.stream]),
      [
        ['c93-w1', 'alpha'],
        ['c93-w1', 'gamma'],
      ],
    )
    assert.match(JSON.parse(readFileSync(f.stamp, 'utf8')).reason, /council-to-wave-ledger c93/)
  })

  test('fails closed on overlapping leases within one wave and leaves the ledger untouched', t => {
    const f = fixture(t)
    const before = seedLedger(f)
    const src = f.dag([
      { stream: 'alpha', promptFile: f.brief('alpha'), lease: ['scripts/**'] },
      { stream: 'beta', promptFile: f.brief('beta'), lease: ['scripts/beta.mts'] },
    ])
    const r = run(f, base(f, src))
    assert.equal(r.code, 1)
    assert.match(
      r.stderr,
      /wave c93: alpha lease scripts\/\*\* overlaps beta lease scripts\/beta\.mts/,
    )
    assert.equal(readFileSync(f.ledger, 'utf8'), before)
    assert.equal(existsSync(f.stamp), false)
  })

  test('fails closed on a kernel lease without an explicit allowKernel: true', t => {
    const f = fixture(t)
    for (const lease of [
      'src/server/kernel/oracles/x.ts',
      'src/server/proof-kernel/**',
      'src/**',
      // The dispatcher's parity half of the fence (KERNEL_FENCE_GLOBS), not just the kernel trees.
      'tests/parity/case.json',
      'tests/kernel-parity-pin.test.ts',
      'tests/**',
    ]) {
      const src = f.dag([{ stream: 'alpha', promptFile: f.brief('alpha'), lease: [lease] }])
      const r = run(f, base(f, src))
      assert.equal(r.code, 1, lease)
      assert.match(r.stderr, /touches confirmation-kernel files; set "allowKernel": true/)
    }
    const solFast = f.dag([
      {
        stream: 'alpha',
        promptFile: f.brief('alpha'),
        lease: ['src/server/kernel/x.ts'],
        model: 'sol-fast',
        allowKernel: true,
      },
    ])
    assert.match(run(f, base(f, solFast)).stderr, /sol-fast job may never allow kernel files/)
    assert.equal(existsSync(f.ledger), false)
    assert.equal(existsSync(f.stamp), false)
  })

  test('fails closed when any brief fails the dispatcher brief lint (allowRawSecurityTerms not honored)', t => {
    const f = fixture(t)
    const src = f.dag([
      { stream: 'alpha', promptFile: f.brief('alpha'), lease: ['scripts/a.mts'] },
      {
        stream: 'beta',
        promptFile: f.brief('beta', LINT_FAIL_BRIEF),
        lease: ['scripts/b.mts'],
        allowRawSecurityTerms: true,
      },
    ])
    const r = run(f, [...base(f, src), '--json'])
    assert.equal(r.code, 1)
    assert.equal(JSON.parse(r.stdout).ok, false)
    assert.match(r.stderr, /beta/)
    assert.match(r.stderr, /noun-offensive-input/)
    assert.equal(existsSync(f.ledger), false)
  })

  test('is idempotent on a wave id, refuses a conflicting plan, and --replace keeps other waves', t => {
    const f = fixture(t)
    seedLedger(f)
    const jobs = [{ stream: 'alpha', promptFile: f.brief('alpha'), lease: ['scripts/a.mts'] }]
    const src = f.dag(jobs)
    assert.equal(run(f, base(f, src)).code, 0)
    const first = readFileSync(f.ledger, 'utf8')
    const again = run(f, base(f, src))
    assert.equal(again.code, 0, again.stderr)
    assert.match(
      again.stdout,
      /WAVE_COMPILED c93 action=unchanged room=recall deps=- streams=alpha/,
    )
    assert.equal(readFileSync(f.ledger, 'utf8'), first)

    const changed = f.dag([{ ...jobs[0], lease: ['scripts/b.mts'] }], 'changed.json')
    const refused = run(f, base(f, changed))
    assert.equal(refused.code, 1)
    assert.match(
      refused.stderr,
      /wave c93 is already registered with a different plan; pass --replace/,
    )
    assert.equal(readFileSync(f.ledger, 'utf8'), first)

    const replaced = run(f, [...base(f, changed), '--replace'])
    assert.equal(replaced.code, 0, replaced.stderr)
    assert.match(replaced.stdout, /action=replaced/)
    const ledger = loadLedger(f.ledger)
    assert.deepEqual(ledger.waves.c93.launch?.jobs.alpha.lease, ['scripts/b.mts'])
    assert.deepEqual(ledger.waves.prior, JSON.parse(first).waves.prior)
  })

  test('--blueprint extracts the fenced json DAG block with explicit waves; --dry-run writes nothing', t => {
    const f = fixture(t)
    const dag = {
      waves: [
        { jobs: [{ stream: 'alpha', promptFile: f.brief('alpha'), lease: ['scripts/**'] }] },
        { jobs: [{ stream: 'beta', promptFile: f.brief('beta'), lease: ['scripts/b.mts'] }] },
      ],
    }
    const md = [
      '# Council blueprint',
      '```json',
      '{"unrelated": true}',
      '```',
      '```json',
      JSON.stringify(dag, null, 2),
      '```',
      '',
    ].join('\n')
    writeFileSync(join(f.dir, 'blueprint.md'), md)
    const args = [
      '--blueprint',
      join(f.dir, 'blueprint.md'),
      '--wave-id',
      'bp',
      '--decision',
      DECISION,
      '--room',
      'ops',
      '--state-dir',
      f.state,
    ]
    const dry = run(f, [...args, '--dry-run'])
    assert.equal(dry.code, 0, dry.stderr)
    assert.match(dry.stdout, /WAVE_COMPILED bp-w1 action=created room=ops deps=- streams=alpha/)
    assert.match(dry.stdout, /WAVE_COMPILED bp-w2 action=created room=ops deps=bp-w1 streams=beta/)
    assert.match(dry.stdout, /DRY_RUN .* not written/)
    assert.equal(existsSync(f.ledger), false)
    assert.equal(existsSync(f.stamp), false)
    const wet = run(f, args)
    assert.equal(wet.code, 0, wet.stderr)
    assert.deepEqual(Object.keys(loadLedger(f.ledger).waves).sort(), ['bp-w1', 'bp-w2'])
  })

  test('usage errors exit 2', t => {
    const f = fixture(t)
    assert.equal(run(f, ['--wave-id', 'x', '--decision', DECISION]).code, 2)
    const src = f.dag([{ stream: 'alpha', promptFile: f.brief('alpha'), lease: ['a'] }])
    assert.equal(run(f, ['--dag', src, '--wave-id', 'x']).code, 2)
    assert.equal(
      run(f, ['--dag', join(f.dir, 'missing.json'), '--wave-id', 'x', '--decision', 'd']).code,
      2,
    )
    assert.equal(run(f, ['--bogus']).code, 2)
  })

  test(
    'nudges a running drainer with SIGUSR1 after writing the ledger',
    { timeout: 20_000 },
    async t => {
      const f = fixture(t)
      mkdirSync(f.state, { recursive: true })
      const { child } = spawnDisposable(
        t,
        process.execPath,
        [
          '--eval',
          "process.on('SIGUSR1', () => process.exit(0)); process.stdin.resume(); console.log('ready')",
        ],
        { stdio: ['pipe', 'pipe', 'inherit'] },
      )
      const closed = once(child, 'close')
      assert.ok(child.stdout && child.pid)
      await once(child.stdout, 'data', { signal: t.signal })
      writeFileSync(join(f.state, 'coord-backlog-drainer.pid'), `${child.pid}\n`)
      const src = f.dag([
        { stream: 'alpha', promptFile: f.brief('alpha'), lease: ['scripts/a.mts'] },
      ])
      const r = run(f, base(f, src))
      assert.equal(r.code, 0, r.stderr)
      assert.deepEqual(await closed, [0, null])
      assert.ok(loadLedger(f.ledger).waves.c93.launch)
    },
  )
})

describe('compileCouncilWaves (pure)', () => {
  const input = (doc: unknown, texts: Record<string, string> = {}) => ({
    doc,
    baseDir: '/repo',
    waveId: 'w',
    room: 'recall',
    decision: DECISION,
    dependsOn: [],
    readFile: (p: string) => {
      const text = texts[p] ?? CLEAN_BRIEF
      if (text === '<missing>') throw new Error('ENOENT')
      return text
    },
  })
  const errorsOf = (fn: () => unknown): readonly string[] => {
    try {
      fn()
    } catch (err) {
      assert.ok(err instanceof CouncilWaveError)
      return err.errors
    }
    assert.fail('expected a CouncilWaveError')
  }

  test('a single layer keeps the wave id and defaults model to opus', () => {
    const [wave, ...rest] = compileCouncilWaves(
      input([{ stream: 's', brief: 'b.md', lease: ['x.ts'] }]),
    )
    assert.equal(rest.length, 0)
    assert.equal(wave.wave, 'w')
    assert.deepEqual(wave.jobs.s, {
      brief: '/repo/b.md',
      lease: ['x.ts'],
      model: 'opus',
      allowKernel: false,
    })
  })

  test('collects shape errors: missing stream, unreadable brief, empty lease, unknown key and model', () => {
    const errors = errorsOf(() =>
      compileCouncilWaves(
        input(
          [
            { brief: 'a.md', lease: ['a'] },
            { stream: 'b', brief: 'gone.md', lease: [] },
            { stream: 'c', brief: 'c.md', lease: ['c'], model: 'gpt', mode: 'research' },
          ],
          { '/repo/gone.md': '<missing>' },
        ),
      ),
    )
    assert.ok(errors.some(e => /jobs\[0\]: stream must be a non-empty string/.test(e)))
    assert.ok(errors.some(e => /\(b\): brief \/repo\/gone\.md is unreadable/.test(e)))
    assert.ok(errors.some(e => /\(b\): lease must be a non-empty array/.test(e)))
    assert.ok(errors.some(e => /\(c\): the wave ledger cannot carry key\(s\) mode/.test(e)))
    assert.ok(errors.some(e => /\(c\): model must be one of opus, sol-fast/.test(e)))
  })

  test('rejects duplicate streams, unknown or cyclic dependsOn, and backward explicit waves', () => {
    const job = (stream: string, dependsOn: string[] = [], lease = [`${stream}.ts`]) => ({
      stream,
      brief: `${stream}.md`,
      lease,
      dependsOn,
    })
    assert.match(
      errorsOf(() => compileCouncilWaves(input([job('a'), job('a')])))[0],
      /appears more than once/,
    )
    assert.match(
      errorsOf(() => compileCouncilWaves(input([job('a', ['z'])])))[0],
      /not a stream of this DAG/,
    )
    assert.match(
      errorsOf(() => compileCouncilWaves(input([job('a', ['b']), job('b', ['a'])])))[0],
      /cycle/,
    )
    const backward = { waves: [{ jobs: [job('a', ['b'])] }, { jobs: [job('b')] }] }
    assert.match(
      errorsOf(() => compileCouncilWaves(input(backward)))[0],
      /must sit in an earlier wave/,
    )
  })

  test('extractBlueprintDag fails closed on zero or several DAG blocks', () => {
    const block = '```json\n{"jobs": []}\n```'
    assert.match(
      errorsOf(() => extractBlueprintDag('# none\n```json\n{bad\n```\n'))[0],
      /invalid JSON .* line 2/,
    )
    assert.match(errorsOf(() => extractBlueprintDag(`${block}\n${block}\n`))[0], /found 2/)
    assert.deepEqual(extractBlueprintDag(`text\n${block}\n`), { jobs: [] })
  })
})
