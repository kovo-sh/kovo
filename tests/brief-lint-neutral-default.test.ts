/**
 * Machine-generated dispatch briefs pass the defensive-QA brief lint as `pass` through the shared
 * `neutralizeSecurityBriefText` rewrite, so automated dispatchers (ci-auto-heal, post-merge P0, fuzzer daemon, backlog
 * drainer) never default to the `--allow-raw-security-terms` override; it stays a manual escape hatch.
 */
import { strict as assert } from 'node:assert'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'

const ROOT = join(import.meta.dirname, '..')

interface LintJob {
  status: 'pass' | 'allowed' | 'fail' | 'unreadable'
  allowRawSecurityTerms: boolean
  findings: { id: string; matched: string }[]
}
const brief = (await import(join(ROOT, 'scripts', 'check-worker-brief.mjs'))) as {
  neutralizeSecurityBriefText(text: string): string
  lintWorkerBrief(text: string): { ok: boolean; findings: { id: string }[] }
  lintDispatchJobs(
    jobs: { stream: string; promptFile: string }[],
    options: { readFile: (path: string) => string },
  ): { ok: boolean; jobs: LintJob[] }
}
const heal = (await import(join(ROOT, 'scripts', 'ci-auto-heal.mjs'))) as {
  buildHealPrompt(input: Record<string, unknown>): string
}
const p0 = (await import(join(ROOT, 'scripts', 'lib', 'post-merge-p0-dispatch.mts'))) as {
  p0DispatchArgv(dagFile: string, o: { kernel: boolean; rawEvidence: boolean }): string[]
}

// Raw class wording assembled from fragments so this test file itself carries no lint trigger terms.
const RAW = {
  outbound: ['SS', 'RF'].join(''),
  query: ['SQ', 'Li'].join(''),
  markup: ['X', 'SS'].join(''),
  input: ['pay', 'load'].join(''),
  actor: ['att', 'acker'].join(''),
}
const MACHINE_BRIEF = [
  '# Repair the recall fixture',
  `Run \`node --test tests/widget.test.ts\`; the ${RAW.outbound} guard drops the ${RAW.input}.`,
  `An ${RAW.actor} request reaches the ${RAW.query} branch and the ${RAW.markup} sink over http.`,
  '',
].join('\n')

const lintOne = (text: string): LintJob =>
  brief.lintDispatchJobs([{ stream: 's', promptFile: 'p.md' }], { readFile: () => text }).jobs[0]!

describe('neutralizeSecurityBriefText', () => {
  it('rewrites raw class wording to canonical oracle IDs so the brief passes without the override', () => {
    assert.equal(
      lintOne(MACHINE_BRIEF).status,
      'fail',
      'the raw machine brief really trips the lint',
    )
    const text = brief.neutralizeSecurityBriefText(MACHINE_BRIEF)
    const job = lintOne(text)
    assert.equal(job.status, 'pass')
    assert.equal(job.allowRawSecurityTerms, false)
    for (const id of [
      'outbound_readback_oracle',
      'query_differential_oracle',
      'variant_input',
      'principal_a',
    ])
      assert.ok(text.includes(id), id)
    assert.ok(text.includes('`node --test tests/widget.test.ts`'), 'code spans stay verbatim')
    assert.equal(brief.neutralizeSecurityBriefText(text), text, 'idempotent')
  })

  it('keeps verbatim paths: a raw term left in a file path still fails closed (never silently allowed)', () => {
    const text = brief.neutralizeSecurityBriefText(
      `Run the fixture in src/server/${RAW.query.toLowerCase()}-probe.ts.`,
    )
    assert.ok(text.includes(`src/server/${RAW.query.toLowerCase()}-probe.ts`))
    assert.equal(lintOne(text).status, 'fail')
  })

  it('check-worker-brief CLI accepts the neutralized brief and rejects the raw one (real process)', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-brief-neutral-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const cli = (text: string) => {
      const file = join(dir, 'brief.md')
      writeFileSync(file, text)
      return spawnSync(process.execPath, [join(ROOT, 'scripts', 'check-worker-brief.mjs'), file], {
        encoding: 'utf8',
      }).status
    }
    assert.equal(cli(MACHINE_BRIEF), 1)
    assert.equal(cli(brief.neutralizeSecurityBriefText(MACHINE_BRIEF)), 0)
  })
})

describe('automated dispatchers do not default allowRawSecurityTerms', () => {
  it('ci-auto-heal: a heal brief quoting raw CI wording is neutralized and lints as pass', () => {
    const prompt = heal.buildHealPrompt({
      dossier: {
        runId: 7,
        url: '',
        headSha: 'abc1234',
        newerInProgress: null,
        suspectCommits: [],
        failedJobs: [
          {
            jobName: 'verify',
            failedSteps: ['test'],
            failingTests: ['tests/widget.test.ts :: widget renders'],
            errorSnippet: [
              `AssertionError: ${RAW.outbound} ${RAW.input} rejected for ${RAW.actor}`,
            ],
          },
        ],
      },
      attempt: 1,
      maxAttempts: 2,
      branch: 'main',
      stream: 'ci-heal-7',
    })
    const job = lintOne(prompt)
    assert.equal(job.status, 'pass', JSON.stringify(job.findings))
    assert.equal(job.allowRawSecurityTerms, false)
  })

  it('post-merge P0: the dispatch argv carries the override only for residual verbatim evidence', () => {
    assert.ok(
      !p0
        .p0DispatchArgv('d.json', { kernel: true, rawEvidence: false })
        .includes('--allow-raw-security-terms'),
    )
    assert.ok(
      p0
        .p0DispatchArgv('d.json', { kernel: false, rawEvidence: true })
        .includes('--allow-raw-security-terms'),
    )
  })
})
