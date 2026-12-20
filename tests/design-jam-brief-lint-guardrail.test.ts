/**
 * GUARDRAIL-DJ-LINT: a brief citing a `DESIGN-JAM-<ID>: <opt>` heading fails closed at lint/dispatch time unless it
 * carries the full `/design-jam` packet (scripts/lib/design-jam-brief-gates.mts, wired into
 * scripts/check-worker-brief.mjs). Each incomplete brief fails with exactly its own code; the compliant brief passes,
 * and the real CLI applies DELIVERABLE_VACUOUS_ON_BASE against an explicit `--repo-root` checkout.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

type Finding = { id: string }
const { lintDispatchJobs, lintWorkerBrief } = (await import(
  new URL('../scripts/check-worker-brief.mjs', import.meta.url).href
)) as {
  lintWorkerBrief(text: string): { ok: boolean; findings: Finding[] }
  lintDispatchJobs(
    jobs: Array<{ stream: string; promptFile: string }>,
    o: { allowAll: boolean; readFile: (p: string) => string },
  ): { ok: boolean; jobs: Array<{ status: string }> }
}

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const dirs: string[] = []
after(() => dirs.forEach(d => rmSync(d, { recursive: true, force: true })))
function tmp(): string {
  const d = mkdtempSync(join(tmpdir(), 'dj-brief-lint-'))
  dirs.push(d)
  return d
}

const GATE0 = [
  '## Gate 0',
  'Evidence: KIS row 4182 and cassette `proof-gt/cassettes/case-17.json` at e190435b65.',
  '',
  'Hub files (>700 lines):',
  '- `scripts/lib/cutover-manifest-check.mts` (987 lines)',
].join('\n')
const IFACE = '## Interface\n\n```ts\nexport function mintWidget(): number\n```'
const FANOUT = [
  '## Caller Fan-Out Table',
  '',
  '| caller | file | stream |',
  '| --- | --- | --- |',
  '| run | `src/app/run.ts` | s1 |',
].join('\n')
const DELIVERABLE = [
  '## Deliverable Check',
  '',
  '```json',
  JSON.stringify({ must_exist: [{ kind: 'file', path: 'src/widget-new.ts' }] }),
  '```',
].join('\n')

type Part = 'gate0' | 'iface' | 'fanout'
function brief(o: { drop?: Part; gate0?: string; extra?: string } = {}): string {
  const parts = [
    '# Stream: feat-widget (`DESIGN-JAM-WIDGET: a`)',
    '## Goal\nship the widget',
    o.drop === 'gate0' ? '' : (o.gate0 ?? GATE0),
    o.drop === 'iface' ? '' : IFACE,
    o.drop === 'fanout' ? '' : FANOUT,
    o.extra ?? '',
    DELIVERABLE,
  ]
  return `${parts.filter(Boolean).join('\n\n')}\n`
}

const codes = (text: string) =>
  lintWorkerBrief(text)
    .findings.map(f => f.id)
    .sort()

const STREAMS = Array.from({ length: 5 }, (_, i) => `### Stream S${i + 1}\nwork ${i + 1}`).join(
  '\n\n',
)

describe('Design-Jam brief lint guardrail', () => {
  it('accepts a compliant Design-Jam brief; non-jam briefs are untouched', () => {
    assert.deepEqual(codes(brief()), [])
    assert.deepEqual(codes('# Stream: feat-widget\n\n## Goal\nship it\n'), [])
  })

  it('Gate 0: rejects a missing section, a section without evidence, and a missing hub audit', () => {
    assert.deepEqual(codes(brief({ drop: 'gate0' })), [
      'DJ_GATE0_EVIDENCE_MISSING',
      'DJ_HUB_AUDIT_MISSING',
    ])
    const noEvidence = '## Gate 0\nWe looked at it.\n\nHub files (>700 lines): None'
    assert.deepEqual(codes(brief({ gate0: noEvidence })), ['DJ_GATE0_EVIDENCE_MISSING'])
    const noHub = '## Gate 0\nRun 7b0c3c1e-8f7a-4a51-9d3e-1f2a3b4c5d6e shows the gap.'
    assert.deepEqual(codes(brief({ gate0: noHub })), ['DJ_HUB_AUDIT_MISSING'])
    const hubWithoutRows = '## Gate 0\nKIS row 12.\n\nHub files (>700 lines):\n\nTBD later'
    assert.deepEqual(codes(brief({ gate0: hubWithoutRows })), ['DJ_HUB_AUDIT_MISSING'])
  })

  it('rejects a missing TypeScript interface diff (a ```json block or an empty ```ts block do not count)', () => {
    assert.deepEqual(codes(brief({ drop: 'iface' })), ['DJ_INTERFACE_DIFF_MISSING'])
    const empty = brief({ drop: 'iface', extra: '## Interface\n\n```ts\n```' })
    assert.deepEqual(codes(empty), ['DJ_INTERFACE_DIFF_MISSING'])
    const diff = brief({ drop: 'iface', extra: '```diff\n-old(): void\n+next(): number\n```' })
    assert.deepEqual(codes(diff), [])
  })

  it('rejects a missing Caller Fan-Out Table (the heading alone without a table does not count)', () => {
    assert.deepEqual(codes(brief({ drop: 'fanout' })), ['DJ_CALLER_FANOUT_MISSING'])
    const bare = brief({ drop: 'fanout', extra: '## Caller Fan-Out Table\n\n- run.ts' })
    assert.deepEqual(codes(bare), ['DJ_CALLER_FANOUT_MISSING'])
  })

  it('rejects > 4 streams without a written justification', () => {
    assert.deepEqual(codes(brief({ extra: STREAMS })), ['DJ_STREAM_CAP_UNJUSTIFIED'])
    const justified = `${STREAMS}\n\nStream cap justification (>4 streams): five disjoint hubs, no shared caller.`
    assert.deepEqual(codes(brief({ extra: justified })), [])
    const four = Array.from({ length: 4 }, (_, i) => `### Stream S${i + 1}`).join('\n')
    assert.deepEqual(codes(brief({ extra: four })), [])
  })

  it('rejects an LLM-facing lease without a flash-dx-eval receipt or skip justification', () => {
    const lease = '## Lease\n- `src/server/verify/case-file.ts`'
    assert.deepEqual(codes(brief({ extra: lease })), ['DJ_FLASH_DX_RECEIPT_MISSING'])
    const prompts = '## Lease\n- `src/server/prompts/scan.md`'
    assert.deepEqual(codes(brief({ extra: prompts })), ['DJ_FLASH_DX_RECEIPT_MISSING'])
    const receipt = `${lease}\n\nflash-dx-eval baseline: \`~/runs/dj/flash-dx-baseline.json\` (8/8 pass)`
    assert.deepEqual(codes(brief({ extra: receipt })), [])
    const skip = `${lease}\n\n--skip-flash-dx-eval: internal plumbing, no LLM-visible surface changes`
    assert.deepEqual(codes(brief({ extra: skip })), [])
    const bareSkip = `${lease}\n\n--skip-flash-dx-eval`
    assert.deepEqual(codes(brief({ extra: bareSkip })), ['DJ_FLASH_DX_RECEIPT_MISSING'])
  })

  it('jam gate findings are unwaivable by allowRawSecurityTerms at dispatch', () => {
    const { ok, jobs } = lintDispatchJobs([{ stream: 'feat-widget', promptFile: 'b.md' }], {
      allowAll: true,
      readFile: () => brief({ drop: 'iface' }),
    })
    assert.equal(ok, false)
    assert.equal(jobs[0]?.status, 'fail')
  })
})

describe('check-worker-brief CLI (real process): DELIVERABLE_VACUOUS_ON_BASE', () => {
  function cli(text: string, repoRoot: string | null) {
    const dir = tmp()
    const file = join(dir, 'brief.md')
    writeFileSync(file, text)
    const args = [join(REPO_ROOT, 'scripts/check-worker-brief.mjs'), file]
    if (repoRoot) args.push('--repo-root', repoRoot, '--require-deliverable-check')
    return spawnSync(process.execPath, args, {
      encoding: 'utf8',
      env: { ...process.env, HOME: tmp() },
      timeout: 30_000,
    })
  }
  const base = tmp()
  mkdirSync(join(base, 'src'), { recursive: true })
  writeFileSync(join(base, 'src/widget-old.ts'), 'export const x = 1\n')

  it('fails a jam brief whose must_exist rules all pass on the base checkout', () => {
    const vacuous = brief().replace('src/widget-new.ts', 'src/widget-old.ts')
    const r = cli(vacuous, base)
    assert.equal(r.status, 1, r.stderr)
    assert.match(r.stderr, /\[DELIVERABLE_VACUOUS_ON_BASE\]/)
    assert.equal(cli(vacuous, null).status, 0, 'without --repo-root the base check is skipped')
  })

  it('passes a compliant jam brief whose deliverable is still missing on base', () => {
    const r = cli(brief(), base)
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /OK /)
  })
})
