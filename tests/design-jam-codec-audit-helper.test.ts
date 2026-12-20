/**
 * DJ_SINGLE_SOURCE_CODEC_AUDIT_MISSING names a real helper: a slash-joined prose token ('N/A', 'and/or',
 * 'reused/deleted') or a path that resolves to no `src/` / `scripts/` file names no helper; a backticked exported
 * symbol or an existing helper path does. Driven through the real `lintWorkerBrief` (scripts/check-worker-brief.mjs).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

type Finding = { id: string }
const { lintWorkerBrief } = (await import(
  new URL('../scripts/check-worker-brief.mjs', import.meta.url).href
)) as { lintWorkerBrief(text: string): { ok: boolean; findings: Finding[] } }

const CODE = 'DJ_SINGLE_SOURCE_CODEC_AUDIT_MISSING'

function brief(audit: string): string {
  return [
    '# Stream: feat-widget (`DESIGN-JAM-WIDGET: a`)',
    '## Goal\nship the widget',
    '## Gate 0',
    'Evidence: KIS row 4182 and cassette `proof-gt/cassettes/case-17.json` at e190435b65.',
    '',
    'Hub files (>700 lines): None',
    '## Interface\n\n```ts\nexport function mintWidget(): number\n```',
    '## Caller Fan-Out Table\n\n| caller | file | stream |\n| --- | --- | --- |\n| run | `src/app/run.ts` | s1 |',
    '## File Lease\n- `src/app/widget-parser.ts`',
    audit,
    '## Deliverable Check\n\n```json\n{"must_exist":[{"kind":"file","path":"src/widget-new.ts"}]}\n```',
  ].join('\n\n')
}

const codecFindings = (audit: string) =>
  lintWorkerBrief(brief(audit)).findings.filter(f => f.id === CODE).length

describe('Single-Source Codec Audit names a real helper', () => {
  it('slash-joined prose tokens and unresolved paths name no helper', () => {
    for (const audit of [
      'Single-Source Codec Audit: N/A, nothing reused',
      'Single-Source Codec Audit: helper reused and/or deleted later',
      'Single-Source Codec Audit: helper reused/deleted as needed',
      'Single-Source Codec Audit: reuses `N/A`',
      'Single-Source Codec Audit: reuses `src/app/no-such-parser.ts`',
      'Single-Source Codec Audit: deletes scripts/lib/no-such-helper.mts',
      'Single-Source Codec Audit: reuses tests/design-jam-codec-audit-helper.test.ts',
      'Single-Source Codec Audit: reuses scripts/../package.json',
      '## Single-Source Codec Audit\n- reused/deleted: TBD',
    ])
      assert.equal(codecFindings(audit), 1, audit)
  })

  it('an existing src/ or scripts/ helper path or a backticked exported symbol passes', () => {
    for (const audit of [
      'Single-Source Codec Audit: reuses scripts/lib/cutover-manifest-check.mts',
      'Single-Source Codec Audit: reuses `./scripts/lib/cutover-manifest-check.mts:953`',
      'Single-Source Codec Audit: reuses `parseDeliverableCheck` (scripts/lib/cutover-manifest-check.mts)',
      'Single-Source Codec Audit: reuses `parseDeliverableCheck()`',
      '## Single-Source Codec Audit\n- deletes `scripts/lib/design-jam-brief-gates.mts` and/or its twin',
    ])
      assert.equal(codecFindings(audit), 0, audit)
  })
})
