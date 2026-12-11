/**
 * CLI / MCP fix brief: the oracle receipt's `confirmed` flag is tri-state. Receipts persisted without a
 * boolean verdict (`confirmed: null` / absent) must render as unknown, never as "confirmed".
 */
import assert from 'node:assert/strict'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { pathToFileURL } from 'node:url'

type FixPrompt = {
  findingDetail: (finding: unknown, runData: unknown, runId: string) => Record<string, unknown>
  formatFixPrompt: (detail: Record<string, unknown>) => string
}

const cli = (await import(
  pathToFileURL(join(import.meta.dirname, '../packages/cli/src/fix-prompt.mjs')).href
)) as FixPrompt

function briefFor(verification: Record<string, unknown>, lastVerificationDiff?: unknown): string {
  const finding = {
    id: 'f-oracle',
    title: 'Invoice read across tenants',
    severity: 'high',
    status: 'confirmed',
    category: 'broken-access-control',
    reason: 'Second tenant read the first tenant invoice.',
    replaySpecId: 'rs-1',
    projection: { disposition: 'confirmed', effectiveSeverity: 'high', excludedReason: null },
  }
  const runData = {
    replaySpecs: [
      {
        id: 'rs-1',
        findingId: 'f-oracle',
        proofReceipt: { verification: { rule: 'tenancy_canary', ...verification } },
        ...(lastVerificationDiff === undefined ? {} : { lastVerificationDiff }),
      },
    ],
  }
  return cli.formatFixPrompt(cli.findingDetail(finding, runData, 'run-1'))
}

describe('fix prompt oracle confirmation rendering', () => {
  it('renders a null confirmation as unknown, never as confirmed', () => {
    const brief = briefFor({ confirmed: null })
    assert.match(brief, /Oracle tenancy_canary: confirmation unknown/)
    assert.doesNotMatch(brief, /Oracle tenancy_canary: confirmed/)
  })

  it('renders an absent confirmation as unknown', () => {
    const brief = briefFor({ reason: 'receipt carried no verdict' })
    assert.match(brief, /Oracle tenancy_canary: confirmation unknown — receipt carried no verdict/)
    assert.doesNotMatch(brief, /Oracle tenancy_canary: confirmed/)
  })

  it('renders a non-boolean confirmation as unknown', () => {
    const brief = briefFor({ confirmed: 'yes' })
    assert.match(brief, /Oracle tenancy_canary: confirmation unknown/)
  })

  it('renders true as confirmed and false as not confirmed', () => {
    assert.match(briefFor({ confirmed: true }), /Oracle tenancy_canary: confirmed/)
    const denied = briefFor({ confirmed: false })
    assert.match(denied, /Oracle tenancy_canary: not confirmed/)
    assert.doesNotMatch(denied, /Oracle tenancy_canary: confirmed/)
  })

  it('renders a null replay control outcome as unknown, never as passed or failed', () => {
    const brief = briefFor({ confirmed: true }, { verdict: 'pass', controlPassed: null })
    assert.match(brief, /Last replay verdict: pass; control outcome unknown/)
    assert.match(
      briefFor({ confirmed: true }, { verdict: 'pass', controlPassed: false }),
      /control did not pass/,
    )
    assert.match(
      briefFor({ confirmed: true }, { verdict: 'pass', controlPassed: true }),
      /control passed/,
    )
  })

  it('emits no canned per-category remediation checklist', () => {
    const brief = briefFor({ confirmed: true })
    assert.match(brief, /## Remediation checklist\n\n- \[ \] Add a regression test/)
  })
})
