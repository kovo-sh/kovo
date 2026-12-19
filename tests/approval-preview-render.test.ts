/**
 * Tier-3 approval card (`ReadApproval` in `queue-read.tsx`): the server-redacted `requestPreview` renders verbatim,
 * so the `{ proofMode, controlStep, probeStep }` preview the Tier-3 proof gate records is what the operator approves
 * (never re-shaped into method/path + "(empty body)").
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import ts from 'typescript-v6'
import { prettyBody } from '../src/components/run/format.ts'

const REPO_ROOT = join(import.meta.dirname, '..')

function loadApprovalPreviewText(): (requestPreview: string) => string {
  const path = join(REPO_ROOT, 'src/components/run/views/queue-read.tsx')
  const src = readFileSync(path, 'utf8')
  const sf = ts.createSourceFile(path, src, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TSX)
  const decl = sf.statements.find(
    (s): s is ts.FunctionDeclaration =>
      ts.isFunctionDeclaration(s) && s.name?.text === 'approvalPreviewText',
  )
  assert.ok(decl, 'queue-read.tsx declares approvalPreviewText')
  const js = ts.transpileModule(src.slice(decl.getStart(sf), decl.getEnd()), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext },
  }).outputText
  return new Function('prettyBody', `${js}\nreturn approvalPreviewText`)(prettyBody) as (
    p: string,
  ) => string
}

test('Tier-3 approval card shows the recorded control/probe steps instead of an empty body', () => {
  const approvalPreviewText = loadApprovalPreviewText()
  const tier3 = JSON.stringify({
    proofMode: 'tier3_cmd_proof',
    controlStep: {
      request: { method: 'POST', pathAndQuery: '/api/run', textBody: 'control-canary' },
    },
    probeStep: {
      request: { method: 'POST', pathAndQuery: '/api/run', jsonBody: { cmd: 'probe-canary' } },
    },
  })
  const rendered = approvalPreviewText(tier3)
  for (const needle of [
    '"proofMode": "tier3_cmd_proof"',
    '"controlStep"',
    'control-canary',
    '"probeStep"',
    '"cmd": "probe-canary"',
  ]) {
    assert.ok(rendered.includes(needle), needle)
  }
  assert.equal(
    approvalPreviewText('{"name":"probe"}'),
    '{\n  "name": "probe"\n}',
    'a JSON body preview is never dropped',
  )
  assert.equal(approvalPreviewText('plain=form&body=1'), 'plain=form&body=1')
  assert.equal(approvalPreviewText(''), '')
})
