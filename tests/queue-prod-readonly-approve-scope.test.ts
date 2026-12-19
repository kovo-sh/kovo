// Regression pin (P1 candidate 17): in a prod_readonly run the Queue inspector labels the primary
// approve action "Approve once [A]"; the A key / list-row approve path (`runDecision` → `commandFor`)
// must send that same scope. Raw approval rows carry no `environmentMode`, so both paths bind the
// run's mode via `runApprovalCard`; before that, `decide_approval` went out with `scope: 'route'`.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join, resolve } from 'node:path'
import test from 'node:test'
import ts from 'typescript-v6'
import {
  approvalRouteDedupeKey,
  defaultPrimaryApprovalScope,
  eligibleApprovalPrefixPattern,
  normalizeClientApprovalPath,
} from '../src/domain.ts'
import { host } from '../src/components/run/format.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const require = createRequire(import.meta.url)

/** Loads module-private top-level declarations from a `.tsx` file (same approach as ux-queue-banner.test.ts). */
function loadTsxSymbols<T extends Record<string, unknown>>(
  relPath: string,
  names: readonly string[],
  scopeVars: Record<string, unknown> = {},
): T {
  const fullPath = join(REPO_ROOT, relPath)
  const src = readFileSync(fullPath, 'utf8')
  const sf = ts.createSourceFile(fullPath, src, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TSX)
  const wanted = new Set(names)
  const chunks: string[] = []
  for (const stmt of sf.statements) {
    const fnHit = ts.isFunctionDeclaration(stmt) && stmt.name && wanted.has(stmt.name.text)
    const varHit =
      ts.isVariableStatement(stmt) &&
      stmt.declarationList.declarations.some(
        d => ts.isIdentifier(d.name) && wanted.has(d.name.text),
      )
    if (fnHit || varHit)
      chunks.push(src.slice(stmt.getStart(sf), stmt.getEnd()).replace(/^export\s+/, ''))
  }
  assert.equal(
    chunks.length,
    names.length,
    `Expected all symbols (${names.join(', ')}) in ${relPath}`,
  )
  const js = ts.transpileModule(chunks.join('\n\n'), {
    compilerOptions: {
      target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.CommonJS,
      jsx: ts.JsxEmit.ReactJSX,
    },
  }).outputText
  const mod = { exports: {} as Record<string, unknown> }
  const factory = new Function(
    'require',
    'exports',
    'module',
    ...Object.keys(scopeVars),
    `${js}\nreturn { ${names.join(', ')} };`,
  )
  return factory(require, mod.exports, mod, ...Object.values(scopeVars)) as T
}

const decisions = loadTsxSymbols<{ ACTIONS: unknown; approvalCommand: unknown }>(
  'src/components/run/decisions.tsx',
  ['ACTIONS', 'approvalCommand'],
)

type DecideCall = {
  key: string
  act: string
  opts: { command: { action: string; scope?: string } }
}
type RunDecision = (
  deps: unknown,
  key: string,
  act: string,
  opts?: Record<string, unknown>,
) => boolean

const { runDecision } = loadTsxSymbols<{ runDecision: RunDecision }>(
  'src/components/run/views/queue.tsx',
  [
    'runDecision',
    'runApprovalCard',
    'commandFor',
    'decisionMessage',
    'openKeys',
    'dedupePendingQueueItems',
    'followIsLive',
  ],
  {
    ACTIONS: decisions.ACTIONS,
    approvalCommand: decisions.approvalCommand,
    defaultPrimaryApprovalScope,
    approvalRouteDedupeKey,
    eligibleApprovalPrefixPattern,
    normalizeClientApprovalPath,
    host,
    prettyCat: (c: string) => c,
    setMotion: () => {},
    visibleOrder: [],
  },
)

/** Raw approval row, shaped like `approval_requests` (no environmentMode column). */
function approvalRow(id: string) {
  return {
    id,
    runId: 'run-1',
    assignmentId: 'asg-1',
    scopeRevision: 1,
    origin: 'https://app.example.test',
    method: 'POST',
    pathAndQuery: `/api/items/${id}`,
    personaHandle: 'alice',
    rationale: 'differential probe',
    requestPreview: '{}',
    status: 'pending',
    decidedBy: null,
    decidedAt: null,
    policyNote: null,
    riskLevel: 'medium',
    expiresAt: Date.now() + 600_000,
    createdAt: Date.now(),
  }
}

function pressApprove(environmentMode: string) {
  const items = ['ap-1', 'ap-2', 'ap-3'].map(id => ({
    kind: 'approval',
    key: `ap:${id}`,
    ap: approvalRow(id),
    title: id,
  }))
  const decided: DecideCall[] = []
  const deps = {
    q: {
      canAct: () => true,
      sections: { decide: items, review: [], follow: [], done: [] },
      decide: (key: string, act: string, opts: DecideCall['opts']) =>
        decided.push({ key, act, opts }),
    },
    nav: {
      view: 'queue',
      sel: { kind: 'queue', id: 'ap:ap-1' },
      select: () => {},
      close: () => {},
      setView: () => {},
    },
    model: {
      run: { environmentMode, phase: 'execution', status: 'paused', candidates: [], approved: [] },
      queueItem: new Map(items.map(i => [i.key, i])),
    },
  }
  // Inspector primary scope, computed exactly as queue.tsx QueueInspector does (envCard).
  const inspectorPrimary = defaultPrimaryApprovalScope({ ...items[0]!.ap, environmentMode })
  // Keyboard A / list-row approve: decide(key, 'approve') with no explicit scope.
  assert.equal(runDecision(deps, 'ap:ap-1', 'approve'), true)
  assert.equal(decided.length, 1)
  return { inspectorPrimary, sentScope: decided[0]!.opts.command.scope }
}

test('prod_readonly: A key sends the same scope the inspector labels as primary ("Approve once")', () => {
  const { inspectorPrimary, sentScope } = pressApprove('prod_readonly')
  assert.equal(inspectorPrimary, 'once')
  assert.equal(
    sentScope,
    'once',
    `A key sent decide_approval scope=${sentScope} while the inspector showed "Approve once [A]"`,
  )
})

test('clean twin (staging_isolated run): A key and inspector agree on route scope', () => {
  const { inspectorPrimary, sentScope } = pressApprove('staging_isolated')
  assert.equal(inspectorPrimary, 'route')
  assert.equal(sentScope, 'route')
})
