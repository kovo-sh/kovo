// `useLeadsRead` (src/components/run/views/reviewed-lead-cards.tsx), the one leads read of every leads view, must not
// erase the last successful stored-lead / judged read when a refetch of `listVerificationLeadsAction` rejects, and a failed
// first read must stay distinguishable from a successful empty read (no silent "No unverified leads").
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import ts from 'typescript-v6'

const REPO_ROOT = join(import.meta.dirname, '..')
const REL = 'src/components/run/views/reviewed-lead-cards.tsx'

/** Extract named top-level declarations from the real leads.tsx source and bind them to injected scope. */
function loadSymbols<T>(names: readonly string[], scope: Record<string, unknown>): T {
  const full = join(REPO_ROOT, REL)
  const src = readFileSync(full, 'utf8')
  const sf = ts.createSourceFile(full, src, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TSX)
  const wanted = new Set(names)
  const chunks: string[] = []
  for (const stmt of sf.statements) {
    const fn = ts.isFunctionDeclaration(stmt) && stmt.name && wanted.has(stmt.name.text)
    const v =
      ts.isVariableStatement(stmt) &&
      stmt.declarationList.declarations.some(
        d => ts.isIdentifier(d.name) && wanted.has(d.name.text),
      )
    if (fn || v) chunks.push(src.slice(stmt.getStart(sf), stmt.getEnd()).replace(/^export\s+/, ''))
  }
  assert.equal(chunks.length, names.length, `expected ${names.join(', ')} in ${REL}`)
  const js = ts.transpileModule(chunks.join('\n\n'), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext },
  }).outputText
  return new Function(...Object.keys(scope), `${js}\nreturn { ${names.join(', ')} };`)(
    ...Object.values(scope),
  ) as T
}

/** Minimal single-component hook runtime: one useState slot, effects re-run on dep change. */
function hookHarness() {
  let state: unknown
  let init = false
  let prevDeps: unknown[] | null = null
  let cleanup: (() => void) | void
  const useState = (initial: unknown) => {
    if (!init) {
      state = initial
      init = true
    }
    return [state, (next: unknown) => (state = typeof next === 'function' ? next(state) : next)]
  }
  const useEffect = (fn: () => (() => void) | void, deps: unknown[]) => {
    if (prevDeps && deps.every((d, i) => Object.is(d, prevDeps![i]))) return
    if (cleanup) cleanup()
    prevDeps = deps
    cleanup = fn()
  }
  return { useState, useEffect, current: () => state }
}

type Read = {
  data: { runId: string; internalLeads: unknown[]; judgedAssessments: unknown[] } | null
  failed: boolean
}
const flush = () => new Promise(r => setImmediate(r))

const storedLead = {
  leadId: 'lead-1',
  title: 'GET /api/orders/{id} cross-tenant read',
  origin: 'https://app-a.test',
  rejectCode: 'missing_negative_control',
  missingFact: 'clean-twin exchange',
  witnessKind: 'wire',
  exchangeIds: ['x-1'],
  status: 'open',
  tier: 'tier3_unverified',
  kisSnapshotId: null,
  admitClass: null,
}
const judged = {
  assessmentId: 'a-1',
  leadId: 'lead-1',
  operationKey: 'GET /api/orders/{id}',
  tier: 'tier1_5',
}

const answer = (internalLeads: unknown[], judgedAssessments: unknown[]) => ({
  runId: 'run-1',
  internalLeads,
  judgedAssessments,
})

function load(rpc: () => Promise<unknown>) {
  const h = hookHarness()
  const mod = loadSymbols<{
    useLeadsRead: (runId: string, key: unknown, includeInternal: boolean) => Read
  }>(['useLeadsRead', 'joinWriteUps'], {
    useState: h.useState,
    useEffect: h.useEffect,
    listVerificationLeadsAction: rpc,
  })
  return { h, useLeadsRead: mod.useLeadsRead }
}

test('a rejected SSE-driven refetch keeps the last successful stored leads and judged assessments', async () => {
  let call = 0
  const { h, useLeadsRead } = load(async () => {
    call++
    if (call === 1) return answer([storedLead], [judged])
    throw new Error('500: export redaction policy unavailable')
  })
  useLeadsRead('run-1', 'refresh-1', true)
  await flush()
  const ok = h.current() as Read
  assert.equal(ok.data?.internalLeads.length, 1, 'first read renders the stored lead')
  assert.equal(ok.data?.judgedAssessments.length, 1, 'first read renders the judged assessment')

  useLeadsRead('run-1', 'refresh-2', true) // SSE refresh → refetch rejects
  await flush()
  const after = h.current() as Read
  assert.equal(
    after.data?.internalLeads.length,
    1,
    'failed refetch must not erase leads already on screen',
  )
  assert.equal(
    after.data?.judgedAssessments.length,
    1,
    'failed refetch must not erase Tier 1.5 judged assessments',
  )
  assert.equal(after.failed, true, 'the view is told that the refetch failed')
})

test('a rejected first read is distinguishable from a successful empty read', async () => {
  const empty = load(async () => answer([], []))
  empty.useLeadsRead('run-1', 'k', true)
  await flush()
  const failed = load(async () => {
    throw new Error('unknown run')
  })
  failed.useLeadsRead('run-1', 'k', true)
  await flush()
  assert.notDeepEqual(
    failed.h.current(),
    empty.h.current(),
    'a failed leads read must not collapse into the "No unverified leads" empty state',
  )
})

test('clean twin: a successful refetch replaces the rows and clears the failure', async () => {
  const replies = [
    async () => answer([storedLead], [judged]),
    async () => Promise.reject(new Error('500')),
    async () => answer([], []),
  ]
  const { h, useLeadsRead } = load(() => replies.shift()!())
  for (const key of ['refresh-1', 'refresh-2', 'refresh-3']) {
    useLeadsRead('run-1', key, true)
    await flush()
  }
  const last = h.current() as Read
  assert.deepEqual(last.data?.internalLeads, [])
  assert.deepEqual(last.data?.judgedAssessments, [])
  assert.equal(last.failed, false)
})
