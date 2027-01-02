/** A worker's saved file that cannot be read is shown as unreadable, never as an empty one. */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readFileSync, rmSync } from 'node:fs'
import { registerHooks } from 'node:module'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import ts from 'typescript-v6'
import { readWorkerSession } from '../src/server/worker-session-reader.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'

// Node strips types but does not compile JSX.
registerHooks({
  load(url, context, nextLoad) {
    if (!url.endsWith('.tsx')) return nextLoad(url, context)
    const { outputText } = ts.transpileModule(readFileSync(fileURLToPath(url), 'utf8'), {
      compilerOptions: {
        jsx: ts.JsxEmit.ReactJSX,
        module: ts.ModuleKind.ESNext,
        target: ts.ScriptTarget.ES2022,
      },
    })
    return { format: 'module', source: outputText, shortCircuit: true }
  },
})
const { NavProvider } = await import('../src/components/run/nav.tsx')
const { WorkerArtifacts } = await import('../src/components/run/views/run-files-viewer.tsx')

test('the worker inspector tells a lost file from an empty one', t => {
  const store = openPrimedStore(storeScratchDir('kovo-unreadable-artifact-'))
  t.after(() => {
    store.close()
    rmSync(store.directory, { recursive: true, force: true })
  })
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'app-a', seeds: ['https://app-a.example.test'] },
  })
  const { id: runId } = store.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'Check app-a' },
    ...{ capabilityTier: 2, approvedPersonaIds: [], budgetUsd: 1, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  })
  const run = store.run(runId)
  const worker = store.makeWorker(run, 'investigation', undefined, 'scan', 'x')
  const shown = (title: string, content: string) => {
    const { id } = store.addArtifact(run, worker, 'handoff', title, content)
    const html = () =>
      renderToStaticMarkup(
        createElement(NavProvider, {
          ...{ runId, view: 'workflow', sel: null, go: () => {}, switchRun: () => {} },
          children: createElement(WorkerArtifacts, {
            arts: readWorkerSession(store, runId, worker.id).artifacts.filter(a => a.id === id),
          }),
        }),
      )
    return { id, html }
  }
  assert.match(shown('empty.md', '').html(), /\(empty artifact\)/)
  const lost = shown('result.md', 'The saved result.')
  assert.match(lost.html(), /The saved result\./)

  rmSync(join(store.directory, 'artifacts'), { recursive: true })
  assert.doesNotMatch(lost.html(), /\(empty artifact\)/)
  assert.match(lost.html(), /could not be read/)
})
