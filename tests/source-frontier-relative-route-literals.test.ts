import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { HostCoverageLedger } from '../src/server/core/coverage/host-coverage-ledger.ts'
import { indexSourceModules } from '../src/server/core/coverage/source-map-frontier.ts'

/** The source-module frontier is a plain path list: no route-literal shape ever ranks or drops a module. */
const FILES = [
  { rel: 'src/users/users.controller.ts', ext: '.ts', text: "@Get(':id') find() {}" },
  { rel: 'lib/plain.ts', ext: '.ts', text: 'export const x = 1' },
  { rel: 'app_a/urls.py', ext: '.py', text: "path('api/users/<int:pk>/', view)" },
  { rel: 'src/routes.ts', ext: '.ts', text: 'app.get("/a", a)\napp.get("/b", b)' },
]
const SORTED = [
  'app_a/urls.py',
  'lib/plain.ts',
  'src/routes.ts',
  'src/users/users.controller.ts',
]
const indexOf = (files: typeof FILES) =>
  indexSourceModules('/repo', () => ({ files, truncated: false, oversizeSkipped: 0 }))

describe('source-module frontier is an unranked path list', () => {
  test('modules are sorted by path whatever their text or walk order', () => {
    const index = indexOf(FILES)
    assert.deepEqual(
      index.modules.map(m => m.rel),
      SORTED,
    )
    assert.deepEqual(index.modules[0], { rel: 'app_a/urls.py', ext: '.py' })
    assert.deepEqual(indexOf([...FILES].reverse()).modules, index.modules)
    assert.deepEqual(index.languages, { '.ts': 3, '.py': 1 })
  })

  test('the ledger lists every unread module by path, with no priority tier', () => {
    const ledger = new HostCoverageLedger({
      actors: [],
      oracleFamiliesFor: () => [],
      whiteBox: true,
    })
    ledger.seedSourceModules([...indexOf(FILES).modules].reverse())
    ledger.recordSourceInspection('src/routes.ts')
    assert.deepEqual(
      ledger.exportSummary().sourceModules.uninspected,
      SORTED.filter(rel => rel !== 'src/routes.ts').map(rel => ({ rel, inspected: false })),
    )
    ledger.dispose()
  })
})
