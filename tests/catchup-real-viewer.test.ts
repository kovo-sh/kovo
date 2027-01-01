/**
 * The devbox viewer's updater (helpers/devbox-updater-rig.ts) with the viewer of this checkout, built by the real Vite.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test } from 'node:test'
import { assertLive, command, devbox, REPO } from './helpers/devbox-updater-rig.ts'

describe('the devbox viewer updater', () => {
  test('the real viewer is built, checked with a collected run and served from one commit', async t => {
    const box = devbox(t, { npm: `ln -s "${join(REPO, 'node_modules')}" node_modules` })
    // This checkout as it is now, but for what no viewer needs. Its files are read where they are, and its objects shared.
    const none = ['tests', 'benchmarks', 'docs', 'packages', '.agents'].map(dir => `:!${dir}`)
    none.push(':(exclude,glob)scripts/*') // the programs; what the viewer imports is in scripts/lib
    const files = command(
      'git',
      ['ls-files', '-co', '--exclude-standard', '--', '.', ...none],
      REPO,
    )
      .split('\n')
      .filter(path => existsSync(join(REPO, path)) && !path.includes('node_modules'))
    const objects = command('git', ['rev-parse', '--git-path', 'objects'], REPO)
    writeFileSync(join(box.origin, '.git/objects/info/alternates'), `${resolve(REPO, objects)}\n`)
    const list = join(box.home, 'files')
    writeFileSync(list, files.join('\n'))
    const from = [`--work-tree=${REPO}`, 'add', `--pathspec-from-file=${list}`]
    command('git', from, box.origin)
    command('git', ['commit', '-qm', 'this checkout'], box.origin)
    const first = command('git', ['rev-parse', 'HEAD'], box.origin)
    box.clone()
    const runId = '0b2f7a52-6b0e-4d0e-9a38-1f0f3a1c2d4e'
    mkdirSync(join(box.runs, 'cell'))
    using db = new DatabaseSync(join(box.runs, 'cell', 'kovo.sqlite'))
    db.exec(`CREATE TABLE runs (id TEXT, project_id TEXT, status TEXT, created_at INTEGER);
    CREATE TABLE events (id INTEGER, run_id TEXT, kind TEXT, detail TEXT);
    CREATE TABLE assignments (run_id TEXT, session_id TEXT);
    INSERT INTO runs VALUES ('${runId}', 'p', 'completed', 1)`)
    const { code, output } = await box.update()
    assert.equal(code, 0, output)
    box.startService()
    await assertLive(box, first)
    const { runs } = JSON.parse((await box.ask('/api/runs')).text)
    assert.deepEqual(
      runs.map((run: { runId: string }) => run.runId),
      [runId],
    )
    const { inputs } = JSON.parse(
      readFileSync(join(box.app, 'current/tools/run-viewer/release.json'), 'utf8'),
    ) as { inputs: string[] }
    for (const path of [
      'tools/run-viewer/server/app.ts', // the server
      'src/server/observability/step-record.ts', // what it imports
      'src/components/run/format.ts', // the pages
      'src/styles/tokens.css', // a style sheet another one imports
    ])
      assert.ok(inputs.includes(path), path)
    assert.ok(!inputs.some(path => path.startsWith('..') || path.includes('node_modules')))
  })
})
