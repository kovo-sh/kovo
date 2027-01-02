/**
 * Two branches that edit different lines of one session prompt merge without a conflict, into exactly the text the merged
 * prompt renders. Real process: each branch runs `session-prompt-token-budget.mts --write` from its own temp root over the
 * real prompt builders (a load hook edits the Script API), then `git merge-file` merges what they wrote.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const SCRIPT = 'scripts/lib/session-prompt-token-budget.mts'
const SNAPSHOTS = 'tests/fixtures/session-prompts'
const DECLARATION = 'export const CODING_SWARM_PROOF_API_PREAMBLE'

/** A `--import` module under which the Script API has `edits` (line index from the start or the end -> added text). */
const editHook = (edits: Readonly<Record<string, string>>): string => `
import { registerHooks } from 'node:module'
registerHooks({ load(url, context, nextLoad) {
  const loaded = nextLoad(url, context)
  if (!url.endsWith('/swarm-proof-api-preamble.ts')) return loaded
  const source = String(loaded.source)
  if (!source.includes('${DECLARATION}')) throw new Error('the Script API declaration moved')
  return { ...loaded, source: source.replace('${DECLARATION}', 'const UNEDITED') + \`
${DECLARATION} = UNEDITED.split('\\\\n').map((line, i, all) =>
  line + (${JSON.stringify(edits)}[i] ?? ${JSON.stringify(edits)}[i - all.length] ?? '')).join('\\\\n')\` }
} })`

test('two prompt edits on different lines merge into the text of the merged prompt', async t => {
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-session-prompts-'))
  t.after(() => rmSync(scratch, { recursive: true, force: true }))
  const branch = async (name: string, edits: Readonly<Record<string, string>>) => {
    const root = join(scratch, name)
    mkdirSync(join(root, 'scripts/lib'), { recursive: true })
    symlinkSync(join(REPO_ROOT, 'src'), join(root, 'src'))
    copyFileSync(join(REPO_ROOT, SCRIPT), join(root, SCRIPT))
    writeFileSync(join(root, 'hook.mjs'), editHook(edits))
    const run = (t: TestContext, ...args: string[]) =>
      spawnAsync(
        t,
        process.execPath,
        ['--import', join(root, 'hook.mjs'), join(root, SCRIPT), ...args],
        {
          cwd: root,
          signal: t.signal,
        },
      )
    const stale = await run(t)
    assert.equal(stale.status, 1, 'a prompt without its committed text fails')
    assert.match(stale.stderr, /session-prompt-tokens child_prover: text differs/)
    const wrote = await run(t, '--write')
    assert.equal(wrote.status, 0, wrote.stderr)
    return join(root, SNAPSHOTS)
  }
  const [ours, theirs, both] = await Promise.all([
    branch('ours', { 1: ' Edited by ours.' }),
    branch('theirs', { '-2': ' Edited by theirs.' }),
    branch('both', { 1: ' Edited by ours.', '-2': ' Edited by theirs.' }),
  ])
  const base = join(REPO_ROOT, SNAPSHOTS)
  const files = readdirSync(base)
  assert.deepEqual(readdirSync(both), files)
  let editedBothSides = 0
  for (const file of files) {
    const text = (dir: string) => readFileSync(join(dir, file), 'utf8')
    const merged = spawnSync(
      'git',
      ['merge-file', '-p', join(ours, file), join(base, file), join(theirs, file)],
      { encoding: 'utf8' },
    )
    assert.equal(merged.status, 0, `${file} conflicts:\n${merged.stdout}`)
    assert.equal(merged.stdout, text(both), file)
    if (text(ours) !== text(base) && text(theirs) !== text(base)) editedBothSides += 1
  }
  assert.ok(editedBothSides > 0, 'both branches changed one file')
})
