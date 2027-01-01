import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
// @ts-expect-error untyped zero-dependency CLI module
import { labProjectName } from '../packages/cli/src/lab-boot.mjs'
// @ts-expect-error untyped zero-dependency CLI module
import { labForCwd } from '../packages/cli/src/project-resolve.mjs'
// @ts-expect-error untyped zero-dependency CLI module
import { waitingResult } from '../packages/cli/src/openrouter-signin.mjs'
import { nodeRuntimeLabel } from '../packages/cli/src/version.mjs'

test('kovo scan finds the lab record lab boot wrote for the repo containing the cwd', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-scan-lab-'))
  try {
    const home = join(root, 'kovo')
    const repo = join(root, 'repo')
    mkdirSync(join(repo, 'src'), { recursive: true })
    mkdirSync(join(home, 'labs'), { recursive: true })
    const projectId = '0f8fad5b-d9cb-469f-a165-70867728950e'
    writeFileSync(
      join(home, 'labs', `${labProjectName(repo)}.json`),
      JSON.stringify({ projectId, origin: 'http://web:3000', hostPorts: [] }),
    )
    assert.equal(labForCwd(home, repo)?.projectId, projectId)
    assert.equal(labForCwd(home, join(repo, 'src'))?.projectId, projectId)
    assert.equal(labForCwd(home, root), null)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('the waiting sign-in reason ends the URL before the next sentence', () => {
  const url = 'https://openrouter.ai/auth?callback_url=x&key_label=Kovo'
  const ctx = { env: {}, homedir: '/nonexistent', platform: 'linux' }
  for (const way of ['callback', 'code']) {
    const { reason } = waitingResult(ctx, { url, way }, false)
    assert.ok(reason.includes(`${url} `))
    assert.match(reason, /[.)]$/)
  }
})

test('kovo --version names the Node it runs on', () => {
  const homedir = join(tmpdir(), 'h')
  assert.match(
    nodeRuntimeLabel({
      homedir,
      nodeExecPath: join(homedir, '.kovo', 'runtime', 'node', 'bin', 'node'),
    }),
    /private Node/,
  )
  assert.match(nodeRuntimeLabel({ homedir, nodeExecPath: '/usr/bin/node' }), /system Node/)
})
