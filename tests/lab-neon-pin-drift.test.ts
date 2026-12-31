/**
 * `scripts/lab-neon-pin-drift.mts`, run for real against a loopback server with the answers of npm and of Neon's
 * changelog as recorded on 2026-12-31 (the changelog shortened): what it reports, and that a check it could not make
 * never reads as fine.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO = resolve(import.meta.dirname, '..')
const SCRIPT = join(REPO, 'scripts/lab-neon-pin-drift.mts')
const LOCKFILE = join(REPO, 'packages/cli/assets/lab-neon-install/package-lock.json')
const NPM = '/registry.npmjs.org/-/npm/v1/security/advisories/bulk'
const NEON = '/raw.githubusercontent.com/neondatabase/neon-pkgs/main/packages/auth/CHANGELOG.md'

const NOTICE = {
  id: 1254469,
  url: 'https://github.com/advisories/GHSA-q747-mqgr-4gh7',
  title: 'better-auth: Phone numbers can be claimed before they are verified',
  severity: 'high',
  vulnerable_versions: '>=0.4.12-beta.7 <1.7.16',
  cwe: ['CWE-287', 'CWE-345', 'CWE-706'],
  cvss: { score: 8.1, vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N' },
}
const NOTICES = JSON.stringify({ 'better-auth': [NOTICE] })
const RELEASE_0_10_1 = `## 0.10.1

### Patch Changes

- Correct documentation examples: import the \`@neon/auth\` adapters from the paths that export them.
- a9483dc: Raise the Better Auth 1.7 patch-range floor to 1.7.31 to match the Neon Auth server.
  Consumers also get new Zod \`^4.6.6\` and better-call \`~1.4.6\` dependency floors.
`
const RELEASE_0_8 = `## 0.8.2

### Patch Changes

- b45fa37: Document setting up Better Auth UI 1.7 (\`@better-auth-ui/core\` and \`@better-auth-ui/react\`) with \`@neon/auth\`.

## 0.8.1

### Patch Changes

- d7fe270: \`better-auth\` is now a \`~1.7.12\` range instead of an exact pin. \`@better-auth/utils\` (\`^0.5.0\`) is a range.
`
const CHANGELOG = `# @neon/auth\n\n${RELEASE_0_10_1}\n${RELEASE_0_8}`

/** The script's answer about our lockfile with this version of Better Auth. A path without an answer is a 404. */
async function drift(t: TestContext, betterAuth: string, answers: Record<string, string>) {
  const dir = mkdtempSync(join(tmpdir(), 'lab-neon-pin-drift-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const lock = JSON.parse(readFileSync(LOCKFILE, 'utf8'))
  lock.packages['node_modules/better-auth'].version = betterAuth
  const lockfile = join(dir, 'package-lock.json')
  writeFileSync(lockfile, JSON.stringify(lock))

  const asked: string[] = []
  const server = http.createServer((req, res) => {
    let body = ''
    req.on('data', chunk => (body += chunk))
    req.on('end', () => {
      if (req.url === NPM) asked.push(body)
      const answer = answers[String(req.url)]
      res.writeHead(answer === undefined ? 404 : 200)
      res.end(answer)
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const mirror = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const run = await spawnAsync(
    t,
    process.execPath,
    [SCRIPT, '--mirror', mirror, '--lockfile', lockfile],
    { cwd: REPO, signal: t.signal },
  )
  return { code: run.status, stderr: run.stderr, asked, ...JSON.parse(run.stdout) }
}

test('a notice for a version we ship and a newer version at Neon are reported', async t => {
  const run = await drift(t, '1.7.12', { [NPM]: NOTICES, [NEON]: CHANGELOG })
  assert.equal(run.code, 1, run.stderr)
  assert.deepEqual(run.findings, [
    {
      kind: 'notice',
      package: 'better-auth',
      version: '1.7.12',
      affected: NOTICE.vulnerable_versions,
      title: NOTICE.title,
      url: NOTICE.url,
    },
    { kind: 'newer_at_neon', package: 'better-auth', version: '1.7.12', neon: '1.7.31' },
  ])
  assert.deepEqual(run.notChecked, [])
  const asked = JSON.parse(run.asked[0]!)
  assert.deepEqual(asked['better-auth'], ['1.7.12'])
  assert.ok(asked.ws, 'every package of the lockfile is asked about')
})

test('the same answers are quiet for the version Neon names', async t => {
  const run = await drift(t, '1.7.31', { [NPM]: NOTICES, [NEON]: CHANGELOG })
  assert.equal(run.code, 0, run.stderr)
  assert.deepEqual([run.ok, run.findings, run.notChecked], [true, [], []])
})

test('no answer is "not checked", and does not hide what the other source says', async t => {
  const [none, oneOfTwo] = await Promise.all([
    drift(t, '1.7.31', {}),
    drift(t, '1.7.12', {
      [NEON]: `# @neon/auth\n\n${RELEASE_0_8}`,
      [NPM]: NOTICES.replace('<1.7.16', '~1.7'),
    }),
  ])
  assert.equal(none.code, 2)
  assert.equal(none.ok, false)
  assert.equal(none.notChecked.length, 2)
  assert.match(none.stderr, /NOT CHECKED .*registry\.npmjs\.org.*HTTP 404/)
  assert.doesNotMatch(none.stderr, /OK/)

  // Neon's older releases name 1.7.12, past the one that is about Better Auth UI; the range is one nobody can read.
  assert.equal(oneOfTwo.code, 2)
  assert.deepEqual(oneOfTwo.findings, [])
  assert.equal(oneOfTwo.notChecked.length, 1)
  assert.match(oneOfTwo.stderr, /cannot read the range/)

  const found = await drift(t, '1.7.12', { [NPM]: NOTICES })
  assert.equal(found.code, 1)
  assert.deepEqual([found.findings.length, found.notChecked.length], [1, 1])
})
