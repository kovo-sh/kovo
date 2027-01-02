/**
 * `scripts/check-provider-secrets.mts` as a real process over a real git repository: every commit of the range is read,
 * and every provider shape is known. Keys are made up and built at run time, so this file never holds one.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { join } from 'node:path'
import { test } from 'node:test'
import { providerSecretFindings } from '../scripts/check-provider-secrets.mts'
import { pushRig } from './helpers/private-push-rig.ts'

const SCRIPT = join(import.meta.dirname, '..', 'scripts', 'check-provider-secrets.mts')
const body = (n: number) => 'aB3dE5gH'.repeat(Math.ceil(n / 8)).slice(0, n)
/** Provider -> a key of its shape. */
const KEYS: Readonly<Record<string, string>> = {
  'openrouter-key': ['sk', 'or', 'v1', body(64)].join('-'),
  'anthropic-key': ['sk', 'ant', 'api03', `${body(90)}-_AA`].join('-'),
  'openai-key': ['sk', 'proj', `${body(60)}_-${body(40)}`].join('-'),
  'google-api-key': `AI${'zaSy'}${body(33)}`,
  'npm-token': `npm${'_'}${body(36)}`,
  'hugging-face-token': `hf${'_'}${body(34)}`,
  'gitlab-token': `glpat${'-'}${body(20)}`,
  'tailscale-key': ['tskey', 'auth', `${body(12)}CNTRL`, body(32)].join('-'),
  'stripe-live-key': `sk_${'live_'}${body(24)}`,
  'github-token': `gh${'p_'}${body(36)}`,
}

test('every provider shape is found, and the value is never printed', t => {
  const r = pushRig(t)
  const names = Object.keys(KEYS)
  r.commit({ 'keys.txt': `${Object.values(KEYS).join('\n')}\n` })
  const found = providerSecretFindings({ cwd: r.repo, base: 'origin/main', head: 'HEAD' })
  assert.deepEqual(
    found.map(f => [f.file, f.line, f.provider]),
    names.map((name, i) => ['keys.txt', i + 1, name]),
  )
  const service = ['sk', 'svcacct', body(60)].join('-')
  r.commit({ 'more.txt': service })
  const more = providerSecretFindings({ cwd: r.repo, base: 'HEAD~1', head: 'HEAD' })
  assert.deepEqual(
    more.map(f => f.provider),
    ['openai-key'],
  )
})

test('names and short made-up fixtures of these shapes are no keys', t => {
  const r = pushRig(t)
  const plain = ['npm_config_cache', 'hf_token', 'sk-ant-test-key', 'glpat-123', 'tskey-auth-x']
  r.commit({ 'plain.txt': [...plain, `AIza${'MadeUp'}${body(29)}`, 'sk-or-v1-made-up'].join('\n') })
  assert.deepEqual(providerSecretFindings({ cwd: r.repo, base: 'origin/main', head: 'HEAD' }), [])
})

test('a key added and deleted again, in a message or in a file name fails the check', t => {
  const r = pushRig(t)
  const run = () => {
    const args = [SCRIPT, '--base', 'origin/main']
    const p = spawnSync(process.execPath, args, { cwd: r.repo, encoding: 'utf8', env: r.gitEnv })
    const out = p.stdout + p.stderr
    for (const key of Object.values(KEYS)) assert.ok(!out.includes(key.slice(-20)), 'value printed')
    return { status: p.status, out }
  }
  r.commit({ 'a.txt': 'clean\n' })
  assert.equal(run().status, 0)
  const added = r.commit({ 'src/k.ts': `1\n'${KEYS['npm-token']}'\n` })
  r.commit({ 'src/k.ts': null })
  const message = r.commit({}, `chore: x\n\n${KEYS['gitlab-token']}`)
  const named = r.commit({ [`docs/${KEYS['hugging-face-token']}.md`]: 'x\n' })
  const { status, out } = run()
  assert.equal(status, 1)
  for (const [place, commit] of [
    ['src/k.ts:2 provider=npm-token', added],
    ['(commit message):3 provider=gitlab-token', message],
    ['(file name withheld):0 provider=hugging-face-token', named],
  ])
    assert.ok(out.includes(`${place} commit=${commit!.slice(0, 12)}`), out)
})

test('a private key block counts by its header and body, a range without common history fails', t => {
  const r = pushRig(t)
  const block = (kind: string) => `-----BEGIN ${kind}-----\n${body(64)}\n-----END ${kind}-----\n`
  r.commit({ 'id.pem': block(['RSA', 'PRIVATE', 'KEY'].join(' ')), 'c.pem': block('CERTIFICATE') })
  const found = providerSecretFindings({ cwd: r.repo, base: 'origin/main', head: 'HEAD' })
  assert.deepEqual(
    found.map(f => [f.file, f.provider]),
    [['id.pem', 'pem-private-key']],
  )
  const orphan = r.git('commit-tree', 'HEAD^{tree}', '-m', 'other root')
  const read = () => providerSecretFindings({ cwd: r.repo, base: orphan, head: 'HEAD' })
  assert.throws(read, /no merge-base/)
})
