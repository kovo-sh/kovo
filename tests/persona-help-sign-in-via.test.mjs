/** `kovo persona --help` names every `--sign-in-via` value that `kovo persona add` accepts, and no other. */
import assert from 'node:assert/strict'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import { SIGN_IN_VIA } from '../packages/cli/src/lab-persona-labels.mjs'
import { checkAddFlags } from '../packages/cli/src/persona-add-input.mjs'

const add = via =>
  checkAddFlags({ handle: 'ada', kind: 'login', email: 'ada@app-a.test', 'sign-in-via': via })

test('persona help lists exactly the --sign-in-via values that persona add accepts', async () => {
  for (const argv of [
    ['persona', '--help'],
    ['persona', 'add', '--help'],
  ]) {
    let help = ''
    const code = await runCli(argv, { env: {}, stdout: s => (help += s), stderr: () => {} })
    assert.equal(code, 0)
    const listed = /^ +--sign-in-via <v> +(.+) \(--kind login\)$/m.exec(help)?.[1].split(' | ')
    assert.deepEqual(listed, [...SIGN_IN_VIA])
    for (const via of ['sso', 'form', 'mail-link', 'mail-code'])
      assert.ok(listed.includes(via), via)
    for (const via of listed) assert.equal(add(via), 'login', via)
  }
  assert.throws(() => add('saml'), /--sign-in-via must be/)
})
