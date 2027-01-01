/**
 * A value of `.kovo/.env` that spans lines, such as a private key: Kovo reads all of it, as compose does, and hides each of
 * its lines wherever it shows what the lab printed: `kovo lab logs` (JSON and plain text), a failed boot and the progress of
 * a build. Also with Windows line endings, and where Kovo itself rewrites or checks that file.
 *
 * Hermetic: a fake engine, temp dirs, keys made up here. No Docker or network.
 */
import assert from 'node:assert/strict'
import { generateKeyPairSync } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { parseDotenv } from '../packages/cli/src/dotenv-read.mjs'
import { valueMask } from '../packages/cli/src/lab-build-progress.mjs'
import {
  committedVendorKeyWarnings,
  prepareLabRepo,
  readLabSecrets,
  bootSecrets,
  scrubLabSecrets,
} from '../packages/cli/src/lab-repo-config.mjs'
import { saveLabSecret } from '../packages/cli/src/lab-vendor-keys.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

// No BEGIN / END words of a real key format: Kovo's generic redactor must not be what hides them.
const KEY = [
  '-----BEGIN LAB THING-----',
  'c3ludGhldGljLWxpbmUtb25lLW9mLXRoZS1rZXk+',
  'c3ludGhldGljLWxpbmUtdHdvLW9mLXRoZS9rZXk7',
  'xQ==',
  '-----END LAB THING-----',
]
const HIDDEN = '[SIGNING_KEY from .kovo/.env]'

/** `.kovo/.env` as an editor on Linux or Windows saves it. */
const envText = (quote, eol) =>
  [
    'MODE=lab-mode-value',
    `SIGNING_KEY=${quote}${KEY.join('\n')}${quote} # the key`,
    'LAST=after-the-key',
    '',
  ]
    .join('\n')
    .replaceAll('\n', eol)

function repoWith(t, env) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-lab-key-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  mkdirSync(join(repo, '.kovo'))
  writeFileSync(join(repo, '.kovo', '.env'), env)
  return repo
}

const assertHidden = (text, what) => {
  for (const line of KEY) assert.ok(!text.includes(line), `${what} shows ${line}:\n${text}`)
}

for (const [ending, eol] of [
  ['Linux', '\n'],
  ['Windows', '\r\n'],
]) {
  for (const quote of ['"', "'"]) {
    const kind = `${ending} line endings, ${quote === '"' ? 'double' : 'single'} quotes`

    test(`the whole key and the variables after it are read (${kind})`, t => {
      const secrets = new Map(
        readLabSecrets(repoWith(t, envText(quote, eol))).map(s => [s.name, s.value]),
      )
      assert.equal(secrets.get('SIGNING_KEY').replaceAll('\r\n', '\n'), KEY.join('\n'))
      assert.equal(secrets.get('LAST'), 'after-the-key')
      assert.equal(secrets.size, 3)
    })

    test(`kovo lab logs hides every line of the key, in JSON and in plain text (${kind})`, async t => {
      const h = harness(t)
      mkdirSync(join(h.repo, '.kovo'))
      writeFileSync(join(h.repo, '.kovo', 'lab.json'), '{}')
      writeFileSync(join(h.repo, '.kovo', '.env'), envText(quote, eol))
      const printed = [
        'could not sign with',
        ...KEY,
        `{"note":${JSON.stringify(KEY.join('\n'))}}`,
        `{"note":${JSON.stringify(KEY.join('\r\n'))}}`,
        `  | ${KEY[1]}`,
        'done',
      ]
      const docker = async args =>
        args[0] === 'ps'
          ? { code: 0, stdout: `c-web web Exited (1)\n`, stderr: '' }
          : {
              code: 0,
              stdout: printed.map(line => `2026-01-31T09:30:01.000000000Z ${line}${eol}`).join(''),
              stderr: '',
            }
      const engine = { kovoProject: 'kovo', docker, compose: async () => assert.fail('compose') }
      const run = args => h.cli(['lab', 'logs', ...args], { setup: { labEngine: () => engine } })
      const machine = await run(['--json'])
      assert.equal(machine.envelope.status, 'ok', machine.stdout)
      assertHidden(machine.stdout, 'the JSON envelope')
      assertHidden((await run([])).stdout, 'the plain text')
      assert.deepEqual(machine.data.logs[0].lines, [
        'could not sign with',
        ...KEY.map(() => HIDDEN),
        `{"note":"${HIDDEN}"}`,
        `{"note":"${HIDDEN}"}`,
        `  | ${HIDDEN}`,
        'done',
      ])
    })

    test(`a failed boot and the build progress hide every line of the key (${kind})`, t => {
      const secrets = readLabSecrets(repoWith(t, envText(quote, eol)))
      const logTail = ['web-1  | bad key', ...KEY.map(line => `web-1  | ${line}`)]
      const failed = {
        kind: 'failed',
        hint: `up failed:\n${KEY.join('\n')}`,
        services: [{ name: 'web', logTail }],
      }
      const shown = scrubLabSecrets(failed, bootSecrets({ lab: secrets, clerk: [] }))
      assertHidden(`${shown.hint}\n${shown.services[0].logTail.join('\n')}`, 'the failure')
      assert.equal(shown.hint, `up failed:\n${HIDDEN}`)
      assert.equal(shown.services[0].logTail[0], 'web-1  | bad key')
      const mask = valueMask(secrets.map(s => s.value))
      assertHidden(KEY.map(line => mask(`#9 0.1 ${line}`)).join('\n'), 'the build progress')
    })
  }
}

test('a JSON key file hides its lines and leaves other brackets alone', t => {
  const file = { type: 'lab_account', private: 'synthetic-private-part' }
  const secrets = readLabSecrets(
    repoWith(t, `ACCOUNT='${JSON.stringify(file, null, 2)}'\nPORT_NAME: colon-value\n`),
  )
  assert.deepEqual(secrets.map(s => s.name).sort(), ['ACCOUNT', 'PORT_NAME'])
  const scrub = text =>
    scrubLabSecrets(
      { kind: 'failed', hint: text, services: [] },
      bootSecrets({ lab: secrets, clerk: [] }),
    ).hint
  assert.equal(scrub('listen {'), 'listen {')
  assert.equal(scrub('}'), '}')
  assert.ok(!scrub('  "private": "synthetic-private-part"').includes('synthetic-private-part'))
})

test('values are read as compose reads them', () => {
  const text = [
    'TWO="a\\nb \\"q\\" \\$HOME \\x"',
    "RAW='a\\nb \\'q\\''",
    'export COLON: yes',
    'HASH=a#b # note',
    'EMPTY=',
    'QUOTED="x" # note = none',
    'OPEN="never closed',
    'NEXT=still read',
  ].join('\n')
  assert.deepEqual(
    parseDotenv(text).map(e => [e.name, e.value]),
    [
      ['TWO', 'a\nb "q" $HOME \\x'],
      ['RAW', "a\\nb 'q'"],
      ['COLON', 'yes'],
      ['HASH', 'a#b'],
      ['EMPTY', ''],
      ['QUOTED', 'x'],
      ['OPEN', 'never closed'],
      ['NEXT', 'still read'],
    ],
  )
})

test('saving another variable keeps the key, and replacing the key removes all its lines', t => {
  // A real key: Kovo replaces a value of several lines only when nothing in it can be another setting.
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).trim()
  const withBlank = `SIGNING_KEY="${pem.replace('\n', '\n\n')}"\nMODE=old\n`
  const repo = repoWith(t, withBlank)
  const env = () => readFileSync(join(repo, '.kovo', '.env'), 'utf8')
  saveLabSecret(repo, 'MODE', 'new')
  assert.equal(env(), withBlank.replace('old', 'new'))
  saveLabSecret(repo, 'SIGNING_KEY', 'short')
  assert.equal(env(), 'MODE=new\nSIGNING_KEY=short\n')
})

test('a committable lab file that holds the key indented is refused; a look-alike first line is not', async t => {
  const repo = repoWith(t, envText('"', '\r\n'))
  const git = async () => assert.fail('a plain folder needs no git')
  const lab = join(repo, '.kovo', 'lab.compose.yml')
  writeFileSync(lab, `x-note: |\n  ${KEY[0]}\n  something else\n`)
  assert.equal((await prepareLabRepo(repo, git)).kind, 'prepared')
  writeFileSync(lab, `x-key: |\n${KEY.map(line => `  ${line}\n`).join('')}`)
  const refused = await prepareLabRepo(repo, git)
  assert.equal(refused.kind, 'refused')
  assert.match(refused.hint, /contains the value of SIGNING_KEY/)
})

test('a warning about a committed vendor key names the right line after a value of several lines', async t => {
  const repo = repoWith(t, '')
  const live = `sk_${'live'}_${'a1B2c3D4'.repeat(4)}`
  writeFileSync(join(repo, '.env'), `NOTE="one\ntwo\nthree"\nPAY_KEY=${live}\n`)
  const scanned = await committedVendorKeyWarnings(repo, async () => assert.fail('no git'))
  assert.deepEqual(
    scanned.warnings.map(w => [w.variable, w.line]),
    [['PAY_KEY', 4]],
  )
})
