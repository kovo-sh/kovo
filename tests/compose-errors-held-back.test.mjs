/**
 * What Compose says is shown only when no piece of a value of the lab's env files is in it, wherever Compose cut the value
 * (`packages/cli/src/compose-errors.mjs`). Else Kovo tells the problem in its own words, with the place, the setting and the command
 * that shows the rest. And hiding values takes nothing from Kovo itself: it reads the build step and the refused container before
 * that. The messages are those of Docker Compose 5.6.1. An assertion never prints what it judges, which could hold the value.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { diagnoseRegistryFault } from '../packages/cli/src/lab-boot-diagnostics.mjs'
import { buildFollower } from '../packages/cli/src/lab-build-progress.mjs'
import { readLabModel } from '../packages/cli/src/lab-model.mjs'
import { boundedLogTail, buildFailureLog, lastLine } from '../packages/cli/src/lab-network.mjs'
import { labCompose } from '../packages/cli/src/lab-repo-config.mjs'
import { bootWithBuild } from './helpers/lab-build-boot.mjs'

/** Every word of the made-up secrets. */
const PIECES = /plum|orchid|lantern/i
const LAB_TEXT = `services:
  db:
    image: app-a
    ports: ["\${P}:80"]
    mem_limit: "\${P}"
`

/**
 * What `labCompose` makes of an answer of Compose. `env`: `.kovo/.env`; `appEnv`, `example`: the app's `.env` and
 * `.env.example`.
 */
async function told(
  t,
  {
    env = '',
    appEnv = '',
    example = '',
    stderr,
    command = ['config'],
    code = 1,
    options = {},
    lines = [],
  },
) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-held-back-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  mkdirSync(join(repo, '.kovo'))
  writeFileSync(join(repo, LAB_COMPOSE_FILE), LAB_TEXT)
  writeFileSync(join(repo, '.kovo/.env'), env)
  writeFileSync(join(repo, '.env'), appEnv)
  writeFileSync(join(repo, '.env.example'), example)
  const project = labProjectName(repo)
  const engine = {
    compose: async (_args, { onLine }) => {
      for (const line of lines) onLine(typeof line === 'function' ? line(project) : line)
      const text = typeof stderr === 'function' ? stderr({ project, repo }) : stderr
      return { code, stdout: '', stderr: text }
    },
  }
  const args = [
    '-p',
    project,
    '-f',
    join(repo, LAB_COMPOSE_FILE),
    '--env-file',
    join(repo, '.kovo/.env'),
  ]
  const answer = await labCompose(engine, { repo, project, args, env: {} })(command, options)
  // The random name of the repo, which the project has too, can spell a piece.
  const said = JSON.stringify(answer).replaceAll(repo, '<repo>').replaceAll(project, '<project>')
  assert.ok(!PIECES.test(said), 'the answer shows a piece of a value')
  return { answer, repo, project }
}

/** [what is cut, the value, what Compose says, what Kovo has to say instead] */
const CUT = [
  [
    'at a colon',
    'zqplum:zqorchid:zqlantern',
    'invalid IP address: zqplum:zqorchid',
    /port mapping.*IP address/,
  ],
  [
    'at a slash of an address',
    'postgres://zqplum:zqorchid@zqlantern:5432/x',
    'invalid IP address: postgres://zqplum',
    /IP address/,
  ],
  [
    'between letters and digits',
    '12zqplum',
    "'services[db].mem_limit' unknown unit zqplum",
    /^services\[db\]\.mem_limit: /,
  ],
  [
    'around a variable in it',
    'zqplum${X:-${zqorchid:-zqlantern}}',
    'invalid hostPort: zqplumzqlantern',
    /port number/,
  ],
  [
    'and written in small letters',
    'ZQPLUM/ZQORCHID',
    'invalid reference format: zqplum',
    /not the name of an image/,
  ],
  [
    'in a sentence Kovo does not know',
    'zqplum-zqorchid',
    'a new kind of trouble with zqplum',
    /refused this/,
  ],
]
for (const [what, value, stderr, words] of CUT)
  test(`a value cut ${what} is told in Kovo's own words`, async t => {
    const { answer } = await told(t, { env: `P=${value}\n`, stderr })
    const said = answer.stderr.trim()
    assert.match(said, words)
    assert.match(said, /held back because it quotes a secret: \[P from \.kovo\/\.env\]/)
    assert.match(said, /\.kovo\/lab\.compose\.yml uses it in line 4, 5/)
    assert.match(said, /in your own terminal: `docker compose -p .* config --quiet`\)$/)
    assert.equal(boundedLogTail(said).length, 1, 'the last line alone says all of it')
  })

test('short pieces of a short value count too', async t => {
  for (const [value, stderr] of [
    ['10.9.8.7:4', 'invalid IP address: 10.9.8'],
    ['ab:cd', 'invalid hostPort: ab'],
  ]) {
    const { answer } = await told(t, { env: `P=${value}\n`, stderr })
    const [, piece] = stderr.split(': ')
    assert.ok(!answer.stderr.split(/[ `]/).includes(piece), 'the answer shows the piece')
    assert.match(answer.stderr, /held back/)
  }
})

test("a value of the app's own .env is hidden as well, and one of the committed .env.example is not", async t => {
  const own = await told(t, { appEnv: 'P=zqplum:zqorchid\n', stderr: 'invalid IP address: zqplum' })
  assert.match(own.answer.stderr, /\[P from \.env\]/)
  const stderr = 'invalid IP address: sample'
  const { answer } = await told(t, { example: 'P=sample:80\n', stderr })
  assert.equal(answer.stderr, stderr)
})

test('a message with no piece of a value stays as Compose wrote it', async t => {
  const stderr = 'services.db.colour Additional property colour is not allowed'
  const { answer } = await told(t, { env: 'P=zqplum:zqorchid\n', stderr })
  assert.equal(answer.stderr, stderr)
})

test('a whole value is replaced where it stands, and the place that uses it is named', async t => {
  const { answer } = await told(t, {
    env: 'P=zqplum-zqorchid\n',
    stderr: 'invalid hostPort: zqplum-zqorchid',
  })
  assert.equal(
    answer.stderr,
    'invalid hostPort: [P from .kovo/.env] (.kovo/lab.compose.yml uses it in line 4, 5)',
  )
})

test('the file and the line of a problem are named although the rest is held back', async t => {
  const { answer } = await told(t, {
    env: 'P=zqplum:zqorchid\n',
    stderr: ({ repo }) => `failed to read ${repo}/.kovo/.env: line 7: unexpected zqplum`,
  })
  assert.match(answer.stderr, /^\.kovo\/\.env, line 7: /)
})

test('a service that has the name of a value is still named', async t => {
  const stderr = 'service "db" depends on undefined service zqplum'
  const { answer } = await told(t, { env: 'P=zqplum:zqorchid\nDB_HOST=db\n', stderr })
  assert.match(answer.stderr, /^db: `depends_on` names a service/)
})

test("a warning is told on its own, and Kovo's own variable in it is still read", async t => {
  const warn = name =>
    `time="2026-12-28T10:00:00Z" level=warning msg="The \\"${name}\\" variable is not set. Defaulting to a blank string."`
  const stderr = `${warn('zqorchid')}\n${warn('KOVO_SIGNIN_URL')}\nnetwork x is new`
  for (const env of ['P=zqplum$zqorchid\n', 'P=zqplum${X:?$zqorchid}\nQ="blank string"\n']) {
    const { answer } = await told(t, { env, stderr, code: 0 })
    assert.match(answer.stderr, /\nnetwork x is new$/)
    const lab = { text: '', shown: LAB_COMPOSE_FILE, envFiles: [], names: {} }
    const read = readLabModel({ ...answer, stdout: '{"services":{}}' }, lab)
    assert.match(read.hint, /KOVO_SIGNIN_URL/)
  }
})

test('a broken connection is still known as one when the rest is held back', async t => {
  const { answer } = await told(t, {
    env: 'P=registry.example/zqplum:1\n',
    command: ['up'],
    stderr:
      'failed to do request: Head "https://registry.example/v2/zqplum/": read: connection reset by peer',
  })
  assert.equal(diagnoseRegistryFault('Starting the lab', answer.stderr).kind, 'network')
  // `docker compose up` by hand would start the app outside Kovo's sealed network.
  assert.ok(!/docker compose[^`]* up/.test(answer.stderr))
  assert.match(lastLine(answer), /docker inspect --format/)
})

test('a build step is recognised when a value is its number, and so is the step that failed', async t => {
  const lines = ['#7 [builder 2/9] RUN next build', '#7 12.33 zqplum 7 done', '#7 DONE 61.2s']
  const seen = []
  const { answer } = await told(t, {
    env: 'A=7\nB=2\nC=9\nD=builder\nE=zqplum\nF=12\nG=DONE\n',
    command: ['build', 'web'],
    lines,
    options: { onLine: line => seen.push(line) },
    stderr:
      '#7 [builder 2/9] RUN next build\n#7 0.1 zqplum 7\n#7 ERROR: exit code: 1\n------\nfailed to solve',
  })
  assert.ok(!PIECES.test(seen.join('\n')), 'a line of the build shows a value')
  const follower = buildFollower(line => line)
  const started = seen.map(line => follower.read(line))
  assert.deepEqual(started, [true, false, false])
  const { step, output } = follower.activity()
  assert.equal(step, 'hidden value 2/9')
  assert.equal(output, '[hidden value] [hidden value] done')
  assert.match(answer.stderr, /^#7 \[.* 2\/9\] .*\n#7 0\.1 \[E from .*\n#7 ERROR: exit code: 1\n/)
  assert.ok(buildFailureLog(answer.stderr).length >= 4)
})

test('the progress of a boot keeps its steps when a value is a short number', async t => {
  let label = ''
  await bootWithBuild(t, {
    dotenv: 'WORKERS=7\nRETRIES=2\n',
    during: async ({ print, beatAt }) => {
      print('#7 [builder 2/9] RUN next build')
      print('#7 12.33 compiling')
      label = await beatAt(30_000)
    },
  })
  assert.match(label, /build step: builder 2\/9; last output: compiling/)
})

test('a refused container is found when its name is a value, and so is its port', async t => {
  const model = {
    services: {
      web: { container_name: 'zqplum', ports: [{ published: '4807', target: 80 }] },
      db: {},
    },
  }
  const stderr = [
    ' Container zqplum Creating ',
    'Error response from daemon: driver failed: Bind for 127.0.0.1:4807 failed: port is already allocated',
  ].join('\n')
  const env = 'NAME=zqplum\nPORT=4807\nHOST=web\n'
  const { answer } = await told(t, { env, command: ['up'], stderr, options: { model } })
  const { refused } = answer
  assert.deepEqual([refused.kind, refused.services], ['refused', ['web']])
  assert.deepEqual(refused.port, { service: 'web', published: '4807' })
  assert.ok(!refused.error.includes('4807') && refused.error.includes('port is already allocated'))
  const none = await told(t, { env, command: ['up'], stderr: 'x', options: { model } })
  assert.deepEqual(none.answer.refused, { kind: 'none', port: null })
})

test('the container that Compose waits for keeps its name in a running call', async t => {
  const seen = []
  await told(t, {
    env: 'DB_HOST=db\n',
    command: ['up'],
    code: 0,
    stderr: '',
    lines: [project => ` Container ${project}-db-1 Recreate`, 'the word db'],
    options: { onLine: line => seen.push(line) },
  })
  assert.match(seen[0], /-db-1 Recreate$/)
  assert.equal(seen[1], 'the word [hidden value]')
})
