// Four CLI fixes from a Linux agent's install report: Kovo's own generated lab files survive a root .gitignore, a lab
// file nobody wrote yet is the next step (`lab_file_needed`) and not a failure, the one-time sandbox script says what it
// changes, and a vendor used only through `other` calls is never recommended the fake.
// Temp dirs, real git and fakes only: no Docker, network, root or real home dir.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { harness } from './helpers/cli-setup-harness.ts'
import { repeatedFacts } from './helpers/envelope-repeats.ts'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const load = file => import(pathToFileURL(join(SRC, file)).href)
const emulate = await load('lab-emulate.mjs')
const config = await load('lab-repo-config.mjs')
const copy = await load('lab-repo-copy.mjs')
const lab = await load('lab-boot.mjs')
const rootFixes = await load('runtime/linux-root-fixes.mjs')
const recovery = await load('setup-recovery.mjs')
const vendors = await load('lab-vendors.mjs')

/** Real git without the user's global and system config. */
const git = async args => {
  const env = { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' }
  const res = spawnSync('git', args, { env, encoding: 'utf8' })
  return { code: res.status ?? 1, stdout: res.stdout, stderr: res.stderr }
}

function tempRepo(t, files) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-linux-report-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(join(repo, ...rel.split('/').slice(0, -1)), { recursive: true })
    writeFileSync(join(repo, ...rel.split('/')), body)
  }
  return repo
}

async function seededRepo(t, rootIgnore) {
  const repo = tempRepo(t, {
    '.gitignore': rootIgnore,
    '.kovo/emulate.config.json': '{}',
    '.kovo/.env': 'LAB_TOKEN=lab-only-value\n',
    '.kovo/runs/one/report.md': 'report\n',
    '.kovo/certs/dev.pem': 'lab-only cert\n',
  })
  assert.equal((await git(['-C', repo, 'init', '-q'])).code, 0)
  assert.deepEqual(emulate.prepareEmulateBuild(repo), { kind: 'written' })
  return repo
}

const check = (repo, source) =>
  config.checkLabSourcesCommittable(repo, git, [source], '.kovo/lab.compose.yml')

test('a root .gitignore that ignores package-lock.json (or a whole generated folder name) no longer blocks the boot', async t => {
  for (const rule of ['package-lock.json', '*.mjs\nservices/', 'emulate/', '.kovo/*']) {
    const repo = await seededRepo(t, `${rule}\n`)
    assert.deepEqual(await check(repo, '.kovo/emulate'), { kind: 'committable' }, rule)
    // The repo copy (made before the boot job runs) carries Kovo's file, and still no secret or scan result.
    const { files } = await copy.listRepoFiles(repo, git)
    assert.ok(files.includes('.kovo/emulate/emulate-install/package-lock.json'), rule)
    const ignored = (await copy.listIgnored(repo, git, '.kovo')).files
    assert.ok(ignored.includes('.kovo/.env') && ignored.includes('.kovo/runs/one/report.md'), rule)
    // A second boot appends nothing.
    const before = readFileSync(join(repo, '.kovo', '.gitignore'), 'utf8')
    config.ensureLabGitignore(repo)
    assert.equal(readFileSync(join(repo, '.kovo', '.gitignore'), 'utf8'), before)
  }
})

test('a file the agent wrote keeps the refusal, and an ignored .kovo/ folder says negations inside it cannot work', async t => {
  const agentFile = await check(await seededRepo(t, '*.pem\n'), '.kovo/certs')
  assert.equal(agentFile.kind, 'refused')
  assert.match(agentFile.hint, /^\.kovo\/certs\/dev\.pem is ignored by git.*`!\.kovo\/\*\*`/)

  const repo = await seededRepo(t, '.kovo/\n')
  const folder = await check(repo, '.kovo/emulate')
  assert.equal(folder.kind, 'refused')
  assert.match(folder.hint, /^Git ignores the whole \.kovo\/ folder/)
  assert.match(folder.hint, /Negations in \.kovo\/\.gitignore cannot fix this/)
  // The advice works as written.
  writeFileSync(join(repo, '.gitignore'), '.kovo/\n!.kovo/\n')
  assert.deepEqual(await check(repo, '.kovo/emulate'), { kind: 'committable' })
})

test('a lab file nobody wrote yet gives lab_file_needed from setup and lab boot, and setup stays on the lab step', async t => {
  const h = harness(t)
  // The real boot: it stops at the missing file, before the engine or the server is touched.
  const setup = { labBoot: lab.labBoot }
  const first = await h.cli(['setup', '--json', '--app-current'], { setup })
  assert.equal(first.envelope?.status, 'lab_file_needed', first.stdout)
  assert.equal(first.code, 10)
  assert.deepEqual(first.data.labFile, { kind: 'missing' })
  assert.deepEqual(first.data.next, {
    kind: 'run',
    step: 'lab_boot',
    command: 'kovo lab boot --json',
  })
  const [fix] = first.envelope.remediation
  assert.match(fix.message, /docs\/llms-install\/lab-file\.md/)
  assert.equal(fix.command, 'kovo lab boot --json')

  const boot = await h.cli(['lab', 'boot', '--json'], { setup })
  assert.equal(boot.envelope?.status, 'lab_file_needed', boot.stdout)
  // Once the file is there, the same command boots and setup finishes.
  assert.equal((await h.cli(['lab', 'boot', '--json'])).envelope?.status, 'ok')
  assert.equal((await h.cli(['setup', '--json'])).data.complete, true)
})

/** A Linux host missing everything the root script can fix; every write lands in `written`. */
function bareHost(t) {
  const homedir = mkdtempSync(join(tmpdir(), 'kovo-linux-report-home-'))
  t.after(() => rmSync(homedir, { recursive: true, force: true }))
  const host = {
    '/run/systemd/system': '',
    '/dev/net/tun': '',
    '/etc/subuid': 'other:100000:65536\n',
    '/etc/subgid': '',
    '/proc/sys/kernel/unprivileged_userns_clone': '0\n',
    '/proc/sys/user/max_user_namespaces': '0\n',
    '/proc/sys/kernel/apparmor_restrict_unprivileged_userns': '1\n',
  }
  const written = new Map()
  const missing = path => Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  const read = async path => {
    const text = written.get(path) ?? host[path]
    if (text === undefined) throw missing(path)
    return text
  }
  const ok = stdout => ({ code: 0, stdout, stderr: '' })
  const ctx = {
    homedir,
    env: {},
    log: () => {},
    fs: {
      readFile: read,
      access: async path => void (await read(path)),
      open: async path => {
        throw missing(path)
      },
      mkdir: async () => {},
      writeFile: async (path, text) => void written.set(path, text),
    },
    exec: async (cmd, args) => {
      if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
      return args.at(-1) === 'apt-get'
        ? ok('/usr/bin/apt-get\n')
        : { code: 1, stdout: '', stderr: '' }
    },
  }
  return { ctx, written }
}

test('the sandbox script message and data list every change of the steps that write the script, and how to undo it', async t => {
  const { ctx, written } = bareHost(t)
  const fixes = await rootFixes.hostFixes(ctx, { user: 'ana', uid: '1000' })
  assert.equal(fixes.kind, 'fixes')
  assert.equal(fixes.steps.length, 8)
  const result = await rootFixes.needsHuman(ctx, fixes.reasons, fixes.steps)
  assert.deepEqual(
    result.script.changes,
    fixes.steps.map(({ change, undo }) => ({ change, undo })),
  )
  const script = written.get(join(ctx.homedir, '.kovo', 'run', 'enable-sandbox.sh'))
  for (const step of fixes.steps) {
    assert.ok(result.reason.includes(step.change), step.change)
    assert.ok(result.reason.includes(step.undo), step.undo)
    // The script is exactly these steps, each under its own plain words.
    assert.ok(script.includes([`# ${step.change}`, ...step.lines].join('\n')), step.change)
  }
  assert.match(
    result.reason,
    /adds a subuid range \(65536 ids\) for your user ana to \/etc\/subuid/,
  )
  assert.match(result.reason, /makes only the changes Kovo's sandbox needs/)
  assert.equal(spawnSync('sh', ['-n'], { input: script }).status, 0, 'the script parses')

  const outcome = recovery.runtimeOutcome(result)
  assert.deepEqual(outcome.data, { sandboxScript: result.script })
  assert.deepEqual(repeatedFacts({ data: { ...outcome.data, message: outcome.reason } }), [])
})

test('a vendor whose every use is `other` is recommended test mode when it has one, else off, never the fake', async t => {
  const ask = async uses => {
    const repo = tempRepo(t, { '.kovo/lab.json': JSON.stringify({ vendors: uses }) })
    const settled = await vendors.settleLabVendors(repo)
    assert.equal(settled.kind, 'ask')
    return settled.questions
  }
  const [stripe, github] = await ask({ stripe: { uses: ['other'] }, github: { uses: ['other'] } })
  assert.equal(stripe.recommended, 'test')
  assert.match(
    stripe.question,
    /Recommended: Stripe test mode, because .* the fake checks nothing the app uses\.$/,
  )
  assert.equal(github.recommended, 'off')
  assert.match(
    github.question,
    /Recommended: off, because .* the fake checks nothing the app uses, and GitHub has no test mode\.$/,
  )
  for (const q of [stripe, github]) {
    assert.doesNotMatch(JSON.stringify(q), /other not tested|\(other\)/)
    assert.match(
      q.question,
      /calls Kovo has no feature id for, which the fake may not answer correctly/,
    )
    assert.match(q.question, / Fake: [^.]+\..* Off: [^.]+\./)
  }
  // A named feature beside `other` keeps the fake: it checks that feature.
  const [mixed] = await ask({ stripe: { uses: ['checkout_sessions', 'other'] } })
  assert.equal(mixed.recommended, 'fake')
})
