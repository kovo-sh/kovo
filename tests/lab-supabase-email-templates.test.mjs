/**
 * The app's own Supabase Auth mails in a lab (`auth.email.template` in `.kovo/lab.json`): what Auth is told, the service that
 * hands it the files, and what is refused. No engine. The real Auth is in `lab-supabase-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  recordsSupabase,
  SUPABASE_IMAGES,
  supabaseReports,
} from '../packages/cli/src/lab-supabase.mjs'
import { TEMPLATES_SCRIPT } from '../packages/cli/src/lab-supabase-mail.mjs'
import { GATE_IMAGE } from '../packages/cli/src/lab-egress.mjs'
import { claimPort } from './helpers/claimed-port.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { block, lab, ORIGIN, override } from './helpers/lab-supabase-repo.mjs'

/** The names the Supabase CLI knows, and the ending of the two variables Auth reads for each. */
const NAMES = {
  invite: 'INVITE',
  confirmation: 'CONFIRMATION',
  recovery: 'RECOVERY',
  magic_link: 'MAGIC_LINK',
  email_change: 'EMAIL_CHANGE',
  reauthentication: 'REAUTHENTICATION',
}
const HTML = 'supabase/templates/recovery.html'
const FILES = { [HTML]: '<a href="{{ .SiteURL }}/reset?t={{ .TokenHash }}">Reset</a>' }
const template = more => block({ auth: { email: { template: more } } })
const RECOVERY = { recovery: { subject: 'Reset for $5', contentPath: `./${HTML}` } }
const mailVars = env =>
  Object.fromEntries(
    Object.entries(env).filter(([k]) => /^GOTRUE_MAILER_(TEMPLATES|SUBJECTS)_/.test(k)),
  )

for (const [name, ending] of Object.entries(NAMES))
  test(`the ${name} mail gets the app's subject and file`, t => {
    const path = `supabase/templates/${name}.html`
    const { doc } = override(
      lab(t, template({ [name]: { subject: `App: ${name}`, contentPath: path } }), {
        [path]: '',
      }),
    )
    assert.deepEqual(mailVars(doc.services['supabase-auth'].environment), {
      [`GOTRUE_MAILER_TEMPLATES_${ending}`]: `http://supabase-templates:8088/email/${name}.html`,
      [`GOTRUE_MAILER_SUBJECTS_${ending}`]: `App: ${name}`,
    })
    const { environment, volumes } = doc.services['supabase-templates']
    assert.deepEqual(JSON.parse(environment.TEMPLATES), { [name]: `/templates/${path}` })
    assert.deepEqual(volumes, [
      {
        type: 'bind',
        source: `/repo/${path}`,
        target: `/templates/${path}`,
        read_only: true,
        bind: { create_host_path: false },
      },
    ])
  })

test('Auth waits for the files, which a hardened service of an image the lab has anyway hands out', t => {
  const world = lab(t, template(RECOVERY), FILES)
  const { doc } = override(world)
  const auth = doc.services['supabase-auth']
  assert.equal(auth.environment.GOTRUE_MAILER_SUBJECTS_RECOVERY, 'Reset for $$5')
  assert.equal(auth.depends_on['supabase-templates'].condition, 'service_healthy')
  assert.equal(auth.depends_on['supabase-roles'].condition, 'service_completed_successfully')
  const service = doc.services['supabase-templates']
  assert.equal(service.image, GATE_IMAGE)
  assert.ok(!Object.values(SUPABASE_IMAGES).includes(service.image))
  assert.deepEqual([service.cap_drop, service.cap_add], [['ALL'], ['DAC_OVERRIDE']])
  assert.deepEqual([service.read_only, service.ports], [true, undefined])
  const [report] = supabaseReports(world.read())
  assert.deepEqual(
    report.settings.filter(s => s.name.startsWith('auth.email.template')),
    [{ name: 'auth.email.template.recovery', value: RECOVERY.recovery, from: 'lab.json' }],
  )
})

test('a file changed since the last boot gives Auth a new container, so it reads the file again', t => {
  const world = lab(t, template(RECOVERY), FILES)
  const labels = () => {
    const { services } = override(world).doc
    return [services['supabase-auth'].labels, services['supabase-templates'].labels]
  }
  const before = labels()
  assert.deepEqual(labels(), before)
  writeFileSync(join(world.repo, HTML), 'another text')
  for (const [i, changed] of labels().entries()) assert.notDeepEqual(changed, before[i])
})

test('a restart runs the recorded templates, and refuses a lab file that names others', t => {
  const world = lab(t, template(RECOVERY), { ...FILES, 'mail/other.html': '' })
  const { text, supabase } = override(world)
  const where = { origin: ORIGIN, inRepo: path => `/repo/${path}` }
  assert.deepEqual(recordsSupabase(text, supabase, where), { kind: 'same' })
  const write = manifest =>
    writeFileSync(join(world.repo, '.kovo/lab.json'), JSON.stringify(manifest))
  for (const other of [
    template({ recovery: { ...RECOVERY.recovery, contentPath: 'mail/other.html' } }),
    template({ recovery: { ...RECOVERY.recovery, subject: 'Other' } }),
    block(),
  ]) {
    write(other)
    assert.equal(recordsSupabase(text, world.read(), where).kind, 'changed', JSON.stringify(other))
  }
})

test('a path is read from the folder that holds the supabase folder, as config.toml has it', t => {
  const path = 'apps/web/supabase/templates/recovery.html'
  const auth = {
    email: { template: { recovery: { contentPath: './supabase/templates/recovery.html' } } },
  }
  const world = lab(t, block({ dir: 'apps/web/supabase', auth }), { [path]: '' })
  const { environment } = override(world).doc.services['supabase-templates']
  assert.deepEqual(JSON.parse(environment.TEMPLATES), { recovery: `/templates/${path}` })
})

test('a subject alone keeps the standard text and starts no service for files', t => {
  const { doc } = override(lab(t, template({ invite: { subject: 'Join us' } })))
  assert.deepEqual(mailVars(doc.services['supabase-auth'].environment), {
    GOTRUE_MAILER_SUBJECTS_INVITE: 'Join us',
  })
  assert.equal(doc.services['supabase-templates'], undefined)
})

test('refuses a file outside the repo, a link that leads out, a missing file and other settings', t => {
  const away = mkdtempSync(join(tmpdir(), 'kovo-supabase-away-'))
  t.after(() => rmSync(away, { recursive: true, force: true }))
  writeFileSync(join(away, 'mail.html'), '')
  const linked = lab(t, template({ recovery: { contentPath: 'linked.html' } }))
  symlinkSync(join(away, 'mail.html'), join(linked.repo, 'linked.html'))
  assert.match(linked.read().reason, /recovery\.contentPath names linked\.html.* leads out of the/)

  for (const [more, why] of [
    [{ recovery: { contentPath: '../mail.html' } }, /leads out of the repo/],
    [{ recovery: { contentPath: 'none.html' } }, /Kovo looked for none\.html/],
    [{ recovery: { contentPath: 'supabase/templates' } }, /is not a file/],
    [{ recovery: { content_path: HTML } }, /has "content_path"; .* subject, contentPath/],
    [{ recovery: {} }, /needs `subject`, `contentPath` or both/],
    [{ recovery: { subject: '' } }, /subject must be/],
    [{ recovery: { subject: 'a\r\nBcc: b' } }, /subject must be/],
    [{ recovery: HTML }, /recovery must be an object/],
    [{ password_changed: { subject: 'x' } }, /"password_changed".*magic_link.*supabase\.unmapped/],
    [{ magicLink: { subject: 'x' } }, /"magicLink".*magic_link/],
    ['x', /auth\.email\.template must be an object/],
  ]) {
    const read = lab(t, template(more), FILES).read()
    assert.equal(read.kind, 'invalid', JSON.stringify(more))
    assert.match(read.reason, why)
  }
})

test('an app without the setting gets no such service and no such variable', t => {
  const { doc } = override(lab(t, block(), FILES))
  const auth = doc.services['supabase-auth']
  assert.deepEqual(mailVars(auth.environment), {})
  assert.deepEqual(
    [auth.labels, doc.services['supabase-templates'], auth.depends_on['supabase-templates']],
    [undefined, undefined, undefined],
  )
})

test('the service hands out the named files and nothing else', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-supabase-mails-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'reset.html')
  writeFileSync(file, 'Zurücksetzen: {{ .TokenHash }}')
  const run = async templates => {
    const port = await claimPort(t)
    const script = TEMPLATES_SCRIPT.replace('8088', String(port))
    const args = ['--input-type=module', '-e', script]
    const { child } = spawnDisposable(t, process.execPath, args, {
      env: { TEMPLATES: JSON.stringify(templates) },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    return { child, url: `http://127.0.0.1:${port}` }
  }
  const { child, url } = await run({ recovery: file })
  await new Promise(resolve => child.stdout.once('data', resolve))
  const mail = await fetch(`${url}/email/recovery.html`)
  assert.deepEqual([mail.status, await mail.text()], [200, 'Zurücksetzen: {{ .TokenHash }}'])
  for (const path of ['/', '/email/', '/email/invite.html', '/email/../reset.html', file])
    assert.equal((await fetch(url + path)).status, 404, path)

  const broken = await run({ recovery: join(dir, 'none.html') })
  let stderr = ''
  broken.child.stderr.on('data', d => (stderr += d))
  const code = await new Promise(resolve => broken.child.once('close', resolve))
  assert.equal(code, 1)
  assert.match(stderr, /^kovo error: the recovery mail template cannot be read: /m)
})
