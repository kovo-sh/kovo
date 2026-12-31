// The modules behind `packages/cli/src/lab-supabase.mjs`, each imported directly: the shared names, the scripts its one-shots
// run, the Kong and Auth settings, and what the user reads. Pure values and a fake log only: no Docker or network.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import test from 'node:test'

interface NamesModule {
  SERVICES: readonly { name: string; oneShot: boolean }[]
  SUPABASE_NAME: string
  VAR: Record<string, string>
  dbUrl(role: string, password: string): string
  ref(name: string): string
}
interface ScriptsModule {
  BOOTSTRAP_SCRIPT: string
  BUCKETS_SCRIPT: string
  ERROR_MARK: string
  MIGRATE_SCRIPT: string
  NO_STORAGE_TABLES: string
  OTHER_SCHEMA: string
  ROLES_SCRIPT: string
  SEED_SCRIPT: string
}
interface SettingsModule {
  authEnvironment(supabase: object, origin: string): Record<string, string>
  kongConfig(): { services: { name: string; url: string; plugins: object[] }[] }
}
interface Diagnosis {
  kind: string
  service?: string
  fixBy?: string
  hint?: string
  fixes?: { command: string }[]
}
interface ReportsModule {
  diagnoseSupabaseStart(
    ctx: object,
    states: object[],
    logTail: (service: string) => Promise<string[]>,
    facts: () => { skipped: object[]; realtime: string[] },
  ): Promise<Diagnosis>
  supabaseReports(supabase: object): { vendor: string; url: string; note: string }[]
}

const names = (await import('../packages/cli/src/lab-supabase-names.mjs' as string)) as NamesModule
const scripts = (await import(
  '../packages/cli/src/lab-supabase-scripts.mjs' as string
)) as ScriptsModule
const settings = (await import(
  '../packages/cli/src/lab-supabase-settings.mjs' as string
)) as SettingsModule
const reports = (await import(
  '../packages/cli/src/lab-supabase-reports.mjs' as string
)) as ReportsModule
const entry = (await import('../packages/cli/src/lab-supabase.mjs' as string)) as Pick<
  NamesModule,
  'SUPABASE_NAME'
> &
  Pick<ScriptsModule, 'BOOTSTRAP_SCRIPT' | 'BUCKETS_SCRIPT'> &
  Pick<SettingsModule, 'kongConfig'> &
  ReportsModule

const INSTALL = { platform: 'linux', env: {}, installSource: () => ({ kind: 'package' }) }
const failed = (service: string, log: string[]): Promise<Diagnosis> =>
  reports.diagnoseSupabaseStart(
    INSTALL,
    [{ service, state: 'exited', exitCode: 1 }],
    async () => log,
    () => ({ skipped: [], realtime: [] }),
  )

test('lab-supabase.mjs re-exports the moved public members themselves', () => {
  assert.equal(entry.SUPABASE_NAME, names.SUPABASE_NAME)
  assert.equal(entry.BOOTSTRAP_SCRIPT, scripts.BOOTSTRAP_SCRIPT)
  assert.equal(entry.BUCKETS_SCRIPT, scripts.BUCKETS_SCRIPT)
  assert.equal(entry.kongConfig, settings.kongConfig)
  assert.equal(entry.diagnoseSupabaseStart, reports.diagnoseSupabaseStart)
  assert.equal(entry.supabaseReports, reports.supabaseReports)
})

test('the names: services in start order, and secrets named only as compose variables', () => {
  assert.deepEqual(
    names.SERVICES.filter(s => s.oneShot).map(s => s.name),
    [
      'supabase-roles',
      'supabase-migrate',
      'supabase-bootstrap',
      'supabase-seed',
      'supabase-buckets',
    ],
  )
  assert.equal(names.SERVICES[0]?.name, 'supabase-db')
  assert.equal(names.SERVICES.at(-1)?.name, 'supabase-kong')
  assert.equal(names.ref(names.VAR.dbPassword ?? ''), '${KOVO_SUPABASE_DB_PASSWORD}')
  assert.equal(names.dbUrl('anon', 'pw'), 'postgres://anon:pw@supabase-db:5432/postgres')
})

test('the scripts parse', () => {
  for (const script of [scripts.ROLES_SCRIPT, scripts.MIGRATE_SCRIPT, scripts.SEED_SCRIPT]) {
    const { status, stderr } = spawnSync('sh', ['-n', '-c', script], { encoding: 'utf8' })
    assert.equal(status, 0, stderr)
  }
  for (const input of [scripts.BOOTSTRAP_SCRIPT, scripts.BUCKETS_SCRIPT]) {
    const args = ['--input-type=module', '--check', '-']
    const { status, stderr } = spawnSync(process.execPath, args, { encoding: 'utf8', input })
    assert.equal(status, 0, stderr)
  }
})

test('Kong routes S3 as sent, and Auth gets the settings of the lab', () => {
  const { services } = settings.kongConfig()
  const s3 = services.find(s => s.name === 'storage-v1-s3')
  assert.deepEqual(s3?.plugins, [{ name: 'cors' }])
  assert.equal(s3?.url, 'http://supabase-storage:5000/s3')
  const env = settings.authEnvironment(
    {
      url: 'http://app-a-supabase:8000',
      env: { auth: { GOTRUE_DISABLE_SIGNUP: 'false' } },
      signing: 'key_pair',
      redirectPaths: ['/auth/callback'],
      adminEmail: 'admin@app-a.test',
      external: [{ kind: 'github_fake', clientId: 'id$1', clientSecret: 'made-up' }],
      hooks: [{ env: 'GOTRUE_HOOK_SEND_EMAIL', uri: 'http://app-a-web:3000/hook' }],
      templates: [],
    },
    'http://app-a-web:3000',
  )
  assert.equal(env.GOTRUE_JWT_SECRET, '${KOVO_SUPABASE_JWT_SECRET}')
  assert.equal(
    env.GOTRUE_URI_ALLOW_LIST,
    'http://app-a-web:3000/auth/callback,http://app-a-web:3000/**',
  )
  assert.equal(env.GOTRUE_EXTERNAL_GITHUB_CLIENT_ID, 'id$$1')
  assert.equal(env.GOTRUE_HOOK_SEND_EMAIL_ENABLED, 'true')
  assert.equal(env.GOTRUE_DISABLE_SIGNUP, 'false')
})

test('a failed start is read from the error lines the scripts print', async () => {
  const said = (what: string): string[] => [`${scripts.ERROR_MARK}${what}`]
  const storage = await failed('supabase-migrate', said(scripts.NO_STORAGE_TABLES))
  assert.equal(storage.fixBy, 'kovo')
  assert.deepEqual(storage.fixes, [])
  const schema = await failed('supabase-migrate', said(scripts.OTHER_SCHEMA))
  assert.equal(schema.fixes?.[0]?.command, 'kovo lab down --json')
  const seed = await failed('supabase-seed', said('the seed failed'))
  assert.equal(seed.fixBy, 'compose_file')
  assert.match(seed.hint ?? '', /could not run the app's seed files: the seed failed\./)
  assert.equal((await failed('web', [])).kind, 'none')
})

test('the ready line says where the stack is, and a lab without one has none', () => {
  assert.deepEqual(reports.supabaseReports({ kind: 'off' }), [])
  const url = 'http://app-a-supabase:8000'
  const on = { kind: 'on', url, postgres: 17, untested: ['Realtime'], notes: [], settings: [] }
  const [line] = reports.supabaseReports(on)
  assert.equal(line?.vendor, names.SUPABASE_NAME)
  assert.equal(line?.url, url)
  assert.match(
    line?.note ?? '',
    /Postgres 17.*untested: Realtime\. `kovo guide supabase` lists what no lab has of Supabase$/,
  )
})
