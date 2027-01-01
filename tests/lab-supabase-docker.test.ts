/**
 * The lab's Supabase stack on a real engine (`packages/cli/src/lab-supabase.mjs`), without the Kovo server: Kovo's own
 * services beside a small app, on the sealed lab network behind the real egress gate.
 *
 * - every forged credential is refused and the lab's own keys and accounts work (`lab-supabase-checks.mjs`);
 * - clean twin: under `using (auth.uid() = owner)`, account A reads none of B's rows; vulnerable twin: under
 *   `using (true)`, A reads B's row; the same for files in Storage. So the stack neither invents a cross-account finding
 *   nor hides one;
 * - a second boot applies nothing twice, keeps the accounts signed in, and applies a migration added since;
 * - a schema file of the repo makes the database instead of the migrations folder, once, and a failing statement is named by
 *   file and line; Auth sends the app's own mail template;
 * - Supabase Auth signs a user in with GitHub through Kovo's GitHub fake, on GitHub's real host names;
 * - the gateway refuses what a hosted project refuses: the list of tables without a secret key, and a secret key from a browser;
 *   a new address signs in only after its mail is opened, unless the lab file turns that off;
 * - Auth signs with the lab's key pair: the official `@supabase/supabase-js` checks a token by itself, a signed-out user's token
 *   too until it expires; a lab that signed with the shared secret keeps its data and its signed-in user;
 * - with no account in the lab file, Kovo's own check account works, and nothing in the app's tables or in Auth's shows it after;
 * - where the app's hook refuses that one, a listed account that the hook lets in proves the lab.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails when there is no engine. It pulls the pinned images, and one pinned npm package.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { idleSandbox } from './helpers/idle-sandbox.ts'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const cli = (file: string) => import(pathToFileURL(join(SRC, file)).href)
const stack: any = await cli('lab-supabase.mjs')
const config: any = await cli('lab-supabase-config.mjs')
const checks: any = await cli('lab-supabase-checks.mjs')
const egress: any = await cli('lab-egress.mjs')
const vendors: any = await cli('lab-vendors.mjs')
const emulate: any = await cli('lab-emulate.mjs')
const ca: any = await cli('lab-ca.mjs')
const repoConfig: any = await cli('lab-repo-config.mjs')
const { LAB_UP_ARGS, labDown }: any = await cli('lab-boot.mjs')

const REQUIRE_DOCKER = process.env['KOVO_REQUIRE_DOCKER_TESTS'] === '1'
type Res = { code: number; stdout: string; stderr: string }

const execFileAsync = promisify(execFile)
/** One docker command run to its end, whatever its exit code. */
async function run(args: string[], options: { input?: Buffer } = {}): Promise<Res> {
  const running = execFileAsync('docker', args, { maxBuffer: Infinity })
  running.child.stdin?.end(options.input)
  return running.then(
    ({ stdout, stderr }) => ({ code: 0, stdout, stderr }),
    error => ({ code: Number(error.code) || 1, stdout: error.stdout, stderr: error.stderr }),
  )
}

const ADA = {
  email: 'ada@app-a.test',
  password: 'lab-ada',
  id: '11111111-1111-4111-8111-111111111111',
}
const BOB = {
  email: 'bob@app-a.test',
  password: 'lab-bob',
  id: '22222222-2222-4222-8222-222222222222',
}
const MIGRATIONS = {
  '001_notes.sql': `
    create table public.notes (id bigint generated always as identity primary key, owner uuid references auth.users(id), body text);
    alter table public.notes enable row level security;
    create policy own_rows on public.notes for select using (auth.uid() = owner);
    create table public.open_notes (id bigint generated always as identity primary key, owner uuid references auth.users(id), body text);
    alter table public.open_notes enable row level security;
    create policy every_row on public.open_notes for select using (true);`,
  // The app's own Auth hook, which adds a claim to every token.
  '0011_hook.sql': `
    create function public.add_plan(event jsonb) returns jsonb language sql stable as
      $$ select jsonb_set(event, '{claims,plan}', '"pro"') $$;
    grant execute on function public.add_plan to supabase_auth_admin;`,
  // The same twins for files, and a bucket the config also names.
  '0012_files.sql': `
    create policy own_files on storage.objects for select using (bucket_id = 'private' and owner_id = auth.uid()::text);
    create policy add_own_files on storage.objects for insert to authenticated
      with check (bucket_id in ('private', 'open') and owner_id = auth.uid()::text);
    create policy signed_in_buckets on storage.buckets for select to authenticated using (true);
    create policy every_open_file on storage.objects for select using (bucket_id = 'open');
    insert into storage.buckets (id, name) values ('open', 'open');`,
  // Postgres refuses this one in a transaction.
  '002_index.sql': 'create index concurrently notes_owner on public.notes (owner);',
}
const SEED = `
  insert into public.notes (owner, body) values ('${ADA.id}', 'ada costs $5'), ('${BOB.id}', 'bob');`
/** A lab-only seed, in the repo's `.kovo` folder. */
const LAB_SEED = `insert into public.open_notes (owner, body) values ('${BOB.id}', 'bob, open');`

type LabFiles = { manifest: object; files: Record<string, string>; services: object }

/**
 * A repo with that `.kovo/lab.json` and a small `web` app, and what a boot does with it. The lab is removed after the test.
 * `describe` gets the gateway's origin.
 */
async function supabaseLab(t: TestContext, describe: (gateway: string) => LabFiles) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-supabase-'))
  const home = join(repo, 'home')
  const tag = randomBytes(4).toString('hex')
  const project = `kovo-lab-supabase-${tag}`
  const alias = `supabase-${tag}-supabase`
  const { manifest, files, services } = describe(config.supabaseOrigin(alias))
  const write = (path: string, text: string) => {
    mkdirSync(join(repo, path, '..'), { recursive: true })
    writeFileSync(join(repo, path), text)
  }
  for (const [path, text] of Object.entries(files)) write(path, text)
  write('.kovo/lab.json', JSON.stringify(manifest))
  const app = `node:http').createServer((q,s)=>s.end('ok')).listen(3000)`
  const web = {
    image: egress.GATE_IMAGE,
    user: 'node',
    cap_drop: ['ALL'],
    networks: ['default'],
    command: ['node', '-e', `process.getBuiltinModule('${app}`],
  }
  write('.kovo/lab.compose.yml', JSON.stringify({ services: { web, ...services } }))

  const composeFiles = ['-p', project, '-f', join(repo, '.kovo', 'lab.compose.yml')]
  const lab = (args: string[], input?: string) =>
    run(
      ['compose', ...composeFiles, '--env-file', join(repo, '.kovo', '.env'), ...args],
      input === undefined ? {} : { input: Buffer.from(input) },
    )
  const engine = {
    // No such compose project: this test has no Kovo server.
    kovoProject: `kovo-none-${tag}`,
    sandbox: idleSandbox(home),
    docker: run,
    compose: (args: string[], options?: { input?: Buffer }) => run(['compose', ...args], options),
  }
  const slot = `10.213.${randomBytes(1)[0]}`
  const net = {
    subnet: `${slot}.0/24`,
    gateway: `${slot}.1`,
    gate: `${slot}.2`,
    ipRange: `${slot}.128/25`,
  }
  t.after(async () => {
    const down = await labDown(engine, home, project, 'remove')
    // What `compose build` made for the GitHub test; there is none in the others.
    await run(['image', 'rm', '--force', `${project}-emulate`])
    rmSync(repo, { recursive: true, force: true })
    assert.equal(down.kind, 'down', JSON.stringify(down))
  })
  /** What a boot does with the block: read, mint, merge, build, and start on the sealed network, whether or not that works. */
  const start = async () => {
    const supabase = config.readLabSupabase(repo, { kind: 'off' }, [alias])
    assert.equal(supabase.kind, 'on', JSON.stringify(supabase))
    stack.mintLabSupabase(repo, supabase, Date.now())
    const settled = await vendors.settleLabVendors(repo)
    assert.equal(settled.kind, 'settled', JSON.stringify(settled))
    emulate.prepareEmulateBuild(repo)
    const git = async () => assert.fail('a plain folder needs no git')
    const prepared = await repoConfig.prepareLabRepo(repo, git)
    assert.equal(prepared.kind, 'prepared', JSON.stringify(prepared.hint))
    const normalized = await lab(['config', '--format', 'json'])
    assert.equal(normalized.code, 0, normalized.stderr)
    const model = JSON.parse(normalized.stdout)
    const own = { origin: 'http://web:3000', inRepo: (path: string) => join(repo, path) }
    const full = stack.withLabSupabase('{"services":{}}', model, supabase, own)
    const sidecars = settled.vendors.map((v: any) => ({
      service: v.vendor,
      composeService: 'emulate',
    }))
    const routes = await vendors.fakeVendorRoutes(repo, settled.vendors, sidecars)
    const transparent = ca.planTransparentMode(home, project, routes, Date.now())
    const override = egress.egressOverride(
      full.aliases,
      full.model,
      [],
      { default: net },
      transparent,
    )
    const pulled = await stack.pullSupabaseImages(engine, supabase, () => {})
    assert.equal(pulled.kind, 'pulled', JSON.stringify(pulled))
    const built = await lab(['build'])
    assert.equal(built.code, 0, built.stderr)
    const up = await lab(['-f', '-', ...LAB_UP_ARGS], override)
    const logs = await lab(['-f', '-', 'logs', '--no-color', '--tail', '60'], override)
    return { supabase, up, logs: logs.stdout }
  }
  /** The stack as the last boot read it: a test may change the lab file between two. */
  let latest: any
  const boot = async () => {
    const { supabase, up, logs } = await start()
    assert.equal(up.code, 0, `${up.stderr}\n${logs}`)
    latest = supabase
    return { supabase, logs }
  }
  const { supabase } = await boot()
  const seen = await lab(['ps', '-q', 'web'])
  const kovoId = seen.stdout.trim()
  const probe = stack.supabaseProbe(repo, supabase)
  const prove = () =>
    checks.probeLabSupabase({ now: Date.now, sleep: delay }, engine, {
      kovoId,
      project,
      deadline: Date.now() + 30_000,
      ...stack.supabaseProbe(repo, latest),
    })
  /**
   * One request from the app's container, to the gateway unless `path` is a whole URL. Follows no redirect. `openssl`:
   * trusting only what OpenSSL finds by itself (as Python and Ruby do), not Node's own CA variable.
   */
  const ask = async (path: string, init: object = {}, trust: 'node' | 'openssl' = 'node') => {
    const script =
      "let raw='';process.stdin.on('data',d=>raw+=d).on('end',async()=>{const{url,init}=JSON.parse(raw);" +
      "const r=await fetch(url,{redirect:'manual',...init});" +
      'console.log(JSON.stringify({status:r.status,headers:[...r.headers],body:await r.text()}))})'
    const url = new URL(path, supabase.url).href
    const input = Buffer.from(JSON.stringify({ url, init }))
    const own = trust === 'openssl' ? ['--env', 'NODE_EXTRA_CA_CERTS='] : []
    const flags = trust === 'openssl' ? ['--use-openssl-ca'] : []
    const res = await run(['exec', '-i', ...own, kovoId, 'node', ...flags, '-e', script], { input })
    assert.equal(res.code, 0, res.stderr)
    return JSON.parse(res.stdout) as { status: number; headers: [string, string][]; body: string }
  }
  /** The status of a request to the gateway whose path goes out as written: `fetch` would tidy up `/./` and `/../` first. */
  const askAsWritten = async (method: string, path: string, headers: object) => {
    const script =
      "let raw='';process.stdin.on('data',d=>raw+=d).on('end',()=>{const{url,...q}=JSON.parse(raw);" +
      "process.getBuiltinModule('http').request(url,q,r=>{console.log(r.statusCode);r.resume()}).end()})"
    const input = Buffer.from(JSON.stringify({ url: supabase.url, method, path, headers }))
    const res = await run(['exec', '-i', kovoId, 'node', '-e', script], { input })
    assert.equal(res.code, 0, res.stderr)
    return Number(res.stdout)
  }
  /** The output of these statements, run as the database's superuser. */
  const sql = async (statements: string) => {
    const labels = { project, service: 'supabase-db' }
    const filters = Object.entries(labels).map(([k, v]) => `label=com.docker.compose.${k}=${v}`)
    const db = (await run(['ps', '-q', ...filters.flatMap(f => ['--filter', f])])).stdout.trim()
    const psql = [
      'psql',
      '-X',
      '-q',
      '-At',
      '-v',
      'ON_ERROR_STOP=1',
      '-h',
      '127.0.0.1',
      '-U',
      'supabase_admin',
      'postgres',
    ]
    const res = await run(['exec', '-i', db, ...psql], { input: Buffer.from(statements) })
    assert.equal(res.code, 0, res.stderr)
    return res.stdout
  }
  /** The output of a CommonJS program run in the app's container. It travels on stdin. */
  const inApp = async (program: string) => {
    const res = await run(['exec', '-i', kovoId, 'node', '-'], { input: Buffer.from(program) })
    assert.equal(res.code, 0, res.stderr)
    return res.stdout
  }
  const { publicHeaders } = stack.supabaseGateway(repo, supabase)
  const down = () => labDown(engine, home, project, 'remove')
  const secret = (name: string): string =>
    repoConfig.readLabSecrets(repo).find((s: any) => s.name === name).value
  return {
    write,
    boot,
    start,
    down,
    supabase,
    keys: probe.keys,
    probe,
    inApp,
    secret,
    publicHeaders,
    prove,
    ask,
    askAsWritten,
    sql,
  }
}

for (const postgres of [17, 15])
  test(
    `Postgres ${postgres}: refuses every forged credential, and row security decides who reads what`,
    {
      skip: REQUIRE_DOCKER ? false : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run',
    },
    async t => {
      const accounts = [{ ...ADA, appMetadata: { role: 'admin' } }, BOB]
      const hooks = { customAccessToken: 'pg-functions://postgres/public/add_plan' }
      const storage = {
        fileSizeLimit: '2KiB',
        buckets: { private: { fileSizeLimit: '1KiB' }, open: { allowedMimeTypes: ['text/plain'] } },
      }
      const auth = { redirectPaths: ['/auth/callback'], hooks }
      const seed = ['seed.sql', '../.kovo/seed.sql']
      const block = { postgres, auth, storage, accounts, seed }
      const migrations = Object.entries(MIGRATIONS).map(([name, sql]) => [
        `supabase/migrations/${name}`,
        sql,
      ])
      const files = {
        ...Object.fromEntries(migrations),
        'supabase/seed.sql': SEED,
        '.kovo/seed.sql': LAB_SEED,
      }
      const manifest = { supabase: block }
      const { write, boot, keys, publicHeaders, prove, ask } = await supabaseLab(t, () => ({
        manifest,
        files,
        services: {},
      }))
      const proof = await prove()
      assert.equal(proof.kind, 'proven', JSON.stringify(proof, null, 2))
      assert.deepEqual(
        proof.checks.filter((c: any) => c.result !== 'refused'),
        [],
      )

      const signIn = async ({ email, password }: typeof ADA) => {
        const res = await ask('/auth/v1/token?grant_type=password', {
          method: 'POST',
          headers: { apikey: keys.anonKey, 'content-type': 'application/json' },
          body: JSON.stringify({ email, password }),
        })
        assert.equal(res.status, 200, res.body)
        return JSON.parse(res.body)
      }
      const ada = await signIn(ADA)
      assert.equal(ada.user.id, ADA.id)
      assert.equal(ada.user.app_metadata.role, 'admin')
      const claims = JSON.parse(Buffer.from(ada.access_token.split('.')[1], 'base64url').toString())
      assert.equal(claims.plan, 'pro', "the app's own hook ran")
      // As `supabase-js` signs a visitor in: the public key is the bearer too. Kovo's sign-in browser lets out these lines.
      for (const bearer of publicHeaders.filter((h: any) => h.name === 'authorization')) {
        const apikey = bearer.value.slice('Bearer '.length)
        assert.ok(publicHeaders.some((h: any) => h.name === 'apikey' && h.value === apikey))
        const res = await ask('/auth/v1/token?grant_type=password', {
          method: 'POST',
          headers: { apikey, authorization: bearer.value, 'content-type': 'application/json' },
          body: JSON.stringify({ ...ADA, id: undefined, gotrue_meta_security: {} }),
        })
        assert.equal(res.status, 200, res.body)
        assert.equal(JSON.parse(res.body).user.id, ADA.id)
      }
      const read = async (table: string, token: string) => {
        const res = await ask(`/rest/v1/${table}?select=owner,body&order=id`, {
          headers: { apikey: keys.anonKey, authorization: `Bearer ${token}` },
        })
        assert.equal(res.status, 200, res.body)
        return JSON.parse(res.body)
      }
      assert.deepEqual(await read('notes', ada.access_token), [
        { owner: ADA.id, body: 'ada costs $5' },
      ])
      assert.deepEqual(await read('open_notes', ada.access_token), [
        { owner: BOB.id, body: 'bob, open' },
      ])

      // The checks read these codes as refusals, so a request that passes must not get one: Storage answers it otherwise.
      const link = (secret: string) => {
        const exp = Math.floor(Date.now() / 1000) + 600
        const token = checks.signJwt(secret, { url: 'private/none.txt', scope: 'download', exp })
        return ask(`/storage/v1/object/sign/private/none.txt?token=${token}`)
      }
      const demo = checks.demoJwt('service_role')
      const storageCode = async (asked: ReturnType<typeof ask>) => {
        const res = await asked
        const { statusCode, code } = JSON.parse(res.body)
        return [res.status, statusCode, code]
      }
      const newBucket = (token: string, name: string) =>
        ask('/storage/v1/bucket', {
          method: 'POST',
          headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
          body: JSON.stringify({ name }),
        })
      const refused = [400, '403', 'AccessDenied']
      assert.deepEqual(await storageCode(newBucket(keys.anonKey, 'by-anon')), refused)
      assert.deepEqual(await storageCode(newBucket(demo, 'by-demo-key')), refused)
      assert.deepEqual(await storageCode(link(checks.PUBLIC_CLI_DEFAULTS.jwtSecret)), [
        400,
        '400',
        'InvalidJWT',
      ])
      assert.deepEqual(await storageCode(link(keys.jwtSecret)), [400, '404', 'NoSuchKey'])

      const upload = (token: string, path: string, body: string) =>
        ask(`/storage/v1/object/${path}`, {
          method: 'POST',
          headers: {
            apikey: keys.anonKey,
            authorization: `Bearer ${token}`,
            'content-type': 'text/plain',
          },
          body,
        })
      const download = (token: string, path: string) =>
        ask(`/storage/v1/object/authenticated/${path}`, {
          headers: { apikey: keys.anonKey, authorization: `Bearer ${token}` },
        })
      const bob = await signIn(BOB)
      for (const path of ['private/bob.txt', 'open/bob.txt']) {
        const res = await upload(bob.access_token, path, 'from bob')
        assert.equal(res.status, 200, res.body)
        assert.equal((await download(bob.access_token, path)).body, 'from bob')
      }
      const hidden = await download(ada.access_token, 'private/bob.txt')
      assert.deepEqual([hidden.status, JSON.parse(hidden.body).code], [400, 'NoSuchKey'])
      assert.equal((await download(ada.access_token, 'open/bob.txt')).body, 'from bob')
      const large = await upload(ada.access_token, 'private/large.txt', 'x'.repeat(1025))
      assert.equal(JSON.parse(large.body).code, 'EntityTooLarge', "the bucket's own limit holds")
      const buckets = async () => {
        const res = await ask('/storage/v1/bucket', { headers: { apikey: keys.serviceRoleKey } })
        assert.equal(res.status, 200, res.body)
        return JSON.parse(res.body)
          .map((b: any) => [b.id, b.public, b.file_size_limit, b.allowed_mime_types])
          .sort()
      }
      const wanted = [
        ['open', false, 2048, ['text/plain']],
        ['private', false, 1024, null],
      ]
      assert.deepEqual(await buckets(), wanted)

      // The routes left out answer as nothing, and no answer names the gateway.
      for (const path of ['/pg/tables', '/rest-admin/v1/ready', '/functions/v1/x', '/mcp', '/']) {
        const res = await ask(path)
        assert.equal(res.status, 404, `${path}: ${res.body}`)
        assert.deepEqual(
          res.headers.filter(([k, v]) => /kong/i.test(`${k}${v}`)),
          [],
        )
      }

      write('supabase/migrations/003_more.sql', 'create table public.more (id int primary key);')
      const again = await boot()
      assert.match(again.logs, /kovo: applied 003_more\.sql/)
      assert.match(again.logs, /already seeded/)
      const still = await ask('/auth/v1/user', {
        headers: { apikey: keys.anonKey, authorization: `Bearer ${ada.access_token}` },
      })
      assert.equal(still.status, 200, 'a reboot signs nobody out')
      assert.equal((await read('notes', ada.access_token)).length, 1, 'and seeds nothing twice')
      assert.deepEqual(await buckets(), wanted)
      assert.equal((await download(bob.access_token, 'private/bob.txt')).body, 'from bob')
      assert.equal((await prove()).kind, 'proven')

      // The app's administrator gives the first account another address and password: the check does not need it.
      const admin = (method: string, body?: object) =>
        ask(`/auth/v1/admin/users/${ADA.id}`, {
          method,
          headers: {
            apikey: keys.serviceRoleKey,
            authorization: `Bearer ${keys.serviceRoleKey}`,
            'content-type': 'application/json',
          },
          ...(body && { body: JSON.stringify(body) }),
        })
      const moved = { email: 'moved@app-a.test', password: 'changed-by-the-app' }
      assert.equal((await admin('PUT', { ...moved, email_confirm: true })).status, 200)
      const alone = await prove()
      assert.equal(alone.kind, 'proven', JSON.stringify(alone, null, 2))
      assert.equal(JSON.parse((await admin('GET')).body).email, moved.email)
    },
  )

/** An app that hears of every change of its accounts: it keeps profiles, a log and a count. */
const LISTENING = `
  create table public.profiles (id uuid primary key references auth.users(id) on delete cascade, email text);
  create table public.heard (id bigint generated always as identity primary key, what text, email text);
  create table public.totals (accounts int not null);
  insert into public.totals values (0);
  create function public.on_account() returns trigger language plpgsql security definer set search_path = '' as $$ begin
    insert into public.heard (what, email) values (tg_op, coalesce(new.email, old.email));
    if tg_op = 'DELETE' then return old; end if;
    insert into public.profiles values (new.id, new.email) on conflict (id) do update set email = excluded.email;
    if tg_op = 'INSERT' then update public.totals set accounts = accounts + 1; end if;
    return new; end $$;
  create trigger on_account after insert or update or delete on auth.users for each row execute function public.on_account();`
/** The app's own seed makes its account, as many do. */
const OWN_SEED = `
  insert into auth.users (instance_id, id, aud, role, email, encrypted_password, email_confirmed_at, raw_app_meta_data,
    raw_user_meta_data, created_at, updated_at, confirmation_token, recovery_token, email_change_token_new, email_change)
  values ('00000000-0000-0000-0000-000000000000', '${ADA.id}', 'authenticated', 'authenticated', '${ADA.email}',
    extensions.crypt('${ADA.password}', extensions.gen_salt('bf')), now(), '{"provider":"email","providers":["email"]}', '{}',
    now(), now(), '', '', '', '');`

for (const postgres of [17, 15])
  test(
    `Postgres ${postgres}: with no account in the lab file, Kovo checks with its own, and nothing shows it afterwards`,
    {
      skip: REQUIRE_DOCKER ? false : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run',
    },
    async t => {
      const { sql, prove } = await supabaseLab(t, () => ({
        manifest: { supabase: { postgres, accounts: [] } },
        files: { 'supabase/migrations/001_app.sql': LISTENING, 'supabase/seed.sql': OWN_SEED },
        services: {},
      }))
      /** Every row of the app's tables and of Auth's, as text, and the triggers and functions there are. */
      const everything = () =>
        sql(`select format('select %L, t::text from %I.%I t;', c.oid::regclass, n.nspname, c.relname)
            from pg_class c join pg_namespace n on n.oid = c.relnamespace
            where c.relkind in ('r', 'p') and n.nspname in ('public', 'auth', 'supabase_migrations') order by 1 \\gexec
          select tgrelid::regclass, tgname from pg_trigger where not tgisinternal order by 1, 2;
          select oid::regprocedure from pg_proc where pronamespace::regnamespace::text in ('public', 'auth', 'supabase_migrations') order by 1;`)
      const before = await everything()
      assert.match(before, /ada@app-a\.test/)
      for (let time = 0; time < 2; time++) {
        const proof = await prove()
        assert.equal(proof.kind, 'proven', JSON.stringify(proof, null, 2))
        const tried = proof.checks.map((c: any) => c.tried).join('\n')
        assert.match(tried, /the account Kovo made for this check with a wrong password/)
        assert.equal(await everything(), before)
      }

      // An app that would hear of the sign-in all the same: Kovo leaves no trace, and asks for an account.
      await sql(
        `create trigger each_session after insert on auth.sessions for each row execute function public.on_account();`,
      )
      const seen = await prove()
      assert.equal(seen.kind, 'failed')
      assert.equal(seen.fixBy, 'compose_file')
      assert.match(seen.hint, /the trigger each_session on auth\.sessions/)
      await sql('drop trigger each_session on auth.sessions;')
      assert.equal(await everything(), before)
    },
  )

/** An app whose hook lets in only who has a row in `members`. `otherwise`: what it returns for anybody else. */
const membersOnly = (otherwise: string) => `
  create table public.members (user_id uuid primary key references auth.users(id));
  grant select on public.members to supabase_auth_admin;
  create function public.add_tenant(event jsonb) returns jsonb language sql stable as $$
    select case when exists (select from public.members where user_id = (event->>'user_id')::uuid) then event
      else ${otherwise} end $$;
  grant execute on function public.add_tenant to supabase_auth_admin;`

for (const [what, otherwise] of [
  ['returns an error', `'{"error":{"http_code":403,"message":"no member"}}'::jsonb`],
  ['returns null claims', `'{"claims":null}'::jsonb`],
] as const)
  test(
    `where the app's hook ${what} for an account without a member row, a listed one that has it proves the lab`,
    {
      skip: REQUIRE_DOCKER ? false : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run',
    },
    async t => {
      const hooks = { customAccessToken: 'pg-functions://postgres/public/add_tenant' }
      const { sql, prove } = await supabaseLab(t, () => ({
        manifest: { supabase: { accounts: [BOB, ADA], auth: { hooks } } },
        files: {
          'supabase/migrations/001_app.sql': membersOnly(otherwise),
          'supabase/seed.sql': `insert into public.members values ('${ADA.id}');`,
        },
        services: {},
      }))
      const began = Date.now()
      const proof = await prove()
      t.diagnostic(`the checks, with three sign-ins: ${Date.now() - began} ms`)
      assert.equal(proof.kind, 'proven', JSON.stringify(proof, null, 2))
      assert.ok(proof.checks.some((c: any) => c.tried.includes(`${ADA.email} with a wrong`)))
      const left = await sql(`select email from auth.users order by 1;`)
      assert.deepEqual(left.trim().split('\n'), [ADA.email, BOB.email])

      await sql('delete from public.members;')
      const none = await prove()
      assert.equal(none.kind, 'failed')
      assert.equal(none.fixBy, 'compose_file')
      assert.match(none.hint, /The account Kovo made for this check signing in: .* The seeded/)
      assert.match(none.hint, /add_tenant\) runs at every sign-in and is one possible reason/)
      t.diagnostic(none.hint)
    },
  )

/** The official client, as one file that needs no other package: `dist/umd/supabase.js` of its npm package, checked by hash. */
const SUPABASE_JS = {
  url: 'https://registry.npmjs.org/@supabase/supabase-js/-/supabase-js-2.120.0.tgz',
  sha512:
    'OYTEJXaNElU3rx1lyIIsaA2kiGGN0yKDCWRhoYfL528hHyHAjiHaQw8Hulte+xRTaUkYLOCs2USyaGiL9xgRlA==',
}
async function supabaseJs(t: TestContext): Promise<string> {
  const res = await fetch(SUPABASE_JS.url)
  assert.equal(res.status, 200)
  const bytes = Buffer.from(await res.arrayBuffer())
  assert.equal(createHash('sha512').update(bytes).digest('base64'), SUPABASE_JS.sha512)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-supabase-js-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = 'package/dist/umd/supabase.js'
  writeFileSync(join(dir, 'client.tgz'), bytes)
  await execFileAsync('tar', ['-xzf', join(dir, 'client.tgz'), '-C', dir, file])
  return readFileSync(join(dir, file), 'utf8')
}

const decoded = (part: string | undefined) =>
  JSON.parse(Buffer.from(part ?? '', 'base64url').toString())

test(
  'Auth signs with a key pair: the official client checks a token by itself, and an older lab moves over with its users',
  { skip: REQUIRE_DOCKER ? false : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run' },
  async t => {
    const library = await supabaseJs(t)
    const manifest = (auth: object) => ({ supabase: { accounts: [ADA, BOB], auth } })
    // What a Kovo from before the key pair gave every lab.
    const older = manifest({ legacyJwtSecret: true })
    const { write, boot, probe, secret, prove, ask, sql, inApp } = await supabaseLab(t, () => ({
      manifest: older,
      files: {
        'supabase/migrations/001_notes.sql': MIGRATIONS['001_notes.sql'],
        'supabase/seed.sql': SEED,
      },
      services: {},
    }))
    const { anonKey, jwtSecret } = probe.keys
    /** Runs `body` in the app's container, with the official client as `supabase` and the paths it asks for in `asked`. */
    const official = async (body: string) => {
      const options =
        'auth:{persistSession:false,autoRefreshToken:false},global:{fetch:(url,init)=>{asked.push(new URL(url).pathname);return fetch(url,init)}}'
      const { url } = probe
      const res = await inApp(
        `${library}\n;(async()=>{const asked=[];` +
          `const client=()=>supabase.createClient(${JSON.stringify(url)},${JSON.stringify(anonKey)},{${options}});` +
          `const out=await(async()=>{${body}})();console.log(JSON.stringify(out))})()`,
      )
      return JSON.parse(res)
    }
    const signIn = ({ email, password }: typeof ADA) =>
      `const c=client();const signed=await c.auth.signInWithPassword(${JSON.stringify({ email, password })});` +
      'if(signed.error)throw signed.error;const{access_token,refresh_token}=signed.data.session;'
    const published = async () => {
      const res = await ask('/auth/v1/.well-known/jwks.json')
      assert.equal(res.status, 200, res.body)
      return res.body
    }
    const proven = async () => {
      const proof = await prove()
      assert.equal(proof.kind, 'proven', JSON.stringify(proof, null, 2))
      assert.ok(proof.checks.every((c: any) => c.result === 'refused'))
      return proof.checks.map((c: any) => `${c.service}: ${c.tried}`)
    }
    const call = (path: string, token: string) =>
      ask(path, { headers: { apikey: anonKey, authorization: `Bearer ${token}` } })
    const ownNotes = async (token: string) => {
      const res = await call('/rest/v1/notes?select=body', token)
      assert.equal(res.status, 200, res.body)
      return JSON.parse(res.body)
    }

    // An older project: the app may check a token with the shared secret, and nothing is published.
    const before = await official(
      `${signIn(ADA)}const claims=await c.auth.getClaims(access_token);return{access_token,refresh_token,sub:claims.data.claims.sub,asked}`,
    )
    assert.equal(checks.verifiedClaims(before.access_token, jwtSecret).sub, ADA.id)
    assert.deepEqual(JSON.parse(await published()), { keys: [] })
    assert.equal(before.sub, ADA.id)
    assert.ok(before.asked.includes('/auth/v1/user'), 'the client has to ask Auth')
    await proven()
    await sql(`insert into public.notes (owner, body) values ('${ADA.id}', 'from before')`)
    const wasSecret = secret('KOVO_SUPABASE_JWT_SECRET')

    // The change of keys: the data stays, and so does the session.
    write('.kovo/lab.json', JSON.stringify(manifest({ jwtExpiry: 8 })))
    await boot()
    assert.equal(secret('KOVO_SUPABASE_JWT_SECRET'), wasSecret)
    assert.equal((await call('/auth/v1/user', before.access_token)).status, 200)
    assert.equal((await call('/storage/v1/bucket', before.access_token)).status, 200)
    const notes = [{ body: 'ada costs $5' }, { body: 'from before' }]
    assert.deepEqual(await ownNotes(before.access_token), notes)
    const renewed = await official(
      `const c=client();const r=await c.auth.refreshSession({refresh_token:${JSON.stringify(before.refresh_token)}});return r.data.session.access_token`,
    )
    const [head, claims] = renewed.split('.')
    const kid = secret('KOVO_SUPABASE_SIGNING_KEY_ID')
    assert.deepEqual(decoded(head), { alg: 'ES256', kid, typ: 'JWT' })
    assert.equal(decoded(claims).sub, ADA.id)
    assert.equal(decoded(claims).session_id, decoded(before.access_token.split('.')[1]).session_id)
    assert.deepEqual(await ownNotes(renewed), notes)

    const text = await published()
    assert.deepEqual(JSON.parse(text), {
      keys: [
        {
          alg: 'ES256',
          crv: 'P-256',
          key_ops: ['verify'],
          kid,
          kty: 'EC',
          use: 'sig',
          x: secret('KOVO_SUPABASE_SIGNING_KEY_X'),
          y: secret('KOVO_SUPABASE_SIGNING_KEY_Y'),
        },
      ],
    })
    for (const name of ['SIGNING_KEY_PRIVATE', 'JWT_SECRET', 'JWT_SECRET_BASE64URL'])
      assert.ok(!text.includes(secret(`KOVO_SUPABASE_${name}`)), name)

    // As `getClaims()` works in production: no question about the user, so a signed-out one passes until the token is over.
    // The clients of one program share the keys they fetched.
    const bob = await official(
      `${signIn(BOB)}asked.length=0;const own=await c.auth.getClaims(access_token);` +
        'const out=await c.auth.admin.signOut(access_token);if(out.error)throw out.error;' +
        'const fresh=client();const after=await fresh.auth.getClaims(access_token);' +
        'const again=await fresh.auth.refreshSession({refresh_token});const user=await fresh.auth.getUser(access_token);' +
        'const left=own.data.claims.exp*1000-Date.now();await new Promise(r=>setTimeout(r,left+1000));' +
        'const over=await fresh.auth.getClaims(access_token);' +
        'return{sub:own.data.claims.sub,after:after.data?.claims.sub,again:again.error?.code,user:user.error?.name,over:over.error?.message,asked}',
    )
    assert.deepEqual(bob, {
      sub: BOB.id,
      after: BOB.id,
      again: 'refresh_token_not_found',
      user: 'AuthSessionMissingError',
      over: 'JWT has expired',
      asked: [
        '/auth/v1/.well-known/jwks.json',
        '/auth/v1/logout',
        '/auth/v1/token',
        '/auth/v1/user',
      ],
    })

    const tried = await proven()
    for (const service of ['Supabase Auth', 'Supabase PostgREST', 'Supabase Storage'])
      for (const what of [
        "signed with another key pair under the id of the lab's",
        "signed with the Supabase CLI's published signing key",
        "signed with the lab's public key as if it were a shared secret",
        'without a signature',
        'that has expired',
      ])
        assert.ok(
          tried.some((c: string) => c.startsWith(`${service}: `) && c.includes(what)),
          `${service} ${what}`,
        )
  },
)

/** A small mail server, and the last mail it got at `http://mock-smtp:8025`. */
const MAIL_CATCHER = `
let mail = ''
process.getBuiltinModule('net').createServer(socket => {
  let data = false
  socket.write('220 lab\\r\\n')
  socket.on('error', () => {})
  socket.on('data', chunk => {
    for (const line of String(chunk).split('\\r\\n').slice(0, -1)) {
      if (data && line !== '.') mail += line + '\\r\\n'
      else if (data) (data = false), socket.write('250 ok\\r\\n')
      else if (line === 'DATA') (data = true), (mail = ''), socket.write('354 go\\r\\n')
      else socket.write(line === 'QUIT' ? '221 bye\\r\\n' : '250 ok\\r\\n')
    }
  })
}).listen(2525)
process.getBuiltinModule('http').createServer((q, s) => s.end(mail)).listen(8025)`

/** The lab's mail server, as a service of the lab file. */
const MOCK_SMTP = {
  image: egress.GATE_IMAGE,
  user: 'node',
  cap_drop: ['ALL'],
  networks: ['default'],
  command: ['node', '-e', MAIL_CATCHER.replaceAll('$', '$$$$')],
}

test(
  'refuses what a hosted project refuses, and a sign-up waits for its mail',
  { skip: REQUIRE_DOCKER ? false : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run' },
  async t => {
    const manifest = (auth: object) => ({ supabase: { accounts: [ADA], auth } })
    const { write, boot, keys, secret, prove, ask, askAsWritten, sql } = await supabaseLab(
      t,
      () => ({
        manifest: manifest({ email: { confirm: false } }),
        files: {
          'supabase/migrations/001_plans.sql':
            'create table public.plans (id int primary key); insert into public.plans values (1);',
        },
        services: { 'mock-smtp': MOCK_SMTP },
      }),
    )
    const secretKey = secret('KOVO_SUPABASE_SECRET_KEY')
    const chrome =
      'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36'
    const status = async (path: string, headers: object, method = 'GET') =>
      (await ask(path, { method, headers })).status
    const table = '/rest/v1/plans?select=id'
    const bearer = (key: string) => ({ apikey: key, authorization: `Bearer ${key}` })

    const needsSecret = {
      message: 'Secret API key required',
      hint: 'Only secret API keys can be used for this endpoint.',
    }
    const publicCallers = [
      { apikey: keys.publishableKey },
      { apikey: keys.anonKey },
      bearer(keys.publishableKey),
      bearer(keys.anonKey),
      { authorization: `Bearer ${keys.anonKey}` },
    ]
    for (const headers of publicCallers) {
      const root = await ask('/rest/v1/', { headers })
      assert.equal(root.status, 401, root.body)
      assert.deepEqual(JSON.parse(root.body), needsSecret)
      assert.deepEqual(
        root.headers.filter(([k, v]) => /kong/i.test(`${k}${v}`)),
        [],
      )
      assert.equal(await status('/rest/v1/', headers, 'HEAD'), 401)
      assert.equal(await status(table, headers), 200)
      assert.equal(await status(table, { ...headers, 'user-agent': chrome }), 200)
    }
    assert.equal(await status('/rest/v1/', {}), 401, 'and without any key')
    // No other way to write the root gets the list.
    for (const path of ['?select=*', '/', '%2F', '.', './', '%2e', 'x/..', 'x/../', '../v1/'])
      for (const method of ['GET', 'HEAD']) {
        const got = await askAsWritten(method, `/rest/v1/${path}`, bearer(keys.anonKey))
        assert.ok(got >= 400, `${method} /rest/v1/${path}: ${got}`)
      }

    for (const headers of [
      { apikey: secretKey },
      bearer(secretKey),
      { apikey: keys.serviceRoleKey },
      bearer(keys.serviceRoleKey),
      { authorization: `Bearer ${keys.serviceRoleKey}` },
    ]) {
      const root = await ask('/rest/v1/', { headers })
      assert.equal(root.status, 200, root.body)
      assert.ok('/plans' in JSON.parse(root.body).paths)
      assert.equal(await status('/rest/v1/', headers, 'HEAD'), 200)
    }

    const apis = ['/rest/v1/', table, '/auth/v1/admin/users', '/storage/v1/bucket']
    for (const path of apis) {
      assert.equal(await status(path, { apikey: secretKey }), 200, path)
      assert.equal(await status(path, { apikey: secretKey, 'user-agent': 'curl/8.11.1' }), 200)
      const browser = await ask(path, { headers: { apikey: secretKey, 'user-agent': chrome } })
      assert.equal(browser.status, 401, path)
      assert.equal(JSON.parse(browser.body).message, 'Forbidden use of secret API key in browser')
      const legacy = { ...bearer(keys.serviceRoleKey), 'user-agent': chrome }
      assert.equal(await status(path, legacy), 200, 'the rule is for the new keys alone')
    }

    const post = async (path: string, body: object) => {
      const headers = { apikey: keys.anonKey, 'content-type': 'application/json' }
      const res = await ask(path, { method: 'POST', headers, body: JSON.stringify(body) })
      return { status: res.status, body: JSON.parse(res.body) }
    }
    const signUp = (email: string) => post('/auth/v1/signup', { email, password: 'lab-new' })
    const signIn = (email: string, password: string) =>
      post('/auth/v1/token?grant_type=password', { email, password })
    const early = 'early@app-a.test'
    assert.ok((await signUp(early)).body.access_token, 'the lab file says production does not ask')

    write('.kovo/lab.json', JSON.stringify(manifest({})))
    await boot()
    assert.equal(await sql('select id from public.plans;'), '1\n', 'the data stays')
    assert.equal((await signIn(early, 'lab-new')).status, 200)
    assert.equal((await signIn(ADA.email, ADA.password)).status, 200)
    const late = 'late@app-a.test'
    const made = await signUp(late)
    assert.deepEqual([made.status, made.body.access_token], [200, undefined])
    const refused = await signIn(late, 'lab-new')
    assert.deepEqual([refused.status, refused.body.error_code], [400, 'email_not_confirmed'])
    const mail = (await ask('http://mock-smtp:8025/')).body
      .replaceAll('=\r\n', '')
      .replaceAll('=3D', '=')
    assert.match(mail, /^To: late@app-a\.test\r$/m)
    const link = /href="([^"]*\/auth\/v1\/verify\?[^"]*)"/.exec(mail)?.[1] ?? ''
    const opened = await ask(link.replaceAll('&amp;', '&'), { headers: { 'user-agent': chrome } })
    assert.equal(opened.status, 303, opened.body)
    const now = await signIn(late, 'lab-new')
    assert.equal(now.status, 200, JSON.stringify(now.body))
    assert.equal((await prove()).kind, 'proven')
  },
)

/** As `pg_dump` writes one: psql's own commands, an empty search path and rows for COPY. */
const BASELINE = `\\restrict labtoken
select pg_catalog.set_config('search_path', '', false);
create table public.plans (id int primary key, name text);
copy public.plans (id, name) from stdin;
1	free
2	pro
\\.
alter table public.plans enable row level security;
create policy every_plan on public.plans for select using (true);
alter publication supabase_realtime add table public.plans;
\\unrestrict labtoken
`

test(
  "a schema file makes the database, and Auth sends the app's own mail",
  { skip: REQUIRE_DOCKER ? false : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run' },
  async t => {
    const reset = '<p>App reset: <a href="{{ .SiteURL }}/reset?t={{ .TokenHash }}">go</a></p>'
    const mail = 'supabase/templates/recovery.html'
    const settings = {
      accounts: [ADA],
      schemaFiles: ['baseline.sql', '../db/more tables.sql'],
      migrationsAfter: '002',
      auth: {
        email: { template: { recovery: { subject: 'Costs $5', contentPath: `./${mail}` } } },
      },
    }
    const world = await supabaseLab(t, () => ({
      manifest: { supabase: settings },
      files: {
        'supabase/baseline.sql': BASELINE,
        'db/more tables.sql': 'create table public.orders (plan int references public.plans(id));',
        'supabase/migrations/001_never.sql': 'select 1 / 0;',
        'supabase/migrations/002_never.sql': 'select 1 / 0;',
        'supabase/migrations/003_more.sql':
          "alter table public.plans add column price int default 5; insert into public.plans values (3, 'team');",
        'supabase/seed.sql': "insert into public.plans (id, name) values (4, 'seeded');",
        [mail]: reset,
      },
      services: { 'mock-smtp': MOCK_SMTP },
    }))
    const { write, boot, start, down, keys, prove, ask } = world
    const headers = { apikey: keys.anonKey, 'content-type': 'application/json' }
    const plans = async () => {
      const res = await ask('/rest/v1/plans?select=name,price&order=id', { headers })
      assert.equal(res.status, 200, res.body)
      return JSON.parse(res.body)
        .map((p: any) => `${p.name} ${p.price}`)
        .join()
    }
    const all = 'free 5,pro 5,team 5,seeded 5'
    assert.equal(await plans(), all)
    assert.equal((await prove()).kind, 'proven')

    const recover = async () => {
      const body = JSON.stringify({ email: ADA.email })
      const res = await ask('/auth/v1/recover', { method: 'POST', headers, body })
      assert.equal(res.status, 200, res.body)
      const got = await ask('http://mock-smtp:8025/')
      return got.body.replaceAll('=\r\n', '').replaceAll('=3D', '=')
    }
    const first = await recover()
    assert.match(first, /^Subject: Costs \$5\r$/m)
    assert.match(first, /App reset: <a href="http:\/\/web:3000\/reset\?t=[\w-]{20,}">go<\/a>/)

    write(mail, reset.replace('App reset', 'Edited'))
    const again = await boot()
    assert.doesNotMatch(again.logs, /kovo error/)
    assert.equal(await plans(), all, 'nothing is loaded twice')
    await delay(1_100) // Auth sends one mail a second to an address.
    assert.match(await recover(), /Edited: <a href=/)

    const failsWith = async (more: object) => {
      write('.kovo/lab.json', JSON.stringify({ supabase: { ...settings, ...more } }))
      const { up, logs } = await start()
      assert.notEqual(up.code, 0)
      return logs
    }
    const other = /kovo error: this database was made with other `supabase\.schemaFiles`/
    assert.match(await failsWith({ schemaFiles: ['baseline.sql'] }), other)
    assert.match(await failsWith({ schemaFiles: undefined, migrationsAfter: undefined }), other)
    write('supabase/migrations/004_twice.sql', 'create table public.orders (id int);')
    const later = await failsWith({})
    assert.match(later, /psql:\/supabase\/migrations\/004_twice\.sql:1: ERROR: {2}42P07:/)
    assert.match(later, /kovo error: migration 004_twice\.sql failed after the schema files/)

    assert.equal((await down()).kind, 'down')
    write('supabase/baseline.sql', `${BASELINE}\ncreate view public.v as\n  select * from none;\n`)
    const broken = await failsWith({})
    assert.match(broken, /psql:\/repo\/supabase\/baseline\.sql:14: ERROR: {2}42P01: .*"none"/)
    assert.match(broken, /kovo error: schema file supabase\/baseline\.sql failed$/m)
  },
)

test(
  "signs in with GitHub through Kovo's GitHub fake, on the real host names",
  { skip: REQUIRE_DOCKER ? false : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run' },
  async t => {
    const app = {
      client_id: 'Iv1.labclient',
      client_secret: `lab${randomBytes(12).toString('hex')}`,
    }
    const { supabase, prove, ask } = await supabaseLab(t, gateway => ({
      manifest: {
        vendors: { github: { uses: ['oauth', 'users'] } },
        supabase: { auth: { external: ['github'] }, accounts: [ADA] },
      },
      files: {
        '.kovo/emulate.config.json': JSON.stringify({
          github: {
            port: 4001,
            baseUrl: 'http://emulate:4001',
            strict_scopes: true,
            users: [
              { login: 'grace', name: 'Grace', email: 'grace@app-a.test' },
              { login: 'mallory', name: 'Mallory', email: 'mallory@app-a.test' },
            ],
            oauth_apps: [{ ...app, name: 'Lab', redirect_uris: [`${gateway}/auth/v1/callback`] }],
          },
        }),
      },
      services: {
        emulate: {
          build: './emulate',
          command: [
            'start',
            '--host',
            '0.0.0.0',
            '--seed',
            '/cfg/seed.json',
            '--service',
            'github',
          ],
          volumes: ['./emulate.config.json:/cfg/seed.json:ro'],
          read_only: true,
          tmpfs: ['/tmp'],
          cap_drop: ['ALL'],
          networks: ['default'],
          healthcheck: {
            test: [
              'CMD',
              'node',
              '-e',
              "fetch('http://127.0.0.1:4001/rate_limit').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))",
            ],
            interval: '2s',
            retries: 30,
          },
        },
      },
    }))
    /** Where a redirect leads. */
    const next = (res: Awaited<ReturnType<typeof ask>>) => {
      assert.equal(res.status, 302, res.body)
      return new URL(new Headers(res.headers).get('location') ?? '')
    }
    const back = 'http://web:3000/auth/callback'
    const github = next(
      await ask(`/auth/v1/authorize?provider=github&redirect_to=${encodeURIComponent(back)}`),
    )
    assert.equal(github.origin + github.pathname, 'https://github.com/login/oauth/authorize')
    const page = await ask(github.href)
    assert.equal(page.status, 200)
    assert.match(page.body, /grace/)
    // Supabase Auth (Go) reaches the faked host below; an OpenSSL client trusts the lab CA through SSL_CERT_DIR too.
    assert.equal((await ask(github.href, {}, 'openssl')).status, 200)
    // The button of the fake's page, as a browser posts it.
    const picked = await ask('https://github.com/login/oauth/callback', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        ...Object.fromEntries(github.searchParams),
        login: 'grace',
      }).toString(),
    })
    const callback = next(picked)
    assert.equal(callback.origin + callback.pathname, `${supabase.url}/auth/v1/callback`)
    const done = next(await ask(callback.href))
    assert.equal(done.origin + done.pathname, back, done.href)
    const token = new URLSearchParams(done.hash.slice(1)).get('access_token')
    const user = await ask('/auth/v1/user', { headers: { authorization: `Bearer ${token}` } })
    assert.equal(user.status, 200, user.body)
    const { email, app_metadata } = JSON.parse(user.body)
    assert.deepEqual([email, app_metadata.provider], ['grace@app-a.test', 'github'])
    assert.equal((await prove()).kind, 'proven')
  },
)
