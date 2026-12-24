/**
 * The lab's Supabase stack on a real engine (`packages/cli/src/lab-supabase.mjs`), without the Kovo server: Kovo's own
 * services beside a small app, on the sealed lab network behind the real egress gate.
 *
 * - every forged credential is refused and the lab's own keys and accounts work (`lab-supabase-checks.mjs`);
 * - clean twin: under `using (auth.uid() = owner)`, account A reads none of B's rows; vulnerable twin: under
 *   `using (true)`, A reads B's row. So the stack neither invents a cross-account finding nor hides one;
 * - a second boot applies nothing twice, keeps the accounts signed in, and applies a migration added since.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails when there is no engine. It pulls the pinned images.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const cli = (file: string) => import(pathToFileURL(join(SRC, file)).href)
const stack: any = await cli('lab-supabase.mjs')
const config: any = await cli('lab-supabase-config.mjs')
const checks: any = await cli('lab-supabase-checks.mjs')
const egress: any = await cli('lab-egress.mjs')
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
  // Postgres refuses this one in a transaction.
  '002_index.sql': 'create index concurrently notes_owner on public.notes (owner);',
}
const SEED = `
  insert into public.notes (owner, body) values ('${ADA.id}', 'ada costs $5'), ('${BOB.id}', 'bob');
  insert into public.open_notes (owner, body) values ('${BOB.id}', 'bob, open');`

for (const postgres of [17, 15])
  test(
    `Postgres ${postgres}: refuses every forged credential, and row security decides who reads what`,
    {
      skip: REQUIRE_DOCKER ? false : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run',
    },
    async t => {
      const repo = mkdtempSync(join(tmpdir(), 'kovo-supabase-'))
      const tag = randomBytes(4).toString('hex')
      const project = `kovo-lab-supabase-${tag}`
      const write = (path: string, text: string) => {
        mkdirSync(join(repo, path, '..'), { recursive: true })
        writeFileSync(join(repo, path), text)
      }
      for (const [name, sql] of Object.entries(MIGRATIONS))
        write(`supabase/migrations/${name}`, sql)
      write('supabase/seed.sql', SEED)
      const accounts = [{ ...ADA, appMetadata: { role: 'admin' } }, BOB]
      const hooks = { customAccessToken: 'pg-functions://postgres/public/add_plan' }
      const block = { postgres, auth: { redirectPaths: ['/auth/callback'], hooks }, accounts }
      write('.kovo/lab.json', JSON.stringify({ supabase: block }))
      const app = `node:http').createServer((q,s)=>s.end('ok')).listen(3000)`
      const web = {
        image: egress.GATE_IMAGE,
        user: 'node',
        cap_drop: ['ALL'],
        networks: ['default'],
      }
      const command = ['node', '-e', `process.getBuiltinModule('${app}`]
      write('.kovo/lab.compose.yml', JSON.stringify({ services: { web: { ...web, command } } }))

      const files = ['-p', project, '-f', join(repo, '.kovo', 'lab.compose.yml')]
      const lab = (args: string[], input?: string) =>
        run(
          ['compose', ...files, '--env-file', join(repo, '.kovo', '.env'), ...args],
          input === undefined ? {} : { input: Buffer.from(input) },
        )
      const engine = {
        // No such compose project: this test has no Kovo server.
        kovoProject: `kovo-none-${tag}`,
        docker: run,
        compose: (args: string[], options?: { input?: Buffer }) =>
          run(['compose', ...args], options),
      }
      const alias = `supabase-${tag}-supabase`
      const slot = `10.213.${randomBytes(1)[0]}`
      const net = {
        subnet: `${slot}.0/24`,
        gateway: `${slot}.1`,
        gate: `${slot}.2`,
        ipRange: `${slot}.128/25`,
      }
      /** What a boot does with the block: read, mint, merge, and start on the sealed network. */
      const boot = async () => {
        const supabase = config.readLabSupabase(repo, { kind: 'off' }, alias)
        assert.equal(supabase.kind, 'on', JSON.stringify(supabase))
        stack.mintLabSupabase(repo, supabase, Date.now())
        const normalized = await lab(['config', '--format', 'json'])
        assert.equal(normalized.code, 0, normalized.stderr)
        const model = JSON.parse(normalized.stdout)
        const own = { origin: 'http://web:3000', mount: join(repo, 'supabase') }
        const full = stack.withLabSupabase('{"services":{}}', model, supabase, own)
        const off = { kind: 'off' }
        const override = egress.egressOverride(full.aliases, full.model, [], { default: net }, off)
        const pulled = await stack.pullSupabaseImages(engine, supabase)
        assert.equal(pulled.kind, 'pulled', JSON.stringify(pulled))
        const up = await lab(['-f', '-', ...LAB_UP_ARGS], override)
        const logs = await lab(['-f', '-', 'logs', '--no-color', '--tail', '60'], override)
        assert.equal(up.code, 0, `${up.stderr}\n${logs.stdout}`)
        return { supabase, override, logs: logs.stdout }
      }
      t.after(async () => {
        const down = await labDown(engine, join(repo, 'home'), project)
        rmSync(repo, { recursive: true, force: true })
        assert.equal(down.kind, 'down', JSON.stringify(down))
      })

      const { supabase } = await boot()
      const seen = await lab(['ps', '-q', 'web'])
      const kovoId = seen.stdout.trim()
      const prove = () =>
        checks.probeLabSupabase({ now: Date.now, sleep: delay }, engine, {
          kovoId,
          project,
          deadline: Date.now() + 30_000,
          ...stack.supabaseProbe(repo, supabase),
        })
      const proof = await prove()
      assert.equal(proof.kind, 'proven', JSON.stringify(proof, null, 2))
      assert.deepEqual(
        proof.checks.filter((c: any) => c.result !== 'refused'),
        [],
      )

      /** One request to the gateway from the app's container. */
      const ask = async (path: string, init: object = {}) => {
        const script =
          "let raw='';process.stdin.on('data',d=>raw+=d).on('end',async()=>{const{url,init}=JSON.parse(raw);" +
          'const r=await fetch(url,init);console.log(JSON.stringify({status:r.status,headers:[...r.headers],body:await r.text()}))})'
        const input = Buffer.from(JSON.stringify({ url: `${supabase.url}${path}`, init }))
        const res = await run(['exec', '-i', kovoId, 'node', '-e', script], { input })
        assert.equal(res.code, 0, res.stderr)
        return JSON.parse(res.stdout) as {
          status: number
          headers: [string, string][]
          body: string
        }
      }
      const { keys } = stack.supabaseProbe(repo, supabase)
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
      assert.equal((await prove()).kind, 'proven')
    },
  )
