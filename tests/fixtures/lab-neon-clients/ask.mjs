// One question of each client of Postgres an app may have, at the one address it is given. It prints a JSON object: 'worked', 'wrong
// password', or what else it said. The migration tools run as an app runs them (`tests/lab-neon-docker.test.ts`).
import { execFile } from 'node:child_process'
import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { neon, Pool } from '@neondatabase/serverless'
import pg from 'pg'
import postgres from 'postgres'

const address = process.argv[2]
const run = promisify(execFile)

/** A new app folder with these files, that finds the packages of this one. */
function appWith(files) {
  const app = mkdtempSync(join(tmpdir(), 'app-'))
  symlinkSync(join(import.meta.dirname, 'node_modules'), join(app, 'node_modules'))
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(join(app, path, '..'), { recursive: true })
    writeFileSync(join(app, path), text)
  }
  const env = { ...process.env, DATABASE_URL: address }
  return { cwd: app, env }
}

const clients = {
  pg: async () => {
    const client = new pg.Client(address)
    await client.connect()
    await client.query('select 1')
    await client.end()
  },
  postgres: async () => {
    const sql = postgres(address)
    await sql`select 1`.finally(() => sql.end())
  },
  'drizzle-kit': async () => {
    const entry = { idx: 0, version: '7', when: 1700000000000, tag: '0000_first' }
    const journal = { version: '7', dialect: 'postgresql', entries: [entry] }
    const app = appWith({
      'drizzle.config.json': JSON.stringify({
        ...{ dialect: 'postgresql', out: './drizzle', dbCredentials: { url: address } },
      }),
      'drizzle/meta/_journal.json': JSON.stringify(journal),
      'drizzle/0000_first.sql': 'create table by_kit (id int)',
    })
    // It ends with 1 and tells nobody why.
    const failed = ({ code, stdout }) => ({
      stdout,
      isSilent: code === 1 && !/error/i.test(stdout),
    })
    const kit = run('node_modules/.bin/drizzle-kit', ['migrate'], app).catch(failed)
    const { stdout, isSilent } = await kit
    if (!stdout.includes("Using 'pg' driver")) throw new Error('drizzle-kit took another driver')
    if (isSilent !== undefined) throw new Error(isSilent ? 'failed, no reason given' : stdout)
  },
  prisma: async () => {
    const app = appWith({
      'prisma.config.ts': `export default {
        schema: 'schema.prisma',
        migrations: { path: 'migrations' },
        datasource: { url: process.env.DATABASE_URL },
      }`,
      'schema.prisma': 'datasource db {\n  provider = "postgresql"\n}\n',
      'migrations/migration_lock.toml': 'provider = "postgresql"\n',
      'migrations/0_before/migration.sql': '-- what the database had before Prisma',
      'migrations/1_first/migration.sql': 'create table by_prisma (id int);',
      'package.json': '{}',
    })
    // The lab's database has tables already, which Prisma wants to be told.
    await run('node_modules/.bin/prisma', ['migrate', 'resolve', '--applied', '0_before'], app)
    await run('node_modules/.bin/prisma', ['migrate', 'deploy'], app)
  },
  neon: () => neon(address)`select 1`,
  'neon-pool': async () => {
    const pool = new Pool({ connectionString: address })
    await pool.query('select 1').finally(() => pool.end())
  },
}

/** Postgres' code or words for it, and Prisma's own number. */
const WRONG_PASSWORD = /28P01|password authentication failed|P1000/
const said = {}
for (const [name, ask] of Object.entries(clients))
  said[name] = await ask().then(
    () => 'worked',
    error => {
      const text = [error.code, error.message, error.stdout, error.stderr].join('\n')
      return WRONG_PASSWORD.test(text) ? 'wrong password' : text.trim()
    },
  )
console.log(JSON.stringify(said))
