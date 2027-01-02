/**
 * The live `kovo.targetLogs` wiring (`LabRunner.targetLogReaderFor`, the reader `sessionTargetLogs` binds):
 *   - an origin no lab / attach target can ever answer is unbound (`null` -> `no_lab_target`, no log hint), never a
 *     bound reader that only refuses;
 *   - the reader discovers the target's own secrets before any line leaves: an attached container's env value printed
 *     in its server log is redacted (real spawned PATH-shim engine), and an unreadable env withholds every line;
 *   - a lab target's DB container env and its DB login passwords are registered needles, and its DB logins reach the
 *     SQL channel (never the hard-wired `no_lab_db_connection`).
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { LabRunner } from '../src/server/lab-runner.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import {
  createTargetLogReader,
  discoverTargetLogFacts,
} from '../src/server/runtime/lab/target-log-reader.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const LOG_STATE_DIR = mkdtempSync(join(tmpdir(), 'kovo-log-arms-'))
after(() => rmSync(LOG_STATE_DIR, { recursive: true, force: true }))

const ENV_SECRET = 'envSecret-Q7x91kLmZ3'
const PG_PASSWORD = 'pgpass-Secret-4471zz'
const RUN_PASSWORD = 'Pa55-w0rd-alice-7731xq'

const runSecrets = {
  runSecrets: () => [{ value: RUN_PASSWORD, placeholder: '[persona:alice:password]' }],
  brokerSecrets: () => [],
  canaryValues: () => [],
}

const stamp = (offsetMs: number): string => new Date(Date.now() + offsetMs).toISOString()

describe('LabRunner.targetLogReaderFor', () => {
  it('an origin that is neither a booted lab nor loopback is unbound (null), never a refusing reader', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-tlr-wiring-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const runner = new LabRunner({
      listSqliteFiles: noSqliteSearch,
      docker: async () => '',
      stateDir: join(dir, 'state'),
    })
    for (const origin of ['https://app-a.example.test', 'http://10.0.0.5:8080', 'not a url'])
      assert.equal(
        runner.targetLogReaderFor('run-none', { secrets: runSecrets, attachOrigin: origin }),
        null,
      )
    assert.notEqual(
      runner.targetLogReaderFor('run-none', {
        secrets: runSecrets,
        attachOrigin: 'http://127.0.0.1:18080',
      }),
      null,
      'positive control: a loopback origin is an attach target',
    )
  })

  it('attach (real spawned engine shim): the holder env value is redacted; an unreadable env withholds every line', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-tlr-wiring-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const shim = join(dir, 'docker')
    writeFileSync(
      shim,
      [
        '#!/bin/sh',
        'case "$*" in',
        '  "ps -q --no-trunc") echo cid-web ;;',
        `  "inspect --type container --format {{json .Config.Env}} cid-web")`,
        `    if [ -f "${dir}/env-fail" ]; then echo "inspect refused" >&2; exit 1; fi`,
        `    echo '["PATH=/usr/bin","APP_SECRET=${ENV_SECRET}"]' ;;`,
        '  "inspect --type container --format {{.HostConfig.LogConfig.Type}} cid-web") echo json-file ;;',
        '  inspect*) echo \'["cid-web",{"8080/tcp":[{"HostIp":"0.0.0.0","HostPort":"18080"}]},{}]\' ;;',
        `  logs*) echo "${stamp(0)} boot failed: value ${ENV_SECRET} user=${RUN_PASSWORD}" ;;`,
        '  *) echo "unexpected argv: $*" >&2; exit 2 ;;',
        'esac',
        '',
      ].join('\n'),
    )
    chmodSync(shim, 0o755)
    const runner = new LabRunner({
      listSqliteFiles: noSqliteSearch,
      docker: async () => '',
      stateDir: join(dir, 'state'),
      env: { PATH: `${dir}:/usr/bin:/bin`, DOCKER_HOST: 'unix:///run/kovo-test/docker.sock' },
    })
    const reader = runner.targetLogReaderFor('run-attach', {
      secrets: runSecrets,
      attachOrigin: 'http://127.0.0.1:18080',
    })!
    const read = await reader.read({ source: 'server' })
    assert.ok(read.available, JSON.stringify(read))
    const text = read.lines.join('\n')
    assert.match(text, /boot failed: value \[redacted:lab_env\] user=\[persona:alice:password\]/)
    for (const secret of [ENV_SECRET, RUN_PASSWORD]) assert.ok(!text.includes(secret), text)
    const sql = await reader.read({ source: 'sql' })
    assert.deepEqual(sql, {
      ...{ available: false, source: 'sql', reason: 'sql_log_unavailable' },
      sqlUnavailableReason: 'no_lab_db_connection',
    })

    writeFileSync(join(dir, 'env-fail'), '')
    const fresh = runner.targetLogReaderFor('run-attach', {
      secrets: runSecrets,
      attachOrigin: 'http://127.0.0.1:18080',
    })!
    assert.deepEqual(await fresh.read({}), {
      available: false,
      source: 'server',
      reason: 'read_error',
    })
  })
})

describe('discoverTargetLogFacts + reader: a lab target registers its DB secrets', () => {
  it('every lab container env value is a needle and the DB login reaches the SQL channel', async () => {
    const pgConn: DbConnection = {
      engine: 'postgres',
      container: 'db',
      user: 'app',
      database: 'app',
      auth: { kind: 'password_env', password: PG_PASSWORD },
    }
    const calls: string[][] = []
    const exec = {
      run: async (argv: readonly string[]) => {
        calls.push([...argv])
        if (argv.join(' ') === 'inspect --type container --format {{json .Config.Env}} db')
          return JSON.stringify([`POSTGRES_PASSWORD=${PG_PASSWORD}`, `APP_SECRET=${ENV_SECRET}`])
        if (argv.join(' ') === 'inspect --type container --format {{json .Config.Env}} web')
          return 'null'
        throw new Error(`unexpected argv ${argv.join(' ')}`)
      },
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    }
    const facts = await discoverTargetLogFacts(
      exec,
      { kind: 'lab', serverContainer: 'web', containers: ['web', 'db'] },
      AbortSignal.timeout(2_000),
    )
    assert.deepEqual(facts, {
      serverContainer: 'web',
      dbConnections: [],
      containerEnvValues: [PG_PASSWORD, ENV_SECRET],
    })

    const reader = createTargetLogReader({
      stateDir: LOG_STATE_DIR,
      secrets: runSecrets,
      facts: async () => ({ ...facts, dbConnections: [pgConn] }),
      engine: {
        listSqliteFiles: noSqliteSearch,
        run: async argv => {
          const out = argv.includes('{{.Id}}')
            ? `${'d'.repeat(64)}\n`
            : argv[0] === 'inspect'
              ? argv.includes('{{json .Mounts}}')
                ? '[]\n'
                : 'json-file\n'
              : argv[0] === 'logs'
                ? `${stamp(0)} FATAL: password authentication failed: ${PG_PASSWORD} / ${ENV_SECRET}\n`
                : 'on\n' // `SHOW logging_collector`: the SQL channel refuses typed, after the login was admitted
          const bytes = Buffer.from(out, 'utf8')
          return { bytes, truncated: false, totalBytes: bytes.length }
        },
      },
    })
    const all = await reader.read({ source: 'all' })
    assert.ok(all.available, JSON.stringify(all))
    for (const secret of [PG_PASSWORD, ENV_SECRET])
      assert.ok(!all.lines.join('\n').includes(secret), all.lines.join('\n'))
    assert.equal(all.sqlStatus, 'unavailable')
    assert.notEqual(all.sqlUnavailableReason, 'no_lab_db_connection')
  })
})
