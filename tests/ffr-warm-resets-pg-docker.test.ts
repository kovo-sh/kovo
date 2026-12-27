/**
 * Rung 1 (real engine) for the forks of a PostgreSQL app: the REAL coordinator freezes a live server and forks its app,
 * once on containers alone and once on clones of the run's VM template. Both start from exactly the same databases, share
 * nothing, and leave nothing (`helpers/fork-real-db-lab.ts`).
 *
 * Gate: runs only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image FAILS it (never pulled). The clone
 * cases run wherever `~/.kovo` makes this a cloning host; with `KOVO_REQUIRE_KVM_TESTS=1` too they provision one and
 * FAIL without it.
 * A fork-runtime diff runs it before landing (merge-stream.sh `run_docker_fidelity`), on a node that holds these images:
 * @landing-docker-images postgres:16-alpine postgres:12-alpine node:24-bookworm-slim
 * @landing-requires-kvm
 */
import { registerForkIsolationSuite } from './helpers/fork-real-db-lab.ts'
import type { DbFlavor } from './helpers/fork-real-db-lab.ts'

/** A PostgreSQL client over the wire protocol (trust auth): `GET` counts the notes, `POST` adds one first. */
const APP_JS = `
const http = require('http'), net = require('net')
const frame = (type, text) => {
  const body = Buffer.from(text, 'latin1'), size = Buffer.alloc(4)
  size.writeInt32BE(body.length + 4)
  return Buffer.concat([Buffer.from(type), size, body])
}
const query = sql => new Promise((resolve, reject) => {
  const socket = net.connect(5432, 'db')
  let seen = Buffer.alloc(0), asked = false, value = ''
  socket.on('error', reject).on('close', () => reject(new Error('closed')))
  socket.on('connect', () =>
    socket.write(frame('', '\\0\\x03\\0\\0user\\0postgres\\0database\\0app\\0\\0')))
  socket.on('data', chunk => {
    seen = Buffer.concat([seen, chunk])
    while (seen.length >= 5 && seen.length > seen.readInt32BE(1)) {
      const end = seen.readInt32BE(1) + 1, type = String.fromCharCode(seen[0])
      if (type === 'E') reject(new Error(seen.toString('latin1', 5, end)))
      if (type === 'D') value = seen.toString('utf8', 11, end)
      if (type === 'Z' && asked) { resolve(value); socket.end() }
      else if (type === 'Z') { asked = true; socket.write(frame('Q', sql + '\\0')) }
      seen = seen.subarray(end)
    }
  })
})
http.createServer(async (req, res) => {
  try {
    if (req.method === 'POST') await query("INSERT INTO notes (body) VALUES ('over http')")
    res.end(await query('SELECT count(*) FROM notes'))
  } catch (error) { res.statusCode = 500; res.end(String(error)) }
}).listen(3000, '0.0.0.0')
`

const SEED = [
  'CREATE ROLE tenant_app LOGIN',
  'CREATE TABLE notes (id serial PRIMARY KEY, body text)',
  "INSERT INTO notes (body) VALUES ('first')",
  'CREATE TABLE audit (n int)',
  'CREATE FUNCTION log_note() RETURNS trigger LANGUAGE plpgsql AS ' +
    "'BEGIN INSERT INTO audit VALUES (NEW.id); RETURN NEW; END'",
  'CREATE TRIGGER n_ai AFTER INSERT ON notes FOR EACH ROW EXECUTE FUNCTION log_note()',
  'ALTER TABLE audit ENABLE ROW LEVEL SECURITY',
  'CREATE POLICY own ON audit TO tenant_app USING (n = 1)',
  'CREATE SEQUENCE untouched',
].join('; ')

const flavor = (image: string): DbFlavor => ({
  ...{ engine: 'postgres', image, user: '70:70', dataDir: '/var/lib/postgresql/data' },
  env: ['--env', 'POSTGRES_HOST_AUTH_METHOD=trust', '--env', 'POSTGRES_DB=app'],
  client: sql => [
    ...['psql', '--no-psqlrc', '-qAt', '--set=ON_ERROR_STOP=1', '--host=127.0.0.1'],
    ...['--username=postgres', '--dbname=app', `--command=${sql}`],
  ],
  ...{ seed: SEED, appJs: APP_JS, appAnswers: 'note_count' },
})

for (const image of ['postgres:16-alpine', 'postgres:12-alpine'])
  registerForkIsolationSuite(flavor(image))
