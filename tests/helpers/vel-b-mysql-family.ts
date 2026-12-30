/**
 * The app and the database of the MySQL-family fork suites, one file per server (`vel-b-warm-reset-{mysql,mariadb}-docker.test.ts`),
 * so that the Docker lane runs them side by side: the REAL coordinator freezes a live server and forks its app, once on
 * containers alone and once on clones of the run's VM template. Both start from exactly the same databases, share nothing,
 * and leave nothing (`fork-real-db-lab.ts`).
 *
 * Gate: a suite runs only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image FAILS it (never pulled). The
 * clone case runs wherever `~/.kovo` makes this a cloning host; with `KOVO_REQUIRE_KVM_TESTS=1` too it provisions one and
 * FAILS without it. A fork-runtime diff runs each before landing, on a node that has what its header names.
 */
import { registerForkIsolationSuite } from './fork-real-db-lab.ts'
import type { DbFlavor } from './fork-real-db-lab.ts'

type MysqlFamilyEngine = 'mysql' | 'mariadb'

/** Answers 200 once the server named `db` greets it: a server speaks first in this protocol. */
const APP_JS = `
const http = require('http'), net = require('net')
http.createServer((req, res) => {
  const socket = net.connect(3306, 'db')
  socket.once('data', () => { res.end('greeted'); socket.destroy() })
  socket.once('error', error => { res.statusCode = 500; res.end(String(error)) })
}).listen(3000, '0.0.0.0')
`

const SEED = [
  'CREATE TABLE app.notes (id INT AUTO_INCREMENT PRIMARY KEY, body VARCHAR(32), raw BLOB)',
  "INSERT INTO app.notes (body, raw) VALUES ('first', x'00FF0A09')",
  'CREATE TABLE app.audit (n INT)',
  'CREATE TRIGGER app.n_ai AFTER INSERT ON app.notes FOR EACH ROW INSERT INTO app.audit VALUES (NEW.id)',
  'CREATE DATABASE app2',
  "GRANT ALL ON app2.* TO 'app'@'%'",
  "CREATE TABLE app2.cache (k VARCHAR(32), f FLOAT); INSERT INTO app2.cache VALUES ('k', 0.5)",
].join('; ')

const flavor = (engine: MysqlFamilyEngine, image: string): DbFlavor => {
  const p = engine === 'mysql' ? 'MYSQL' : 'MARIADB'
  const env = { ROOT_PASSWORD: 'root_pw', DATABASE: 'app', USER: 'app', PASSWORD: 'app_pw' }
  return {
    ...{ engine, image, user: '999:999', dataDir: '/var/lib/mysql' },
    env: Object.entries(env).flatMap(([key, value]) => ['--env', `${p}_${key}=${value}`]),
    client: sql => [
      ...[engine, '--user=root', '--password=root_pw', '--protocol=TCP', '-h127.0.0.1'],
      ...['--batch', '--skip-column-names', '--database=app', `--execute=${sql}`],
    ],
    ...{ seed: SEED, appJs: APP_JS, appAnswers: 'greeting' },
  }
}

/** The isolation cases of `engine`'s forks, on its `image`. */
export function registerMysqlFamilyForkSuite(engine: MysqlFamilyEngine, image: string): void {
  registerForkIsolationSuite(flavor(engine, image))
}
