/**
 * Rung 1 (real engine) for the forks of a MySQL-family app: the REAL coordinator freezes a live server and forks its app,
 * once on containers alone and once on clones of the run's VM template. Both start from exactly the same databases, share
 * nothing, and leave nothing (`helpers/fork-real-db-lab.ts`).
 *
 * Gate: runs only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image FAILS it (never pulled). The clone
 * cases run wherever `~/.kovo` makes this a cloning host; with `KOVO_REQUIRE_KVM_TESTS=1` too they provision one and
 * FAIL without it.
 * A fork-runtime diff runs it before landing (merge-stream.sh `run_docker_fidelity`), on a node that holds these images:
 * @landing-docker-images mysql:8.0 mariadb:11.4 node:24-bookworm-slim
 * @landing-requires-kvm
 */
import { registerForkIsolationSuite } from './helpers/fork-real-db-lab.ts'
import type { DbFlavor } from './helpers/fork-real-db-lab.ts'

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

const flavor = (engine: 'mysql' | 'mariadb', image: string): DbFlavor => {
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

registerForkIsolationSuite(flavor('mysql', 'mysql:8.0'))
registerForkIsolationSuite(flavor('mariadb', 'mariadb:11.4'))
