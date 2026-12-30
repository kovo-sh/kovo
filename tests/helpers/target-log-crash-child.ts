/** Arms a file-backed DB server's statement log, then dies by SIGKILL at the point `dieAt` names (test child process). */
import { createTargetLogReader } from '../../src/server/runtime/lab/target-log-reader.ts'
import {
  dbServerAnswer,
  FILE_BACKED_DB_ID,
  type FileBackedEngine,
} from './file-backed-db-server.ts'
import { noSqliteSearch } from './hermetic-db-reads.ts'

const [file = '', stateDir = '', engineArg = '', dieAt = ''] = process.argv.slice(2)
const engine: FileBackedEngine = engineArg === 'mysql' ? 'mysql' : 'postgres'
const die = (): void => void process.kill(process.pid, 'SIGKILL')

const reader = createTargetLogReader({
  secrets: { runSecrets: () => [], brokerSecrets: () => [], canaryValues: () => [] },
  facts: async () => ({
    serverContainer: 'web',
    dbConnections: [
      {
        ...{ engine, container: FILE_BACKED_DB_ID, user: 'app', database: 'app' },
        auth: { kind: 'container_local' },
      },
    ],
    containerEnvValues: [],
  }),
  engine: {
    listSqliteFiles: noSqliteSearch,
    run: async argv => {
      const bytes = Buffer.from(dbServerAnswer(file, engine, argv), 'utf8')
      if (dieAt === 'mid_arm' && (argv.at(-1) ?? '').includes('ALTER SYSTEM SET')) die()
      return { bytes, truncated: false, totalBytes: bytes.length }
    },
  },
  stateDir,
})
const read = await reader.read({ source: 'sql' })
if (!read.available) throw new Error(JSON.stringify(read))
die()
