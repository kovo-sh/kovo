/**
 * MySQL-family client binary ladder (`db-engine/mysql-mariadb.ts`): the cached in-flight `--version` probe is shared by
 * every concurrent caller on one `(executor, container, kind, engine)`. One caller aborting its own signal must not
 * reject a second caller whose signal is still live; that caller must still resolve the binary. Synthetic names only.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { resolveMysqlFamilyBin } from '../src/server/runtime/lab/db-engine/mysql-mariadb.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const CTR = 'kovo-lab-db-00aa11bb22'

/** An executor whose `--version` probe answers only after `release()`, honouring the caller's signal like a real exec. */
function gatedExec(): { exec: DbPlantExecutor; release: () => void } {
  let release!: () => void
  const gate = new Promise<void>(r => {
    release = r
  })
  const exec: DbPlantExecutor = {
    run(argv, signal) {
      return new Promise<string>((resolve, reject) => {
        signal.throwIfAborted()
        const onAbort = (): void => reject(signal.reason)
        signal.addEventListener('abort', onAbort, { once: true })
        void gate.then(() => {
          signal.removeEventListener('abort', onAbort)
          resolve(`${argv[2]} Ver 8.0.0`)
        })
      })
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  return { exec, release }
}

describe('resolveMysqlFamilyBin shared in-flight probe', () => {
  it('a first caller aborting does not reject a concurrent caller with a live signal', async () => {
    const { exec, release } = gatedExec()
    const first = new AbortController()
    const second = new AbortController()
    const a = resolveMysqlFamilyBin(exec, CTR, 'mysql', 'client', first.signal)
    const b = resolveMysqlFamilyBin(exec, CTR, 'mysql', 'client', second.signal)
    first.abort(new Error('first caller settled'))
    await assert.rejects(a)
    release()
    assert.equal(second.signal.aborted, false)
    assert.equal(await b, 'mysql')
  })

  it('clean twin: concurrent callers with live signals share one resolution', async () => {
    const { exec, release } = gatedExec()
    const s = new AbortController().signal
    const a = resolveMysqlFamilyBin(exec, CTR, 'mysql', 'client', s)
    const b = resolveMysqlFamilyBin(exec, CTR, 'mysql', 'client', s)
    release()
    assert.deepEqual(await Promise.all([a, b]), ['mysql', 'mysql'])
  })
})
