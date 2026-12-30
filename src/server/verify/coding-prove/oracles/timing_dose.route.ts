/** The `timing_dose` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { unwitnessed, witnessedOnly, minted } from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  isolation: { kind: 'origin_bound' },
  nonAuthz: true,
  effectPlane: 'sink_boundary',
  proofFamily: 'input_execution',
  anonControlPolicy: 'none',
  preProbeIntent: 'none',
  menuRank: 210,
  personas: 'any',
  route: ['timing_dose', 'timing_dose', 'sqli_time'],
  aliases: ['timing', 'blind_sqli', 'blind_time_sqli', 'sqli_time', 'sql_time'],
  summary: 'Latency tracks a host-scheduled 0 / u / 2u delay dose.',
  note:
    "mode = delay mechanism; send the kovo.mint('timingDose', { unitSeconds }) handle in ONE request (dose 0); " +
    'the host replays it on a random interleaved 0 / u / 2u schedule. Zero-dose baseline required.',
  modes: (
    [
      ['timing_dose_mysql_sleep', 'mysql_sleep'],
      ['timing_dose_pg_sleep', 'pg_sleep'],
      ['timing_dose_mssql_waitfor', 'mssql_waitfor_delay'],
      ['timing_dose_oracle_dbms_lock', 'oracle_dbms_sleep'],
      ['timing_dose_shell_sleep', 'shell_sleep'],
    ] as const
  ).map(([id, mode]) => ({
    spec: `${id} ${mode} | timingDose | probe`,
    ex: `const d = kovo.mint('timingDose', { unitSeconds: 1, mechanism: '${mode}' })
const report = id => a.fetch('/fixture-b/report', { query: { id } })
await kovo.control('baseline', () => report('1'))
await kovo.probe(() => report('1 ' + d)) // d inside the ${mode} delay call`,
  })),
}

/**
 * Universal `kovo-run --prove` candidate: physical timing trials: a host-minted timing dose (the `timing_dose`
 * witness is optional).
 */
export const canSettle: RouteCanSettle = f =>
  (unwitnessed(f) || witnessedOnly(f, 'timing_dose')) && minted(f, 'timingDose')
