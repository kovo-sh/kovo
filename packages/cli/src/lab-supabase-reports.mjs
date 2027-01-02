// What the user reads about the lab's Supabase stack (`lab-supabase.mjs`): why it did not start, and the ready envelope's line.
import { updateKovo } from './install-behind.mjs'
import { migrationFailureHint, schemaFileFailureHint } from './lab-supabase-migrations.mjs'
import { BOOTSTRAP, BUCKETS, MIGRATE, REST, SEED, SERVICES, SUPABASE_DB, SUPABASE_NAME } from './lab-supabase-names.mjs'
import { ERROR_MARK, NO_STORAGE_TABLES, OTHER_SCHEMA } from './lab-supabase-scripts.mjs'

/**
 * @typedef {import('./lab-supabase-config.mjs').LabSupabase} LabSupabase
 * @typedef {import('./lab-supabase-config.mjs').SettingReport} SettingReport
 * @typedef {{ kind: 'none' } | { kind: 'failed', service: string, fixBy: 'compose_file' | 'kovo', hint: string,
 *   fixes: import('./lab-network.mjs').KovoFix[], logTail: string[] }} SupabaseStartDiagnosis
 */

/**
 * Why the lab's Supabase did not start, when that is what stopped `compose up`: the first of its services, in start order,
 * that failed or never got ready. @param {import('./install-behind.mjs').InstallCtx} ctx
 * @param {ReturnType<typeof import('./stack.mjs').parseComposePs>} states `compose ps --all`
 * @param {(service: string) => Promise<string[]>} logTail
 * @param {() => import('./lab-supabase-migrations.mjs').MigrationFacts} facts `migrationFacts`, read only when needed
 * @returns {Promise<SupabaseStartDiagnosis>}
 */
export async function diagnoseSupabaseStart(ctx, states, logTail, facts) {
  const of = name => states.find(s => s.service === name)
  // Docker's own code for a container it could not start: its log, if any, is from an earlier run.
  const neverRan = name => of(name)?.state === 'exited' && of(name)?.exitCode === 128
  const broken = SERVICES.filter(({ name, oneShot }) => {
    const s = of(name)
    if (s === undefined) return false
    const stopped = s.state === 'exited' || s.state === 'dead'
    return s.health === 'unhealthy' || (stopped && !(oneShot && s.exitCode === 0))
  })
  const broke = broken.find(({ name }) => !neverRan(name)) ?? broken[0]
  const slow = SERVICES.find(({ name, oneShot }) => {
    const s = of(name)
    return s?.state === 'running' && (oneShot || s.health !== 'healthy')
  })
  const service = (broke ?? slow)?.name
  if (service === undefined) return { kind: 'none' }
  const tail = await logTail(service)
  const said = neverRan(service) ? undefined : tail.findLast(line => line.includes(ERROR_MARK))
  const state = `${service} ${broke === undefined ? 'was not ready in time' : 'failed'}`
  const what = said === undefined ? state : said.slice(said.indexOf(ERROR_MARK) + ERROR_MARK.length)
  const report = (fixBy, hint, fixes = []) => ({ kind: /** @type {const} */ ('failed'), service, fixBy, hint, fixes, logTail: tail })
  const kovoFault = () =>
    report(
      'kovo',
      `The lab's Supabase did not start: ${what}. This is not a mistake in your lab file. Run \`kovo lab boot --json\`, which ` +
        `starts all of it again. If that fails the same way, ${updateKovo(ctx, 'then boot again')}.`,
    )
  const recreate = why =>
    report('kovo', `${why} Run \`kovo lab down --json\` (it deletes the lab's data), then boot again.`, [
      { text: 'Remove the lab and its database', command: 'kovo lab down --json' },
    ])
  if (tail.some(line => line.includes('password authentication failed')))
    return recreate("The lab's Supabase database was created with another password than .kovo/.env has now.")
  // What Postgres itself prints when the data directory was made by another major version.
  if (service === SUPABASE_DB && tail.some(line => line.includes('database files are incompatible with server')))
    return recreate("The lab's Supabase database was created with another Postgres version than `supabase.postgres` asks for now.")
  // Each of these prints its own error about what .kovo/lab.json gave it. One that failed without a word did not get there.
  if ([BOOTSTRAP, BUCKETS].includes(service) && said === undefined) return kovoFault()
  if ([MIGRATE, SEED].includes(service) && broke !== undefined && said === undefined) return kovoFault()
  switch (service) {
    case MIGRATE:
      if (what === NO_STORAGE_TABLES) return kovoFault()
      if (what === OTHER_SCHEMA)
        return recreate("The lab's Supabase database was made with other `supabase.schemaFiles` than .kovo/lab.json asks for now.")
      return report('compose_file', schemaFileFailureHint(what, tail) ?? migrationFailureHint(what, tail, facts()))
    case SEED:
      return report(
        'compose_file',
        `The lab's Supabase could not run the app's seed files: ${what}. The log tail names the file and the SQL error: fix it, ` +
          'then retry.',
      )
    case BOOTSTRAP:
      return report(
        'compose_file',
        `The lab's Supabase could not create the accounts of \`supabase.accounts\`: ${what}. Fix them in .kovo/lab.json, ` +
          'then retry.',
      )
    case BUCKETS:
      return report(
        'compose_file',
        `The lab's Supabase could not create the buckets of \`supabase.storage.buckets\`: ${what}. Fix them in .kovo/lab.json, ` +
          'then retry.',
      )
    case REST:
      return report(
        'compose_file',
        `The lab's Supabase could not serve the app's tables: ${what}. Every schema it serves (\`public\` and ` +
          '`graphql_public`, unless .kovo/lab.json sets `supabase.api.schemas`) must exist once the migrations ran: check them ' +
          'against the log tail, then retry.',
      )
    default:
      return kovoFault()
  }
}

/**
 * The ready envelope's line on the lab's Supabase: where it is, what it leaves out, and where each setting comes from, so
 * a finding that rests on a default can be traced to it.
 * @param {LabSupabase} supabase @returns {(import('./lab-vendors.mjs').VendorReport & { url: string, settings: SettingReport[] })[]}
 */
export function supabaseReports(supabase) {
  if (supabase.kind !== 'on') return []
  const { url, postgres, untested, notes, settings } = supabase
  const left = untested.length === 0 ? '' : `Not in the lab, so untested: ${untested.join(', ')}. `
  const note = `Supabase: Kovo runs Postgres ${postgres}, Auth, Storage and PostgREST at ${url}; its keys are ` +
    `KOVO_SUPABASE_* in .kovo/.env. ${notes.map(n => `${n}. `).join('')}${left}\`kovo guide supabase\` lists what no lab has of Supabase`
  return [{ vendor: SUPABASE_NAME, use: 'fake', decidedBy: 'kovo', untested, note, routes: [], url, settings }]
}
