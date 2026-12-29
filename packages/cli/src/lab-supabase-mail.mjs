// The app's own Supabase Auth mails: `auth.email.template.<name>` of `.kovo/lab.json`, as `supabase/config.toml` has them.
//
// Auth reads a template over HTTP. The Supabase CLI serves the files from its gateway; here a small service of the lab does
// (`supabase-templates`, on the image of the egress gate), so the gateway Kovo tests has no route a hosted project lacks.
// It runs only when the lab file names a file. The variables Auth gets are the CLI's own.
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join, posix } from 'node:path'
import { GATE_IMAGE } from './node-image.mjs'
import { repoFile } from './path-containment.mjs'

/**
 * @typedef {{ kind: 'standard' } | { kind: 'file', path: string, hash: string }} TemplateBody `standard`: the app sets only
 *   the subject; `path`: repo-relative, links followed; `hash`: of its content
 * @typedef {{ name: string, subject: string | null, body: TemplateBody }} EmailTemplate null: Supabase's own subject
 */

/** The mails of `[auth.email.template.<name>]` (`EMAIL_TEMPLATE_NAMES` in the Supabase CLI). */
const TEMPLATE_NAMES = Object.freeze(['invite', 'confirmation', 'recovery', 'magic_link', 'email_change', 'reauthentication'])
const TEMPLATE_KEYS = Object.freeze(['subject', 'contentPath'])

export const TEMPLATES_SERVICE = 'supabase-templates'
/** The CLI's own port for them. */
const TEMPLATES_PORT = 8088
/** Where the repo's template files are mounted, each at its repo path. */
const TEMPLATES_DIR = '/templates'
/** A hash of the files, so a boot after an edit makes both containers anew: Auth keeps a template it has read. */
const TEMPLATES_LABEL = 'sh.kovo.lab-supabase-templates'

const isObject = v => v !== null && typeof v === 'object' && !Array.isArray(v)

/**
 * `supabase.auth.email.template`, checked against the repo. @param {string} repo host path @param {string} dir the
 *   `supabase` folder, repo-relative: a path is read from the folder that holds it, as the CLI does @param {unknown} raw
 * @returns {{ kind: 'templates', templates: EmailTemplate[], settings: import('./lab-supabase-config.mjs').SettingReport[] }
 *   | { kind: 'invalid', why: string }}
 */
export function readEmailTemplates(repo, dir, raw) {
  const invalid = why => ({ kind: /** @type {const} */ ('invalid'), why: `.auth.email.template${why}` })
  if (!isObject(raw)) return invalid(' must be an object of mails by name')
  /** @type {EmailTemplate[]} */
  const templates = []
  /** @type {import('./lab-supabase-config.mjs').SettingReport[]} */
  const settings = []
  for (const [name, value] of Object.entries(raw)) {
    if (!TEMPLATE_NAMES.includes(name))
      return invalid(
        ` has ${JSON.stringify(name)}; it takes ${TEMPLATE_NAMES.join(', ')}. List any other mail in \`supabase.unmapped\` instead`,
      )
    if (!isObject(value)) return invalid(`.${name} must be an object`)
    const unknown = Object.keys(value).find(k => !TEMPLATE_KEYS.includes(k))
    if (unknown !== undefined) return invalid(`.${name} has "${unknown}"; a mail takes ${TEMPLATE_KEYS.join(', ')}`)
    const { subject = null, contentPath } = value
    if (subject === null && contentPath === undefined) return invalid(`.${name} needs \`subject\`, \`contentPath\` or both`)
    if (subject !== null && !(typeof subject === 'string' && /^.*\S.*$/.test(subject)))
      return invalid(`.${name}.subject must be one line of text`)
    /** @type {TemplateBody} */
    let body = { kind: 'standard' }
    if (contentPath !== undefined) {
      if (typeof contentPath !== 'string') return invalid(`.${name}.contentPath must be the path of a file`)
      const wanted = posix.join(posix.dirname(dir), contentPath)
      const file = repoFile(repo, wanted)
      if (file.kind === 'outside') return invalid(`.${name}.contentPath names ${contentPath}, which leads out of the repo`)
      if (file.kind === 'missing')
        return invalid(
          `.${name}.contentPath names ${contentPath}, which is not a file in the repo: Kovo looked for ${wanted} (the path ` +
            'starts at the folder that holds the supabase folder, as in config.toml)',
        )
      const hash = createHash('sha256').update(readFileSync(join(repo, file.path))).digest('hex')
      body = { kind: 'file', path: file.path, hash }
    }
    templates.push({ name, subject, body })
    settings.push({ name: `auth.email.template.${name}`, value, from: 'lab.json' })
  }
  return { kind: 'templates', templates, settings }
}

/**
 * What Auth reads them from, as the CLI sets it. @param {EmailTemplate[]} templates @returns {Record<string, string>}
 *   not escaped for compose yet
 */
export function templateVariables(templates) {
  return Object.fromEntries(templates.flatMap(({ name, subject, body }) => [
    ...(body.kind === 'file'
      ? [[`GOTRUE_MAILER_TEMPLATES_${name.toUpperCase()}`, `http://${TEMPLATES_SERVICE}:${TEMPLATES_PORT}/email/${name}.html`]]
      : []),
    ...(subject === null ? [] : [[`GOTRUE_MAILER_SUBJECTS_${name.toUpperCase()}`, subject]]),
  ]))
}

/** Hands Auth the files, read once at its start. One it cannot read ends it: Auth would send the standard mail without a word. */
export const TEMPLATES_SCRIPT = `
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
const pages = new Map()
for (const [name, path] of Object.entries(JSON.parse(process.env.TEMPLATES))) {
  try {
    pages.set('/email/' + name + '.html', readFileSync(path))
  } catch (error) {
    console.error('kovo error: the ' + name + ' mail template cannot be read: ' + error.message)
    process.exit(1)
  }
}
createServer((req, res) => {
  const page = pages.get(req.url)
  res.writeHead(page === undefined ? 404 : 200, { 'content-type': 'text/html; charset=utf-8' })
  res.end(page)
}).listen(${TEMPLATES_PORT}, () => console.log('kovo: serving the mail templates'))
`

/**
 * The service that hands Auth the files, or none when no mail has one.
 * @param {EmailTemplate[]} templates
 * @param {{ mounted: (path: string, target: string) => object, literal: (text: string) => string }} lab `mounted`: what a
 *   service needs to read a file of the repo at `target`
 * @returns {{ kind: 'none' } | { kind: 'service', labels: Record<string, string>, service: Record<string, any>, health: string[] }}
 *   `labels`: for Auth too; `service`: without the settings every service of the stack has
 */
export function templatesService(templates, { mounted, literal }) {
  const files = templates.flatMap(({ name, body }) => (body.kind === 'file' ? [{ name, ...body }] : []))
  if (files.length === 0) return { kind: 'none' }
  const target = path => posix.join(TEMPLATES_DIR, path)
  const hash = createHash('sha256').update(JSON.stringify(files.map(f => [f.name, f.hash]))).digest('hex')
  const labels = { [TEMPLATES_LABEL]: hash }
  return {
    kind: 'service',
    labels,
    service: {
      image: GATE_IMAGE,
      // Node as PID 1 ignores the signal that stops it.
      init: true,
      labels,
      cap_add: ['DAC_OVERRIDE'],
      volumes: [...new Set(files.map(f => f.path))].map(path => mounted(path, target(path))),
      entrypoint: ['node', '--input-type=module', '-e', literal(TEMPLATES_SCRIPT)],
      environment: { TEMPLATES: literal(JSON.stringify(Object.fromEntries(files.map(f => [f.name, target(f.path)])))) },
    },
    health: ['CMD', 'node', '-e', `fetch('http://127.0.0.1:${TEMPLATES_PORT}/').then(()=>process.exit(0),()=>process.exit(1))`],
  }
}
