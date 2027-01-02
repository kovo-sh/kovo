// @ts-check
// Which addresses can be an app on this computer. The server scans nothing else, so setup keeps no other URL.
import { isLoopbackHostname } from './util.mjs'

const LABEL = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/

/**
 * Loopback, a `*.localhost` name or a one-label container name. Mirrors `isScanTargetOrigin` in src/domain/project-inputs.ts (this
 * zero-dependency package cannot import src/); tests/cli-live-target.test.ts pins the two rules equal.
 * @param {string} origin with its scheme
 */
export function isLabOrigin(origin) {
  if (!URL.canParse(origin)) return false
  const url = new URL(origin)
  if (!/^https?:$/.test(url.protocol) || url.username || url.password || url.pathname !== '/' || url.search || url.hash) return false
  if (isLoopbackHostname(url.hostname)) return true
  // A cloud metadata name has one label too, but is never a lab.
  if (/^[\d.]+$/.test(url.hostname) || url.hostname === 'metadata') return false
  const labels = url.hostname.split('.')
  return (labels.length === 1 || labels.at(-1) === 'localhost') && labels.every(label => LABEL.test(label))
}

/**
 * Whether a project of the server is a lab: every address it starts from is one. Mirrors `isLabProject` in src/domain/project-inputs.ts.
 * @param {any} project a row of `workspaceData`, or the `project` of `projectData`
 */
export const isLabProject = project =>
  Array.isArray(project?.seeds) && project.seeds.every((/** @type {unknown} */ seed) => typeof seed === 'string' && isLabOrigin(seed))
