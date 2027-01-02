// A failed `compose up` as Kovo gets it: what Compose prints goes through the real `labCompose`.
import { labCompose } from '../../packages/cli/src/lab-repo-config.mjs'

/** @param {string} stderr @param {string} project @param {{ services: Record<string, object> }} model */
export function failedUpAnswer(stderr, project, model) {
  const engine = { compose: async () => ({ code: 1, stdout: '', stderr }) }
  const lab = { repo: '/no/such/app', project, args: ['-p', project], env: {} }
  return labCompose(engine, lab)(['up'], { model })
}
