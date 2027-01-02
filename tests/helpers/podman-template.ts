/**
 * How Podman 6 reads the id in an `inspect --format` template (test helper): `.ID` always works, `.Id` only as the plain
 * `{{.Id}}` action, which Podman rewrites. Every other form is refused with Podman's own words.
 */
export function refuseAsPodman(argv: readonly string[]): void {
  if (!argv.includes('inspect')) return
  const format = argv[argv.findIndex(arg => arg === '--format' || arg === '-f') + 1] ?? ''
  if (/\{\{[^{}]*\.Id\b/.test(format.replaceAll('{{.Id}}', '')))
    throw new Error(
      `Error: template: inspect:1:19: executing "inspect" at <.Id>: can't evaluate field Id in type interface {}`,
    )
}
