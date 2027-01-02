import { isLabProject } from '../../domain/project-inputs.ts'
import { useState } from 'react'
import { updateProjectLabConfigAction } from '../../actions.ts'
import { labConfigSchema, legacyLabSeedCommandMigration } from '../../domain.ts'
import { FormError, useAction } from '../common.tsx'
import { Badge } from '../ui/badge.tsx'
import { Button } from '../ui/button.tsx'
import { Card, CardBody, CardFooter, CardHeader } from '../ui/card.tsx'
import { Checkbox } from '../ui/checkbox.tsx'
import { Disclosure, DisclosureContent, DisclosureTrigger } from '../ui/disclosure.tsx'
import { Input, Textarea } from '../ui/input.tsx'
import type { ProjectLoaderData } from './types.ts'

interface Props {
  data: ProjectLoaderData
}

export function formatLabEnv(env: Record<string, string> | undefined): string {
  if (!env) return ''
  return Object.entries(env)
    .map(([k, v]) => `${k}=${v}`)
    .join('\n')
}

/** Splits KEY=VALUE lines (or a JSON object); key/value rules are enforced by `labConfigSchema`. */
export function parseLabEnv(raw: string): Record<string, unknown> | undefined {
  const trimmed = raw.trim()
  if (!trimmed) return undefined
  if (trimmed.startsWith('{')) {
    const parsed = JSON.parse(trimmed) as unknown
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Environment variables JSON must be an object of KEY: value strings.')
    }
    return Object.keys(parsed).length > 0 ? (parsed as Record<string, unknown>) : undefined
  }
  const out: Record<string, string> = {}
  for (const rawLine of trimmed.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith('#')) continue
    const eq = line.indexOf('=')
    if (eq <= 0) {
      throw new Error(`Invalid environment line "${line}". Expected KEY=VALUE or JSON object.`)
    }
    out[line.slice(0, eq).trim()] = line.slice(eq + 1)
  }
  return Object.keys(out).length > 0 ? out : undefined
}

export function ProjectLabTab({ data }: Props) {
  const { project, localLabEnvEnabled } = data
  const labAllowed = isLabProject(project) && localLabEnvEnabled

  const [labEnabled, setLabEnabled] = useState(() => Boolean(project.labConfig?.enabled))
  const [labComposeFile, setLabComposeFile] = useState(
    () => project.labConfig?.dockerComposeFile ?? '',
  )
  const [labServicesJson, setLabServicesJson] = useState(() =>
    project.labConfig?.services?.length ? JSON.stringify(project.labConfig.services) : '',
  )
  const [labSeedRecipe, setLabSeedRecipe] = useState(() => project.labConfig?.seedRecipe ?? '')
  const seedMigration = legacyLabSeedCommandMigration(project.labConfig)
  const [labHealthPath, setLabHealthPath] = useState(() => project.labConfig?.healthPath ?? '/')
  const [labInternalPort, setLabInternalPort] = useState(() =>
    project.labConfig?.internalPort ? String(project.labConfig.internalPort) : '8080',
  )
  const [labRepo, setLabRepo] = useState(() => project.labConfig?.repo ?? '')
  const [labStartCommand, setLabStartCommand] = useState(
    () => project.labConfig?.startCommand ?? '',
  )
  const [labDockerfile, setLabDockerfile] = useState(() => project.labConfig?.dockerfile ?? '')
  const [labImage, setLabImage] = useState(() => project.labConfig?.image ?? '')
  const [labEnvText, setLabEnvText] = useState(() => formatLabEnv(project.labConfig?.env))
  const [labMemoryLimit, setLabMemoryLimit] = useState(() => project.labConfig?.memoryLimit ?? '')
  const [labCpus, setLabCpus] = useState(() => project.labConfig?.cpus ?? '')
  const [labPidsLimit, setLabPidsLimit] = useState(() =>
    project.labConfig?.pidsLimit ? String(project.labConfig.pidsLimit) : '',
  )
  const [labNotice, setLabNotice] = useState('')

  const labAction = useAction()
  function resetLabFields() {
    setLabEnabled(false)
    setLabComposeFile('')
    setLabServicesJson('')
    setLabSeedRecipe('')
    setLabHealthPath('/')
    setLabInternalPort('8080')
    setLabRepo('')
    setLabStartCommand('')
    setLabDockerfile('')
    setLabImage('')
    setLabEnvText('')
    setLabMemoryLimit('')
    setLabCpus('')
    setLabPidsLimit('')
  }

  const labRunnerForm = (
    <Card className="overflow-hidden border-line">
      <form
        onSubmit={event => {
          event.preventDefault()
          setLabNotice('')
          const optional = (value: string) => value.trim() || undefined
          const optionalNumber = (value: string) =>
            value.trim() ? Number(value.trim()) : undefined
          let candidate: Record<string, unknown>
          try {
            const servicesTrimmed = labServicesJson.trim()
            candidate = {
              // Spread the stored config first so fields this form does not render
              // (timeouts, allowPublicRegistryDeps opt-out) survive a save.
              ...project.labConfig,
              enabled: labEnabled,
              repo: optional(labRepo),
              startCommand: optional(labStartCommand),
              dockerfile: optional(labDockerfile),
              dockerComposeFile: optional(labComposeFile),
              image: optional(labImage),
              env: parseLabEnv(labEnvText),
              memoryLimit: optional(labMemoryLimit),
              cpus: optional(labCpus),
              pidsLimit: optionalNumber(labPidsLimit),
              services: servicesTrimmed ? (JSON.parse(servicesTrimmed) as unknown) : undefined,
              seedRecipe: optional(labSeedRecipe),
              // A persisted legacy shell seed command is retired: saving drops it (never re-submitted).
              seedCommand: undefined,
              // Runtime telemetry is retired: saving drops any stored values.
              iastEnabled: undefined,
              iastRuntime: undefined,
              healthPath: optional(labHealthPath),
              internalPort: optionalNumber(labInternalPort),
            }
          } catch (err) {
            void labAction.submit(async () => {
              throw new Error(err instanceof Error ? err.message : 'Invalid lab configuration.')
            })
            return
          }
          const parsed = labConfigSchema.safeParse(candidate)
          if (!parsed.success) {
            const issue = parsed.error.issues[0]
            const message = issue
              ? `${issue.path.join('.') || 'labConfig'}: ${issue.message}`
              : 'Invalid lab configuration.'
            void labAction.submit(async () => {
              throw new Error(message)
            })
            return
          }
          void labAction.submit(
            () =>
              updateProjectLabConfigAction({
                data: {
                  requestId: crypto.randomUUID(),
                  projectId: project.id,
                  labConfig: parsed.data,
                },
              }),
            () => setLabNotice('Lab runner settings saved.'),
          )
        }}
      >
        <CardHeader className="items-center py-2.5">
          <span className="text-[13px] font-semibold text-fg">Local lab runner</span>
          <Badge
            variant={labAllowed ? (labEnabled ? 'ok' : 'accent') : 'neutral'}
            className={!labAllowed ? 'bg-sunk' : undefined}
            title={labAllowed ? undefined : 'The local lab runner is not enabled on this server'}
          >
            {labAllowed ? (labEnabled ? 'Lab enabled' : 'Lab ready') : 'Unavailable on this server'}
          </Badge>
        </CardHeader>
        <CardBody className="grid gap-3 py-3.5">
          <p className="m-0 text-[12px] text-fg-subtle">
            Isolated local Docker target stack.
            {!labAllowed && <span> The lab runner is not enabled on this server.</span>}
          </p>
          {labNotice && (
            <p
              role="status"
              className="m-0 flex items-center gap-2 rounded-[7px] border border-line bg-sunk px-3 py-[7px] text-[12.5px] text-fg-muted"
            >
              {labNotice}
            </p>
          )}
          <label className="inline-flex cursor-pointer select-none items-center gap-[7px] text-[12.5px] font-normal text-fg-muted">
            <Checkbox
              checked={labEnabled}
              disabled={!labAllowed || labAction.pending}
              aria-label="Enable local lab"
              onCheckedChange={checked => setLabEnabled(Boolean(checked))}
            />
            <span>Enable local lab</span>
          </label>
          <div className="grid grid-cols-1 items-start gap-2.5 sm:grid-cols-2">
            <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
              Docker Compose file
              <Input
                className="w-full font-mono text-[12px]"
                name="dockerComposeFile"
                value={labComposeFile}
                disabled={!labAllowed || labAction.pending}
                onChange={e => setLabComposeFile(e.target.value)}
                placeholder="docker-compose.lab.yml"
              />
            </label>
            <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
              Seed recipe
              <Input
                className="w-full font-mono text-[12px]"
                name="seedRecipe"
                value={labSeedRecipe}
                disabled={!labAllowed || labAction.pending}
                onChange={e => setLabSeedRecipe(e.target.value)}
                placeholder="seed-recipe.json"
                aria-describedby="lab-seed-recipe-note"
              />
              <span id="lab-seed-recipe-note" className="font-normal text-fg-subtle">
                Starting the lab does not create test accounts. Run <code>kovo seed apply</code>{' '}
                with this recipe to create them.
              </span>
            </label>
          </div>
          {seedMigration && (
            <p
              role="alert"
              data-code={seedMigration.code}
              className="m-0 rounded-[7px] border border-line bg-sunk px-3 py-[7px] text-[12.5px] text-fg-muted"
            >
              {seedMigration.guidance}
            </p>
          )}
          <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
            Services (JSON)
            <Textarea
              className="w-full font-mono text-[12px]"
              name="services"
              rows={3}
              value={labServicesJson}
              disabled={!labAllowed || labAction.pending}
              onChange={e => setLabServicesJson(e.target.value)}
              placeholder='[{"name":"app","internalPort":8080},{"name":"postgres"}]'
            />
          </label>
          <div className="grid grid-cols-1 items-start gap-2.5 sm:grid-cols-2">
            <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
              Health path
              <Input
                className="w-full font-mono text-[12px]"
                name="healthPath"
                value={labHealthPath}
                disabled={!labAllowed || labAction.pending}
                onChange={e => setLabHealthPath(e.target.value)}
                placeholder="/"
              />
            </label>
            <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
              Internal port
              <Input
                className="w-full tabular-nums"
                name="internalPort"
                type="number"
                min={1}
                max={65535}
                value={labInternalPort}
                disabled={!labAllowed || labAction.pending}
                onChange={e => setLabInternalPort(e.target.value)}
              />
            </label>
          </div>
          <Disclosure className="border-t border-line pt-2.5">
            <DisclosureTrigger className="px-0 py-0.5 text-[12px] font-medium text-fg-muted hover:bg-transparent hover:text-fg">
              <span>Advanced lab settings</span>
            </DisclosureTrigger>
            <DisclosureContent className="grid gap-3 pt-2.5">
              <div className="grid grid-cols-1 items-start gap-2.5 sm:grid-cols-2">
                <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                  Repository
                  <Input
                    className="w-full font-mono text-[12px]"
                    name="repo"
                    value={labRepo}
                    disabled={!labAllowed || labAction.pending}
                    onChange={e => setLabRepo(e.target.value)}
                    placeholder="owner/repo"
                    maxLength={200}
                  />
                </label>
                <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                  Start command
                  <Input
                    className="w-full font-mono text-[12px]"
                    name="startCommand"
                    value={labStartCommand}
                    disabled={!labAllowed || labAction.pending}
                    onChange={e => setLabStartCommand(e.target.value)}
                    placeholder="npm start"
                    maxLength={500}
                  />
                </label>
              </div>
              <div className="grid grid-cols-1 items-start gap-2.5 sm:grid-cols-2">
                <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                  Dockerfile
                  <Input
                    className="w-full font-mono text-[12px]"
                    name="dockerfile"
                    value={labDockerfile}
                    disabled={!labAllowed || labAction.pending}
                    onChange={e => setLabDockerfile(e.target.value)}
                    placeholder="Dockerfile"
                    maxLength={300}
                  />
                </label>
                <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                  Base image
                  <Input
                    className="w-full font-mono text-[12px]"
                    name="image"
                    value={labImage}
                    disabled={!labAllowed || labAction.pending}
                    onChange={e => setLabImage(e.target.value)}
                    placeholder="node:24-bookworm-slim"
                    maxLength={300}
                  />
                </label>
              </div>
              <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                Environment variables (KEY=VALUE or JSON; stored values show as ******** and are
                kept)
                <Textarea
                  className="w-full font-mono text-[12px]"
                  name="env"
                  rows={3}
                  value={labEnvText}
                  disabled={!labAllowed || labAction.pending}
                  onChange={e => setLabEnvText(e.target.value)}
                  placeholder={'NODE_ENV=test\nPORT=8080'}
                />
              </label>
              <div className="grid grid-cols-1 items-start gap-2.5 sm:grid-cols-3">
                <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                  Memory limit
                  <Input
                    className="w-full font-mono text-[12px]"
                    name="memoryLimit"
                    value={labMemoryLimit}
                    disabled={!labAllowed || labAction.pending}
                    onChange={e => setLabMemoryLimit(e.target.value)}
                    placeholder="512m"
                    maxLength={32}
                  />
                </label>
                <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                  CPUs
                  <Input
                    className="w-full font-mono text-[12px]"
                    name="cpus"
                    value={labCpus}
                    disabled={!labAllowed || labAction.pending}
                    onChange={e => setLabCpus(e.target.value)}
                    placeholder="1.0"
                    maxLength={16}
                  />
                </label>
                <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                  PIDs limit
                  <Input
                    className="w-full tabular-nums"
                    name="pidsLimit"
                    type="number"
                    min={16}
                    max={1024}
                    value={labPidsLimit}
                    disabled={!labAllowed || labAction.pending}
                    onChange={e => setLabPidsLimit(e.target.value)}
                    placeholder="256"
                  />
                </label>
              </div>
            </DisclosureContent>
          </Disclosure>
          <FormError error={labAction.error} />
        </CardBody>
        <CardFooter className="justify-between py-2.5">
          <Button
            type="button"
            variant="ghost"
            className="data-[slot=button]:text-danger data-[slot=button]:hover:bg-danger-soft data-[slot=button]:hover:text-danger"
            disabled={!labAllowed || labAction.pending || !project.labConfig}
            onClick={() => {
              setLabNotice('')
              void labAction.submit(
                () =>
                  updateProjectLabConfigAction({
                    data: {
                      requestId: crypto.randomUUID(),
                      projectId: project.id,
                      labConfig: null,
                    },
                  }),
                () => {
                  resetLabFields()
                  setLabNotice('Lab configuration cleared.')
                },
              )
            }}
          >
            Reset / Clear lab config
          </Button>
          <Button type="submit" variant="default" disabled={!labAllowed || labAction.pending}>
            Save lab settings
          </Button>
        </CardFooter>
      </form>
    </Card>
  )

  return (
    <section aria-label="Local lab runner">
      {isLabProject(project) ? (
        labRunnerForm
      ) : (
        <p className="m-0 text-[12px] leading-[18px] text-fg-subtle">
          The lab runner needs a site on this computer. Change the sites in Edit project first.
        </p>
      )}
    </section>
  )
}
