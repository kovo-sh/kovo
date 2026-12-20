import { useRef, useState } from 'react'
import { addProjectAsset, updateProjectAssetAction } from '../../actions.ts'
import { FormError, type useAction } from '../common.tsx'
import { Icon } from '../run/icons.tsx'
import { Button } from '../ui/button.tsx'
import { Checkbox } from '../ui/checkbox.tsx'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '../ui/dialog.tsx'
import { Input } from '../ui/input.tsx'
import type { ProjectLoaderData } from './types.ts'
import { safeHost } from './types.ts'

type InventoryAction = ReturnType<typeof useAction>
type InventoryAsset = ProjectLoaderData['assets'][number]

/** Edit-host payload: `thirdParty` rides only when the operator changed it, so a no-op/label save never pins a discovery row. */
function editHostPatch(
  target: { thirdParty?: boolean },
  edit: { origin: string; source: string; thirdParty: boolean },
) {
  return {
    origin: edit.origin.trim(),
    source: edit.source.trim() || 'Manual entry',
    ...(edit.thirdParty !== Boolean(target.thirdParty) ? { thirdParty: edit.thirdParty } : {}),
  }
}

/** Add-host form: owns the candidate host fields, which only this dialog reads. */
export function AddHostDialog({
  project,
  addHostOpen,
  setAddHostOpen,
  inventoryAction,
  setNotice,
}: {
  project: ProjectLoaderData['project']
  addHostOpen: boolean
  setAddHostOpen: (open: boolean) => void
  inventoryAction: InventoryAction
  setNotice: (notice: string) => void
}) {
  const addHostInputRef = useRef<HTMLInputElement | null>(null)
  const [candidateOrigin, setCandidateOrigin] = useState('')
  const [candidateSource, setCandidateSource] = useState('')
  const [candidateThirdParty, setCandidateThirdParty] = useState(false)
  const [candidateIncludeSubdomains, setCandidateIncludeSubdomains] = useState(false)

  function resetAddHostForm() {
    setCandidateOrigin('')
    setCandidateSource('')
    setCandidateThirdParty(false)
    setCandidateIncludeSubdomains(false)
  }

  return (
    <Dialog
      open={addHostOpen}
      closeOnEscape={!inventoryAction.pending}
      onOpenChange={nextOpen => {
        if (!nextOpen && !inventoryAction.pending) {
          setAddHostOpen(false)
        }
      }}
    >
      <DialogContent
        initialFocus={addHostInputRef}
        className="flex max-h-[calc(100vh-56px)] max-w-[560px] flex-col overflow-hidden p-0"
      >
        <form
          className="flex min-h-0 flex-1 flex-col"
          onSubmit={event => {
            event.preventDefault()
            void inventoryAction.submit(
              () =>
                addProjectAsset({
                  data: {
                    requestId: crypto.randomUUID(),
                    projectId: project.id,
                    origin: candidateOrigin,
                    source: candidateSource.trim() || 'Manual entry',
                    thirdParty: candidateThirdParty,
                    includeSubdomains:
                      project.environment === 'public' &&
                      !candidateThirdParty &&
                      candidateIncludeSubdomains,
                  },
                }),
              () => {
                resetAddHostForm()
                setAddHostOpen(false)
                setNotice('Added host to project inventory.')
              },
            )
          }}
        >
          <DialogHeader className="flex-row items-center justify-between gap-2.5 border-b border-line bg-raise px-4 py-2.5">
            <DialogTitle className="text-[13px] font-semibold text-fg">Add host</DialogTitle>
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="size-[26px]"
              disabled={inventoryAction.pending}
              onClick={() => setAddHostOpen(false)}
              aria-label="Close"
            >
              <Icon name="close" size={14} />
            </Button>
          </DialogHeader>
          <DialogBody className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto p-4">
            <div className="grid grid-cols-1 items-start gap-2.5 sm:grid-cols-2">
              <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                Host
                <Input
                  ref={addHostInputRef}
                  className="w-full"
                  name="origin"
                  value={candidateOrigin}
                  onChange={e => setCandidateOrigin(e.target.value)}
                  placeholder="docs.example.com"
                  required
                />
              </label>
              <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                Source (optional)
                <Input
                  className="w-full"
                  name="source"
                  value={candidateSource}
                  onChange={e => setCandidateSource(e.target.value)}
                  placeholder="Manual entry"
                  maxLength={160}
                />
              </label>
            </div>
            <label className="inline-flex cursor-pointer select-none items-center gap-[7px] text-[12.5px] font-normal text-fg-muted">
              <Checkbox
                name="thirdParty"
                checked={candidateThirdParty}
                aria-label="Third-party service"
                onCheckedChange={checked => {
                  const next = Boolean(checked)
                  setCandidateThirdParty(next)
                  if (next) setCandidateIncludeSubdomains(false)
                }}
              />
              <span>Third-party service</span>
            </label>
            {project.environment === 'public' && !candidateThirdParty && (
              <div className="grid gap-1">
                <label className="inline-flex cursor-pointer select-none items-center gap-[7px] text-[12.5px] font-normal text-fg-muted">
                  <Checkbox
                    name="includeSubdomains"
                    checked={candidateIncludeSubdomains}
                    aria-label="Include subdomains (*.domain)"
                    onCheckedChange={checked => setCandidateIncludeSubdomains(Boolean(checked))}
                  />
                  <span>
                    Include subdomains (<code className="font-mono text-[12px]">*.domain</code>)
                  </span>
                </label>
                <span
                  className="text-[11.5px] text-fg-subtle"
                  title="Uses passive Certificate Transparency logs and live DNS during initial discovery"
                >
                  Automatically discovers first-party subdomains before scanning. Third-party hosted
                  services stay unchecked until you explicitly approve them.
                </span>
              </div>
            )}
            <FormError error={inventoryAction.error} />
          </DialogBody>
          <DialogFooter>
            <Button
              type="button"
              variant="ghost"
              disabled={inventoryAction.pending}
              onClick={() => setAddHostOpen(false)}
            >
              Cancel
            </Button>
            <Button type="submit" variant="default" disabled={inventoryAction.pending}>
              {inventoryAction.pending ? 'Adding…' : 'Add to project'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

export function EditHostDialog({
  project,
  assetToEdit,
  setAssetToEdit,
  editOrigin,
  setEditOrigin,
  editSource,
  setEditSource,
  editThirdParty,
  setEditThirdParty,
  inventoryAction,
  setNotice,
}: {
  project: ProjectLoaderData['project']
  assetToEdit: InventoryAsset | null
  setAssetToEdit: (asset: InventoryAsset | null) => void
  editOrigin: string
  setEditOrigin: (origin: string) => void
  editSource: string
  setEditSource: (source: string) => void
  editThirdParty: boolean
  setEditThirdParty: (thirdParty: boolean) => void
  inventoryAction: InventoryAction
  setNotice: (notice: string) => void
}) {
  return (
    <Dialog
      open={Boolean(assetToEdit)}
      closeOnEscape={!inventoryAction.pending}
      onOpenChange={nextOpen => {
        if (!nextOpen && !inventoryAction.pending) setAssetToEdit(null)
      }}
    >
      <DialogContent className="flex max-h-[calc(100vh-56px)] max-w-[480px] flex-col overflow-hidden p-0">
        {assetToEdit && (
          <form
            className="flex min-h-0 flex-1 flex-col"
            onSubmit={event => {
              event.preventDefault()
              const target = assetToEdit
              void inventoryAction.submit(
                () =>
                  updateProjectAssetAction({
                    data: {
                      requestId: crypto.randomUUID(),
                      projectId: project.id,
                      assetId: target.id,
                      ...editHostPatch(target, {
                        origin: editOrigin,
                        source: editSource,
                        thirdParty: editThirdParty,
                      }),
                    },
                  }),
                updated => {
                  setAssetToEdit(null)
                  setNotice(`Updated host ${safeHost(updated.origin) || updated.origin}.`)
                },
              )
            }}
          >
            <DialogHeader className="flex-row items-center justify-between gap-2.5 border-b border-line bg-raise px-4 py-2.5">
              <DialogTitle className="text-[13px] font-semibold text-fg">Edit host</DialogTitle>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                className="size-[26px]"
                disabled={inventoryAction.pending}
                onClick={() => setAssetToEdit(null)}
                aria-label="Close"
              >
                <Icon name="close" size={14} />
              </Button>
            </DialogHeader>
            <DialogBody className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto p-4">
              <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                Host
                <Input
                  className="w-full font-mono text-[12px]"
                  name="editAssetOrigin"
                  value={editOrigin}
                  onChange={e => setEditOrigin(e.target.value)}
                  required
                  disabled={inventoryAction.pending}
                />
              </label>
              <label className="grid gap-1 text-[12px] font-medium text-fg-muted">
                Source
                <Input
                  className="w-full"
                  name="editAssetSource"
                  value={editSource}
                  onChange={e => setEditSource(e.target.value)}
                  maxLength={160}
                  required
                  disabled={inventoryAction.pending}
                />
              </label>
              <label className="inline-flex cursor-pointer select-none items-center gap-[7px] text-[12.5px] font-normal text-fg-muted">
                <Checkbox
                  name="editAssetThirdParty"
                  checked={editThirdParty}
                  disabled={inventoryAction.pending}
                  aria-label="Third-party service"
                  onCheckedChange={checked => setEditThirdParty(Boolean(checked))}
                />
                <span>Third-party service</span>
              </label>
              <FormError error={inventoryAction.error} />
            </DialogBody>
            <DialogFooter>
              <Button
                type="button"
                variant="ghost"
                disabled={inventoryAction.pending}
                onClick={() => setAssetToEdit(null)}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                variant="default"
                disabled={inventoryAction.pending || !editOrigin.trim() || !editSource.trim()}
              >
                {inventoryAction.pending ? 'Saving…' : 'Save changes'}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}

export function DeleteHostDialog({
  assetToDelete,
  setAssetToDelete,
  onDeleteAsset,
  inventoryAction,
  setNotice,
}: {
  assetToDelete: InventoryAsset | null
  setAssetToDelete: (asset: InventoryAsset | null) => void
  onDeleteAsset: (assetId: string) => Promise<unknown>
  inventoryAction: InventoryAction
  setNotice: (notice: string) => void
}) {
  return (
    <Dialog
      open={Boolean(assetToDelete)}
      closeOnEscape={!inventoryAction.pending}
      onOpenChange={nextOpen => {
        if (!nextOpen && !inventoryAction.pending) setAssetToDelete(null)
      }}
    >
      <DialogContent
        role="alertdialog"
        className="flex max-h-[calc(100vh-56px)] max-w-[440px] flex-col overflow-hidden p-0"
      >
        {assetToDelete && (
          <>
            <DialogHeader className="flex-row items-center justify-between gap-2.5 border-b border-line bg-raise px-4 py-2.5">
              <DialogTitle className="inline-flex items-center gap-2 text-[13px] font-semibold text-fg">
                <Icon name="trash" size={15} className="text-danger" />
                <span>Delete host</span>
              </DialogTitle>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                className="size-[26px]"
                disabled={inventoryAction.pending}
                onClick={() => setAssetToDelete(null)}
                aria-label="Close"
              >
                <Icon name="close" size={14} />
              </Button>
            </DialogHeader>
            <DialogBody className="flex min-h-0 flex-1 flex-col gap-3.5 overflow-y-auto p-4">
              <DialogDescription className="text-[12.5px] leading-5 text-fg-muted">
                Remove{' '}
                <strong className="font-mono font-semibold text-fg">
                  {safeHost(assetToDelete.origin)}
                </strong>{' '}
                from this project&apos;s inventory and default scan scope? Existing runs keep their
                historical records.
              </DialogDescription>
              <FormError error={inventoryAction.error} />
            </DialogBody>
            <DialogFooter>
              <Button
                type="button"
                variant="ghost"
                disabled={inventoryAction.pending}
                onClick={() => setAssetToDelete(null)}
              >
                Cancel
              </Button>
              <Button
                type="button"
                variant="default"
                className="data-[slot=button]:bg-danger data-[slot=button]:text-white data-[slot=button]:hover:bg-danger hover:brightness-[1.08]"
                disabled={inventoryAction.pending}
                onClick={() => {
                  const target = assetToDelete
                  void inventoryAction.submit(
                    () => onDeleteAsset(target.id),
                    () => {
                      setAssetToDelete(null)
                      setNotice(`Removed ${safeHost(target.origin)} from project inventory.`)
                    },
                  )
                }}
              >
                <Icon name="trash" size={13} />
                {inventoryAction.pending ? 'Deleting…' : 'Delete host'}
              </Button>
            </DialogFooter>
          </>
        )}
      </DialogContent>
    </Dialog>
  )
}

export function BulkDeleteHostsDialog({
  bulkDeleteOpen,
  setBulkDeleteOpen,
  selectedCount,
  selectedAssets,
  inventoryAction,
  handleBulkRemove,
}: {
  bulkDeleteOpen: boolean
  setBulkDeleteOpen: (open: boolean) => void
  selectedCount: number
  selectedAssets: readonly InventoryAsset[]
  inventoryAction: InventoryAction
  handleBulkRemove: () => void
}) {
  return (
    <Dialog
      open={bulkDeleteOpen && selectedCount > 0}
      closeOnEscape={!inventoryAction.pending}
      onOpenChange={nextOpen => {
        if (!nextOpen && !inventoryAction.pending) setBulkDeleteOpen(false)
      }}
    >
      <DialogContent
        role="alertdialog"
        className="flex max-h-[calc(100vh-56px)] max-w-[460px] flex-col overflow-hidden p-0"
      >
        <DialogHeader className="flex-row items-center justify-between gap-2.5 border-b border-line bg-raise px-4 py-2.5">
          <DialogTitle className="inline-flex items-center gap-2 text-[13px] font-semibold text-fg">
            <Icon name="trash" size={15} className="text-danger" />
            <span>
              Remove {selectedCount} {selectedCount === 1 ? 'host' : 'hosts'}
            </span>
          </DialogTitle>
          <Button
            type="button"
            variant="ghost"
            size="icon"
            className="size-[26px]"
            disabled={inventoryAction.pending}
            onClick={() => setBulkDeleteOpen(false)}
            aria-label="Close"
          >
            <Icon name="close" size={14} />
          </Button>
        </DialogHeader>
        <DialogBody className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto p-4">
          <DialogDescription className="text-[12.5px] leading-5 text-fg-muted">
            Remove{' '}
            <strong className="font-semibold text-fg">
              {selectedCount} {selectedCount === 1 ? 'host' : 'hosts'}
            </strong>{' '}
            from this project&apos;s inventory and default scan scope? Existing runs keep their
            historical records.
          </DialogDescription>
          <ul className="m-0 list-disc space-y-0.5 pl-4 font-mono text-[12px] text-fg-muted">
            {selectedAssets.slice(0, 5).map(asset => (
              <li key={asset.id} className="truncate">
                {safeHost(asset.origin)}
              </li>
            ))}
            {selectedAssets.length > 5 && (
              <li className="list-none font-sans text-fg-subtle">
                +{selectedAssets.length - 5} more
              </li>
            )}
          </ul>
          <FormError error={inventoryAction.error} />
        </DialogBody>
        <DialogFooter>
          <Button
            type="button"
            variant="ghost"
            disabled={inventoryAction.pending}
            onClick={() => setBulkDeleteOpen(false)}
          >
            Cancel
          </Button>
          <Button
            type="button"
            variant="default"
            data-testid="confirm-bulk-remove"
            className="data-[slot=button]:bg-danger data-[slot=button]:text-white data-[slot=button]:hover:bg-danger hover:brightness-[1.08]"
            disabled={inventoryAction.pending}
            onClick={handleBulkRemove}
          >
            <Icon name="trash" size={13} />
            {inventoryAction.pending
              ? 'Removing…'
              : `Remove ${selectedCount} ${selectedCount === 1 ? 'host' : 'hosts'}`}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
