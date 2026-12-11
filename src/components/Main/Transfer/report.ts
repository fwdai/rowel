import type { TFunction } from 'i18next'
import type { TransferReport } from '@/api/across'
import { describeError, errorKind } from '@/api/errors'
import type { TransferMode } from '@/store'

/**
 * What became of a move or a copy into `lockbox`, as one notice: what went,
 * what did not and why (the first refusal speaks for the rest), and what is
 * now in both lockboxes because it could not leave this one.
 */
export const reportText = (
  report: TransferReport,
  mode: TransferMode,
  lockbox: string,
  t: TFunction
): string => {
  const stayed = report.failed.filter(failure => !failure.inBoth)
  const both = report.failed.filter(failure => failure.inBoth).length
  const said: string[] = []

  if (report.done.length > 0)
    said.push(
      mode === 'move'
        ? t('Moved to {{lockbox}}.', { lockbox })
        : t('Copied to {{lockbox}}.', { lockbox })
    )
  if (stayed.length > 0) {
    const count = stayed.length
    said.push(
      mode === 'move'
        ? t('{{count}} items could not be moved.', { count })
        : t('{{count}} items could not be copied.', { count })
    )
    const [first] = stayed
    said.push(
      errorKind(first.error) === 'vaultFull'
        ? t('{{lockbox}} has no room for those files (128 MB limit).', { lockbox })
        : describeError(first.error)
    )
  }
  if (both > 0)
    said.push(
      t('{{count}} items are now in both lockboxes: they could not be removed from this one.', {
        count: both
      })
    )
  return said.join(' ')
}
