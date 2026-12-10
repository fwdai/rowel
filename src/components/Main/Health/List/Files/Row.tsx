import { useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { describeError } from '@/api/errors'
import { revealFile, type PlaintextFinding, type PlaintextKind } from '@/api/plaintext'
import { bringIntoVault, showNotice } from '@/store'
import type { Kind } from '@/kinds/types'
import type { TKey } from '@/i18n'
import { tildify } from '@/utils/tildify'
import Button from '@/components/elements/Button'
import Note from '@/components/elements/Note'
import ItemRow from '../../../Body/List/Item/Row'
import { EnvGlyph, KeyGlyph, SshGlyph } from '../../../icons'
import MoveSheet from './MoveSheet'

// The tile each kind of file wears: the kind's own for what becomes an item,
// a key on the neutral tile for what is only reported.
const TILE: Record<PlaintextKind, { glyph: ReactNode; tint?: Kind['tint'] }> = {
  env: { glyph: <EnvGlyph size={16} />, tint: 'env' },
  ssh: { glyph: <SshGlyph size={16} />, tint: 'ssh' },
  aws: { glyph: <KeyGlyph size={16} /> },
  npmrc: { glyph: <KeyGlyph size={16} /> },
  netrc: { glyph: <KeyGlyph size={16} /> }
}

// What a file other than a `.env` holds; a `.env` says its variables' names.
const HOLDS: Record<Exclude<PlaintextKind, 'env'>, TKey> = {
  ssh: 'Private key with no passphrase',
  aws: 'AWS access key',
  npmrc: 'npm token',
  netrc: 'Login password'
}

// One file in the list: its path, what it holds, and the one thing to do
// about it — move a `.env` into the vault, import an SSH key, or show any
// other file where it is. A `.env` with a value over several lines is shown
// where it is too: `rowel run` could not read it once moved.
export default function Row({ finding, home }: { finding: PlaintextFinding; home: string }) {
  const { t } = useTranslation()
  const [moving, setMoving] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const movable = finding.kind === 'env' && finding.placeholders.length > 0

  const run = (action: () => Promise<unknown>) => {
    setBusy(true)
    setError(null)
    action()
      .catch(reason => setError(describeError(reason)))
      .finally(() => setBusy(false))
  }
  const importKey = () =>
    run(() => bringIntoVault(finding).then(() => showNotice(t('Imported into {{appName}}'))))
  const reveal = () => run(() => revealFile(finding.path))

  const note =
    finding.kind === 'ssh'
      ? t('Nothing serves this key from {{appName}} yet, so the file stays: removing it would break SSH.')
      : finding.kind === 'env' && !movable
        ? t('A value runs over several lines, which rowel run cannot read.')
        : null

  return (
    <div
      data-testid="plaintext-row"
      className="px-4 py-2.5 inset-shadow-hairline any-pointer-coarse:py-3.5"
    >
      <div className="flex items-center gap-3">
        <ItemRow
          glyph={TILE[finding.kind].glyph}
          tint={TILE[finding.kind].tint}
          title={tildify(finding.path, home)}
          sub={finding.kind === 'env' ? finding.names.join(', ') : t(HOLDS[finding.kind])}
        />
        {movable ? (
          <Button size="md" variant="pale" onClick={() => setMoving(true)} testid="plaintext-move-open">
            {t('Move into {{appName}}')}
          </Button>
        ) : finding.kind === 'ssh' ? (
          <Button size="md" variant="pale" loading={busy} onClick={importKey} testid="plaintext-import">
            {t('Import')}
          </Button>
        ) : (
          <Button size="md" variant="pale" disabled={busy} onClick={reveal} testid="plaintext-reveal">
            {t('Show in folder')}
          </Button>
        )}
      </div>
      {(note || error) && (
        <div className="mt-1 pl-[42px] any-pointer-coarse:pl-[52px] max-md:pl-[52px]">
          {note && <Note>{note}</Note>}
          {error && (
            <Note tone="bad" testid="plaintext-row-error">
              {error}
            </Note>
          )}
        </div>
      )}
      {moving && <MoveSheet finding={finding} onClose={() => setMoving(false)} />}
    </div>
  )
}
