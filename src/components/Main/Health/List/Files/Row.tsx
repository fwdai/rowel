import { useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { describeError } from '@/api/errors'
import { revealFile, type PlaintextFinding, type PlaintextKind } from '@/api/plaintext'
import type { Kind } from '@/kinds/types'
import { shellQuote } from '@/utils/shellQuote'
import { tildify } from '@/utils/tildify'
import Button from '@/components/elements/Button'
import Note from '@/components/elements/Note'
import ItemRow from '../../../Body/List/Item/Row'
import { EnvGlyph, SshGlyph } from '../../../icons'
import MoveSheet from './MoveSheet'

// The tile each kind of file wears: the kind's own.
const TILE: Record<PlaintextKind, { glyph: ReactNode; tint: Kind['tint'] }> = {
  env: { glyph: <EnvGlyph size={16} />, tint: 'env' },
  ssh: { glyph: <SshGlyph size={16} />, tint: 'ssh' }
}

// One file in the list: its path, what it holds, and the one thing to do
// about it — move a `.env` into the vault, or show any other file where it
// is. A key stays where SSH reads it, and its row says what protects it; a
// `.env` with a value over several lines is shown where it is too, since
// `rowel run` could not read it once moved.
export default function Row({ finding, home }: { finding: PlaintextFinding; home: string }) {
  const { t } = useTranslation()
  const [moving, setMoving] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const reveal = () => {
    setBusy(true)
    setError(null)
    revealFile(finding.path)
      .catch(reason => setError(describeError(reason)))
      .finally(() => setBusy(false))
  }

  const note =
    finding.kind === 'ssh' ? (
      <>
        {t('Add a passphrase to protect it:')}{' '}
        <code className="font-mono select-text">ssh-keygen -p -f {shellQuote(finding.path)}</code>
      </>
    ) : finding.movable ? null : (
      t('A value runs over several lines, which rowel run cannot read.')
    )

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
          sub={finding.kind === 'env' ? finding.names.join(', ') : t('Private key with no passphrase')}
        />
        {finding.movable ? (
          <Button size="md" variant="pale" onClick={() => setMoving(true)} testid="plaintext-move-open">
            {t('Move into {{appName}}')}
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
