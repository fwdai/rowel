import { useTranslation } from 'react-i18next'
import type { ImportFormat } from '@/api/imports'
import { AUTHENTICATORS } from './apps'
import Tile from './Tile'

interface Props {
  active: string | null
  disabled: boolean
  onFormat: (format: ImportFormat) => void
}

// The authenticator apps' row: a tile each, three to a row like the apps
// above it.
export default function AuthenticatorTiles({ active, disabled, onFormat }: Props) {
  const { t } = useTranslation()
  return (
    <div className="grid grid-cols-1 gap-2.5 md:grid-cols-3">
      {AUTHENTICATORS.map(app => (
        <Tile
          key={app.key}
          badge={app.badge}
          name={t(app.name)}
          hint={t(app.hint)}
          active={active === app.key}
          disabled={disabled}
          onClick={() => onFormat(app.format)}
          testid={`import-tile-${app.key}`}
        />
      ))}
    </div>
  )
}
