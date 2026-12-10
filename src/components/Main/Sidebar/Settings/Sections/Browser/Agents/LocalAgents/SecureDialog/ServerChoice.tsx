import { useTranslation } from 'react-i18next'
import type { PlaintextServer } from '@/api/browser'
import Checkbox from '@/components/elements/Checkbox'
import Note from '@/components/elements/Note'

// One server in the dialog: its name, a box per variable kept in plain text,
// and the command line it will have with the ticked ones — or, when none is
// ticked, the one it has and keeps. A server the agent could not take the new
// launch for is named and left alone.
export default function ServerChoice({
  server,
  ticked,
  disabled,
  onTick
}: {
  server: PlaintextServer
  ticked: string[]
  disabled: boolean
  onTick: (name: string, on: boolean) => void
}) {
  const { t } = useTranslation()
  const testid = `settings-local-agent-secure-server-${server.name}`
  const flags = server.vars.filter(v => ticked.includes(v.name)).map(v => v.flag)
  const line = flags.length ? [server.launch, ...flags, '--', server.line].join(' ') : server.line

  return (
    <div data-testid={testid}>
      <div className="text-base font-medium text-text">{server.name}</div>
      {server.securable ? (
        <>
          <div className="mt-2 flex flex-wrap gap-x-4 gap-y-2">
            {server.vars.map(v => (
              <Checkbox
                key={v.name}
                checked={ticked.includes(v.name)}
                disabled={disabled}
                onChange={on => onTick(v.name, on)}
                testid={`${testid}-var-${v.name}`}
              >
                <span className="font-mono">{v.name}</span>
              </Checkbox>
            ))}
          </div>
          <code
            className="mt-2 block font-mono text-sm break-all text-text2 select-text"
            data-testid={`${testid}-line`}
          >
            {line}
          </code>
        </>
      ) : (
        <Note className="mt-0.5">{t('This one has to be secured by hand.')}</Note>
      )}
    </div>
  )
}
