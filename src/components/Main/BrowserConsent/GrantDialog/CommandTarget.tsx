import { useTranslation } from 'react-i18next'
import type { AskTarget } from '@/api/browser'

/**
 * The command a value would go to: its line verbatim in a block — wrapping
 * anywhere and keeping every space, so no part of it runs out of sight and a
 * run of padding shows as the gap it is — and under it the program that line
 * runs and the folder it runs in, which the line alone does not say. The note
 * says how far the yes is held to them: the program and the files named on
 * the line are compared each time the value is asked for, and nothing else
 * is. A request that names neither, from an older client or a server that
 * does not send them, is said to be one the line cannot vouch for.
 */
export default function CommandTarget({
  target
}: {
  target: Extract<AskTarget, { kind: 'command' }>
}) {
  const { t } = useTranslation()
  const { line, program, cwd } = target

  return (
    <>
      <pre
        className="mt-3 rounded-md bg-field px-3 py-2 font-mono text-sm text-text whitespace-break-spaces wrap-anywhere"
        data-testid="agent-grant-command"
      >
        {line}
      </pre>
      {program && cwd ? (
        <>
          <dl className="mt-3 grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1 text-sm">
            <dt className="text-text2">{t('Program')}</dt>
            <dd
              className="font-mono text-text whitespace-break-spaces wrap-anywhere"
              data-testid="agent-grant-program"
            >
              {program}
            </dd>
            <dt className="text-text2">{t('Folder')}</dt>
            <dd
              className="font-mono text-text whitespace-break-spaces wrap-anywhere"
              data-testid="agent-grant-folder"
            >
              {cwd}
            </dd>
          </dl>
          <p className="mt-3 text-sm text-text2" data-testid="agent-grant-pinned">
            {t(
              'The program and the files named on the line are checked each time, and a changed one is not given the value. What they load, and the environment the agent starts them in, are not checked.'
            )}
          </p>
        </>
      ) : (
        <p className="mt-3 text-sm text-text2" data-testid="agent-grant-unpinned">
          {t(
            'This request does not say which program or folder it is for, so another command with the same text cannot be told from it.'
          )}
        </p>
      )}
    </>
  )
}
