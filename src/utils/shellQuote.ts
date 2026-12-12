import { isWindows } from '@/lib/platform'

/**
 * `text` as one word of a command line that is pasted into a shell: bare when
 * it holds nothing a shell reads into, and otherwise in single quotes, which
 * a shell takes as written — `$(…)`, backticks, `$NAME` and spaces included.
 * A single quote inside is stepped out of and escaped for a POSIX shell, and
 * doubled for PowerShell on Windows, where a backslash is a path separator
 * and stays bare.
 */
export const shellQuote = (text: string, windows = isWindows) => {
  const plain = windows ? /^[\w@+:,./\\-]+$/ : /^[\w@+:,./-]+$/
  if (plain.test(text)) return text
  return `'${text.replace(/'/g, windows ? "''" : "'\\''")}'`
}
