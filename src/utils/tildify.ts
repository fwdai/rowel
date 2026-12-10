/**
 * `path` with the home folder `home` at its start written as `~`, the way a
 * shell prints it. A path outside it, or an unknown home, is left as it is.
 */
export const tildify = (path: string, home: string | undefined): string => {
  if (!home) return path
  if (path === home) return '~'
  const rest = path.slice(home.length)
  return path.startsWith(home) && (rest.startsWith('/') || rest.startsWith('\\')) ? `~${rest}` : path
}
