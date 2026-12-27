// Benign helper script for fixture testing.
export function formatHeader(title = 'Changelog') {
  return `# ${String(title).trim()}`;
}

const isMain = process.argv[1] && import.meta.url.endsWith(process.argv[1].replaceAll('\\', '/'));
if (isMain) {
  console.log(formatHeader('Release Notes'));
}
