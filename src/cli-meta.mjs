import fs from 'node:fs';

let cachedVersion = null;

export function getCliVersion() {
  if (cachedVersion) return cachedVersion;
  const pkg = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  cachedVersion = String(pkg.version || '0.0.0');
  return cachedVersion;
}

/**
 * Strict fail-closed -V/--version handler matching -h/--help CI safety:
 * - Prints `<cliName> <version>` and returns 0 ONLY when -V/--version is the sole arg.
 * - Returns 2 when combined with targets or other options (prevents accidental CI bypass).
 * - Returns null when neither -V nor --version appears before `--`.
 */
export function handleStandaloneVersionFlag(argv, cliName) {
  if (argv.length === 1 && (argv[0] === '-V' || argv[0] === '--version')) {
    process.stdout.write(`${cliName} ${getCliVersion()}\n`);
    return 0;
  }
  for (const tok of argv) {
    if (tok === '--') break;
    if (tok === '-V' || tok === '--version') {
      process.stderr.write(`${cliName}: -V/--version cannot be combined with targets or other options.\n`);
      return 2;
    }
  }
  return null;
}
