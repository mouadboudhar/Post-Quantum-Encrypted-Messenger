/**
 * Run every ProVerif model and compare the results with those expected in its
 * header: `npm run proverif`. Set PROVERIF if the program is not on the PATH.
 */
import { execFile } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { promisify } from 'node:util';

const run = promisify(execFile);
const program = process.env.PROVERIF ?? 'proverif';
const folder = import.meta.dirname;

const models = readdirSync(folder).filter((name) => name.endsWith('.pv'));
const outcomes = await Promise.all(
  models.map(async (name) => {
    const expected = /expect: ([a-z ]+)/.exec(readFileSync(`${folder}/${name}`, 'utf8'))![1]!.trim();
    const started = Date.now();
    try {
      const { stdout } = await run(program, ['-lib', 'pqxdh.pvl', name], {
        cwd: folder,
        maxBuffer: 2 ** 28,
        timeout: 10 * 60_000,
      });
      const results = stdout.split(/\r?\n/).filter((line) => line.startsWith('RESULT'));
      const actual = results
        .map((line) => / is (true|false)\.$/.exec(line)?.[1] ?? 'unknown')
        .join(' ');
      return { name, expected, actual, results, seconds: (Date.now() - started) / 1000 };
    } catch (error) {
      const { code, stdout = '', message } = error as Error & { code?: string; stdout?: string };
      if (code === 'ENOENT') {
        console.error('ProVerif was not found. Install it, or set PROVERIF to its full path.');
        process.exit(1);
      }
      return { name, expected, actual: 'error', results: [stdout.slice(-800) || message], seconds: 0 };
    }
  }),
);

for (const { name, expected, actual, results, seconds } of outcomes) {
  const verdict = actual === expected ? 'as expected' : `UNEXPECTED, should be: ${expected}`;
  console.log(`\n${name} (${seconds.toFixed(1)} s): ${verdict}`);
  for (const line of results) console.log(`  ${line}`);
}
process.exitCode = outcomes.every(({ actual, expected }) => actual === expected) ? 0 : 1;
