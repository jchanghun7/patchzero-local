#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import {
  formatTextReport,
  generateSurgicalPrompt,
  scanDirectory,
  scanFile,
  scanTarget,
} from '../src/scanner.js';

const VERSION = '1.0.0';

function printHelp() {
  console.log(`
patchzero-local v${VERSION}
Your AI got you 80% there — scan & fix the broken 20% locally.

Usage:
  patchzero [options] [targetPath]

Options:
  --dir <path>         Recursively scan a directory (excludes node_modules, .git, etc.)
  --file <path>        Scan a single file
  --format <type>      Output format: text | json | prompt  (default: text)
  --out <file>         Write output to a file instead of stdout
  --fail-under <num>   Exit with code 1 if Health Score is below <num> (0-100)
  -v, --version        Show version number
  -h, --help           Show this help message

Examples:
  patchzero --dir ./src
  patchzero --file ./examples/buggy-ai-app.js
  patchzero --dir . --format prompt --out SURGICAL_FIX_PROMPT.md
  patchzero --dir . --format json --fail-under 80
`.trim());
}

export function parseArgs(argv) {
  const opts = {
    dir: null,
    file: null,
    positional: null,
    format: 'text',
    out: null,
    failUnder: null,
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '-v' || arg === '--version') {
      opts.version = true;
    } else if (arg === '--dir') {
      opts.dir = argv[++i];
    } else if (arg === '--file') {
      opts.file = argv[++i];
    } else if (arg === '--format') {
      opts.format = (argv[++i] || '').toLowerCase();
    } else if (arg === '--out') {
      opts.out = argv[++i];
    } else if (arg === '--fail-under') {
      const val = Number(argv[++i]);
      if (Number.isNaN(val) || val < 0 || val > 100) {
        throw new Error('--fail-under must be a number between 0 and 100');
      }
      opts.failUnder = val;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else if (!opts.positional) {
      opts.positional = arg;
    }
  }

  return opts;
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`[patchzero] Error: ${err.message}`);
    process.exit(2);
  }

  if (opts.help) {
    printHelp();
    process.exit(0);
  }

  if (opts.version) {
    console.log(VERSION);
    process.exit(0);
  }

  if (!['text', 'json', 'prompt'].includes(opts.format)) {
    console.error(`[patchzero] Error: Invalid --format "${opts.format}". Expected text, json, or prompt.`);
    process.exit(2);
  }

  let report;
  try {
    if (opts.file) {
      report = scanFile(opts.file);
    } else if (opts.dir) {
      report = scanDirectory(opts.dir);
    } else {
      report = scanTarget(opts.positional || process.cwd());
    }
  } catch (err) {
    console.error(`[patchzero] Scan failed: ${err.message}`);
    process.exit(2);
  }

  let output;
  if (opts.format === 'json') {
    output = JSON.stringify(report, null, 2);
  } else if (opts.format === 'prompt') {
    output = generateSurgicalPrompt(report);
  } else {
    output = formatTextReport(report);
  }

  if (opts.out) {
    const outPath = path.resolve(opts.out);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, output + '\n', 'utf8');
    console.log(`[patchzero] Report written to ${outPath} (Health Score: ${report.healthScore}/100, Findings: ${report.summary.total})`);
  } else {
    console.log(output);
  }

  if (opts.failUnder !== null && report.healthScore < opts.failUnder) {
    console.error(`[patchzero] Health Score ${report.healthScore} is below threshold ${opts.failUnder}.`);
    process.exit(1);
  }
}

main();
