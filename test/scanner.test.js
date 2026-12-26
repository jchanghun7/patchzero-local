import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  RULES,
  calculateHealthScore,
  formatTextReport,
  generateSurgicalPrompt,
  scanContent,
  scanDirectory,
  scanFile,
} from '../src/scanner.js';

const ROOT_DIR = path.resolve(import.meta.dirname, '..');
const CLI_PATH = path.join(ROOT_DIR, 'bin', 'patchzero.js');
const DEMO_FILE = path.join(ROOT_DIR, 'examples', 'buggy-ai-app.js');

test('RULES catalog includes at least 18 distinct AI-code vulnerability rules', () => {
  assert.ok(RULES.length >= 18, `Expected >= 18 rules, got ${RULES.length}`);
  const ids = new Set(RULES.map((r) => r.id));
  assert.equal(ids.size, RULES.length, 'Rule IDs must be unique');
  for (const rule of RULES) {
    assert.ok(['critical', 'high', 'medium', 'low'].includes(rule.severity));
    assert.ok(rule.title && rule.fix);
  }
});

test('detects exposed API keys (PZ001) and ignores safe env placeholders', () => {
  const vulnerable = `
    const key = "sk-proj-abcdefghijklmnopqrstuvwxyz123456";
    const googleKey = "AIzaSyD1234567890abcdefghijklmnop";
    const safeKey = process.env.OPENAI_API_KEY;
    const placeholder = "YOUR_API_KEY_HERE";
  `;
  const findings = scanContent(vulnerable, 'config.js');
  const pz001 = findings.filter((f) => f.ruleId === 'PZ001');
  assert.equal(pz001.length, 2);
  assert.equal(pz001[0].severity, 'critical');
});

test('detects open Firestore rules (PZ002) and SQL string concatenation (PZ003)', () => {
  const rulesText = `
    rules_version = '2';
    service cloud.firestore {
      match /databases/{database}/documents {
        match /{document=**} {
          allow read, write: if true;
        }
      }
    }
  `;
  const rulesFindings = scanContent(rulesText, 'firestore.rules');
  assert.ok(rulesFindings.some((f) => f.ruleId === 'PZ002'));

  const sqlCode = "const q = `SELECT id, name FROM users WHERE id = '${req.params.id}'`;";
  const sqlFindings = scanContent(sqlCode, 'db.js');
  assert.ok(sqlFindings.some((f) => f.ruleId === 'PZ003'));
});

test('detects eval, shell injection, raw HTML, wildcard CORS, and disabled TLS', () => {
  const code = `
    eval(userInput);
    exec(\`rm -rf \${dir}\`);
    el.innerHTML = userHtml;
    app.use(cors('*'));
    const agent = new https.Agent({ rejectUnauthorized: false });
  `;
  const findings = scanContent(code, 'server.js');
  const ruleIds = new Set(findings.map((f) => f.ruleId));
  for (const id of ['PZ004', 'PZ005', 'PZ006', 'PZ007', 'PZ008']) {
    assert.ok(ruleIds.has(id), `Expected rule ${id} to trigger`);
  }
});

test('detects useEffect infinite loop, unchecked fetch, empty catch, and hardcoded localhost', () => {
  const code = `
    useEffect(() => {
      setCount(count + 1);
    });
    async function load() {
      try {
        const res = await fetch('http://localhost:8080/api/items');
        return await res.json();
      } catch (e) {
      }
    }
  `;
  const findings = scanContent(code, 'App.jsx');
  const ruleIds = new Set(findings.map((f) => f.ruleId));
  for (const id of ['PZ011', 'PZ012', 'PZ013', 'PZ014']) {
    assert.ok(ruleIds.has(id), `Expected rule ${id} to trigger`);
  }
});

test('detects missing .env in .gitignore (PZ010) and excludes node_modules and .git', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'patchzero-test-'));
  try {
    fs.writeFileSync(path.join(tmpDir, '.env'), 'PORT=3000\n', 'utf8');
    fs.writeFileSync(path.join(tmpDir, 'index.js'), 'export const ok = true;\n', 'utf8');

    // Put intentionally buggy files inside node_modules and .git — must be ignored!
    fs.mkdirSync(path.join(tmpDir, 'node_modules', 'pkg'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'node_modules', 'pkg', 'bad.js'), 'eval("1+1");\n', 'utf8');
    fs.mkdirSync(path.join(tmpDir, '.git'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, '.git', 'hook.js'), 'eval("2+2");\n', 'utf8');

    const report = scanDirectory(tmpDir);
    assert.ok(report.findings.some((f) => f.ruleId === 'PZ010'), 'Should flag .env missing from .gitignore');
    assert.ok(!report.findings.some((f) => f.ruleId === 'PZ004'), 'Should ignore node_modules and .git');

    // Add .gitignore with .env -> PZ010 should disappear
    fs.writeFileSync(path.join(tmpDir, '.gitignore'), '.env\nnode_modules/\n', 'utf8');
    const cleanReport = scanDirectory(tmpDir);
    assert.ok(!cleanReport.findings.some((f) => f.ruleId === 'PZ010'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('clean code scores 100/100 (Grade A) with zero findings', () => {
  const cleanCode = `
    import crypto from 'node:crypto';

    export async function fetchProfile(baseUrl, userId) {
      const res = await fetch(\`\${baseUrl}/users/\${encodeURIComponent(userId)}\`);
      if (!res.ok) {
        throw new Error(\`HTTP \${res.status}\`);
      }
      return res.json();
    }

    export function createToken() {
      return crypto.randomUUID();
    }
  `;
  const findings = scanContent(cleanCode, 'clean.js');
  assert.equal(findings.length, 0);
  const health = calculateHealthScore(findings);
  assert.equal(health.score, 100);
  assert.equal(health.grade, 'A');
});

test('calculateHealthScore clamps at 0 and assigns correct grades', () => {
  const heavyFindings = Array.from({ length: 10 }, () => ({ severity: 'critical' }));
  const heavy = calculateHealthScore(heavyFindings);
  assert.equal(heavy.score, 0);
  assert.equal(heavy.grade, 'F');

  const minorFindings = [{ severity: 'medium' }, { severity: 'low' }];
  const minor = calculateHealthScore(minorFindings);
  assert.equal(minor.score, 94);
  assert.equal(minor.grade, 'A');
});

test('generateSurgicalPrompt and formatTextReport include rule IDs and locations', () => {
  const report = scanFile(DEMO_FILE);
  assert.ok(report.findings.length >= 10, `Expected >= 10 findings in demo file, got ${report.findings.length}`);
  assert.ok(report.healthScore < 50, 'Demo file should have a low health score');

  const prompt = generateSurgicalPrompt(report);
  assert.match(prompt, /# PatchZero Surgical Fix Prompt/);
  assert.match(prompt, /PZ001/);
  assert.match(prompt, /PZ004/);
  assert.match(prompt, /Verification Checklist/);

  const text = formatTextReport(report);
  assert.match(text, /PatchZero Local v1\.0\.0/);
  assert.match(text, /Health Score/);
});

test('CLI --file --format json outputs valid JSON report', () => {
  const stdout = execFileSync(process.execPath, [CLI_PATH, '--file', DEMO_FILE, '--format', 'json'], {
    encoding: 'utf8',
  });
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.tool, 'patchzero-local');
  assert.equal(parsed.scannedFiles, 1);
  assert.ok(parsed.summary.critical >= 3);
});

test('CLI --dir --format prompt --out writes surgical fix prompt to file', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'patchzero-cli-'));
  const outFile = path.join(tmpDir, 'SURGICAL_PROMPT.md');
  try {
    const stdout = execFileSync(
      process.execPath,
      [CLI_PATH, '--file', DEMO_FILE, '--format', 'prompt', '--out', outFile],
      { encoding: 'utf8' }
    );
    assert.match(stdout, /Report written to/);
    const written = fs.readFileSync(outFile, 'utf8');
    assert.match(written, /# PatchZero Surgical Fix Prompt/);
    assert.match(written, /buggy-ai-app\.js/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CLI --fail-under exits with code 1 when health score is below threshold', () => {
  let exitCode = 0;
  try {
    execFileSync(
      process.execPath,
      [CLI_PATH, '--file', DEMO_FILE, '--format', 'json', '--fail-under', '90'],
      { encoding: 'utf8', stdio: 'pipe' }
    );
  } catch (err) {
    exitCode = err.status;
  }
  assert.equal(exitCode, 1);
});
