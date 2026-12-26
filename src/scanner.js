import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_EXCLUDED_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '.svelte-kit',
  'coverage',
  '.cache',
  'vendor',
  '.venv',
  'venv',
  '__pycache__',
  '.turbo',
  '.vercel',
  'out',
]);

export const DEFAULT_EXCLUDED_FILES = new Set([
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lockb',
]);

export const SCANNABLE_EXTENSIONS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.jsx',
  '.ts',
  '.tsx',
  '.vue',
  '.svelte',
  '.py',
  '.rb',
  '.php',
  '.go',
  '.java',
  '.cs',
  '.sql',
  '.rules',
  '.html',
  '.htm',
  '.env',
  '.json',
  '.yaml',
  '.yml',
]);

export const SEVERITY_WEIGHTS = {
  critical: 15,
  high: 8,
  medium: 4,
  low: 2,
};

const PLACEHOLDER_SECRET_RE = /(?:your[_-]?api[_-]?key|example|placeholder|changeme|dummy|replace[_-]?me|xxx+|process\.env|import\.meta\.env)/i;

export const RULES = [
  {
    id: 'PZ001',
    severity: 'critical',
    category: 'security',
    title: 'Exposed API Key or Secret Token',
    description: 'Hardcoded third-party API key or secret token found in source code.',
    fix: 'Move this secret into environment variables (e.g. process.env.API_KEY), add .env to .gitignore, and rotate the exposed key immediately.',
    check: (content) => {
      const patterns = [
        /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g,
        /\bAIza[0-9A-Za-z_-]{20,}\b/g,
        /\bghp_[0-9A-Za-z]{20,}\b/g,
        /\bAKIA[0-9A-Z]{16}\b/g,
        /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
        /\b(?:sk|pk)_live_[0-9A-Za-z]{16,}\b/g,
        /\b(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|PRIVATE_KEY|OPENAI_API_KEY|GEMINI_API_KEY)\s*[:=]\s*['"][A-Za-z0-9_\-/+=]{12,}['"]/gi,
      ];
      const matches = [];
      for (const re of patterns) {
        for (const m of content.matchAll(re)) {
          if (PLACEHOLDER_SECRET_RE.test(m[0])) continue;
          matches.push({ index: m.index, match: maskSecret(m[0]) });
        }
      }
      return deduplicateByLine(content, matches);
    },
  },
  {
    id: 'PZ002',
    severity: 'critical',
    category: 'security',
    title: 'Open Firestore Security Rules (if true)',
    description: 'Firestore rules allow unrestricted read/write access to anyone on the internet.',
    fix: 'Restrict access using request.auth != null and verify document ownership (request.auth.uid == resource.data.userId) with strict field validation.',
    regex: /allow\s+(?:read\s*,\s*write|write)\s*:\s*if\s+true\b/gi,
  },
  {
    id: 'PZ003',
    severity: 'critical',
    category: 'security',
    title: 'SQL String Concatenation / Injection Risk',
    description: 'SQL query appears to interpolate or concatenate variables directly into a query string.',
    fix: 'Use parameterized queries / prepared statements (e.g. $1, ? placeholders) or an ORM query builder instead of string interpolation.',
    regex: /\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n;]*(?:\$\{[^}]+\}|['"`]\s*\+\s*[a-zA-Z_$][\w.]*)/gi,
  },
  {
    id: 'PZ004',
    severity: 'critical',
    category: 'security',
    title: 'Dynamic Code Execution (eval / new Function)',
    description: 'Using eval() or new Function() executes arbitrary strings as code and opens XSS/RCE vectors.',
    fix: 'Replace eval()/new Function() with JSON.parse(), a safe expression parser, or an explicit lookup map of allowed operations.',
    regex: /\b(?:eval\s*\(|new\s+Function\s*\()/g,
  },
  {
    id: 'PZ005',
    severity: 'critical',
    category: 'security',
    title: 'Shell Command Injection Risk',
    description: 'exec() or execSync() is called with interpolated or concatenated input.',
    fix: 'Replace exec/execSync with execFile/spawn passing arguments as an array with shell: false, and validate all inputs against an allowlist.',
    regex: /\b(?:exec|execSync)\s*\([^\n)]*(?:\$\{|\+)/g,
  },
  {
    id: 'PZ006',
    severity: 'high',
    category: 'security',
    title: 'Raw HTML Injection (XSS Risk)',
    description: 'Direct HTML insertion via dangerouslySetInnerHTML, v-html, or innerHTML can execute attacker scripts.',
    fix: 'Render text content safely (textContent / JSX text) or sanitize HTML with DOMPurify before rendering.',
    regex: /\b(?:dangerouslySetInnerHTML|v-html)\b|\.innerHTML\s*=/g,
  },
  {
    id: 'PZ007',
    severity: 'high',
    category: 'security',
    title: 'Wildcard CORS Policy (*)',
    description: 'Allowing all origins (*) in CORS exposes authenticated or private endpoints to cross-origin abuse.',
    fix: 'Replace wildcard "*" with an explicit allowlist of trusted origins loaded from environment variables.',
    regex: /cors\s*\(\s*['"]\*['"]\s*\)|origin\s*:\s*['"]\*['"]|Access-Control-Allow-Origin['"]?\s*[,:]\s*['"]\*['"]/gi,
  },
  {
    id: 'PZ008',
    severity: 'high',
    category: 'security',
    title: 'Disabled TLS Certificate Verification',
    description: 'Disabling TLS verification allows man-in-the-middle (MITM) attacks on outbound HTTPS requests.',
    fix: 'Remove rejectUnauthorized: false and NODE_TLS_REJECT_UNAUTHORIZED="0"; install proper CA certificates instead.',
    regex: /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0['"]?/gi,
  },
  {
    id: 'PZ009',
    severity: 'high',
    category: 'security',
    title: 'Hardcoded Password or JWT Secret',
    description: 'A literal password or JWT signing secret is embedded in source code.',
    fix: 'Load credentials and JWT secrets from environment variables or a secret manager, and fail fast if unset.',
    check: (content) => {
      const re = /\b(?:password|passwd|dbPassword|jwtSecret|JWT_SECRET)\s*[:=]\s*['"][^'"\s]{4,}['"]/gi;
      const matches = [];
      for (const m of content.matchAll(re)) {
        if (PLACEHOLDER_SECRET_RE.test(m[0])) continue;
        matches.push({ index: m.index, match: maskSecret(m[0]) });
      }
      return matches;
    },
  },
  {
    id: 'PZ010',
    severity: 'high',
    category: 'security',
    title: '.env File Not Ignored in .gitignore',
    description: 'A .env file exists in the project root, but .gitignore is missing or does not exclude .env.',
    fix: 'Add ".env" and ".env*.local" to .gitignore and run "git rm --cached .env" if it was previously committed.',
    projectLevel: true,
  },
  {
    id: 'PZ011',
    severity: 'high',
    category: 'bug',
    title: 'Potential React useEffect Infinite Loop',
    description: 'useEffect() without a dependency array calls a state setter (set*), which re-triggers renders infinitely.',
    fix: 'Add an explicit dependency array (e.g. [] for mount-only or [dep]) and guard state updates so they do not re-trigger unconditionally.',
    check: (content) => {
      const re = /\buseEffect\s*\(\s*(?:async\s*)?\([^)]*\)\s*=>\s*\{([\s\S]{1,1200}?)\}\s*\)/g;
      const matches = [];
      for (const m of content.matchAll(re)) {
        const body = m[1];
        if (/\bset[A-Z]\w*\s*\(/.test(body)) {
          matches.push({ index: m.index, match: 'useEffect(() => { ... setState(...) }) // missing dependency array' });
        }
      }
      return matches;
    },
  },
  {
    id: 'PZ012',
    severity: 'high',
    category: 'bug',
    title: 'Unchecked fetch() Response Before .json()',
    description: 'fetch() does not reject on HTTP 4xx/5xx responses; calling .json() without checking res.ok causes silent crashes.',
    fix: 'Check "if (!res.ok) throw new Error(`HTTP ${res.status}`)" before parsing res.json().',
    check: (content) => {
      const lines = content.split(/\r?\n/);
      const matches = [];
      for (let i = 0; i < lines.length; i++) {
        if (/\bawait\s+fetch\s*\(/.test(lines[i])) {
          const windowText = lines.slice(i, Math.min(lines.length, i + 4)).join('\n');
          if (/\.json\s*\(\s*\)/.test(windowText) && !/\.ok\b|\.status\b/.test(windowText)) {
            matches.push({ line: i + 1, match: lines[i].trim() });
          }
        }
      }
      return matches;
    },
  },
  {
    id: 'PZ013',
    severity: 'medium',
    category: 'bug',
    title: 'Empty catch Block Swallowing Errors',
    description: 'An empty catch block silently hides runtime exceptions, making AI-generated code impossible to debug.',
    fix: 'Log the error with context, surface a user-friendly error state, or rethrow the exception.',
    regex: /\bcatch\s*(?:\([^)]*\))?\s*\{\s*(?:\/\/[^\n]*\s*)?\}/g,
  },
  {
    id: 'PZ014',
    severity: 'medium',
    category: 'config',
    title: 'Hardcoded localhost / 127.0.0.1 URL',
    description: 'Hardcoded local URLs break immediately when deployed to staging or production.',
    fix: 'Replace hardcoded localhost URLs with an environment variable (e.g. process.env.API_BASE_URL || "") or relative paths.',
    regex: /https?:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?(?:\/[^\s'"`)]*)?/gi,
  },
  {
    id: 'PZ015',
    severity: 'medium',
    category: 'security',
    title: 'Predictable Math.random() Used for Token/Secret/ID',
    description: 'Math.random() is not cryptographically secure and can be predicted by attackers.',
    fix: 'Use crypto.randomUUID() or crypto.randomBytes(32).toString("hex") from Node.js/Web Crypto API.',
    regex: /\b(?:token|secret|key|password|otp|session|auth|resetCode|apiKey)\w*\s*[:=][^\n;]*Math\.random\s*\(/gi,
  },
  {
    id: 'PZ016',
    severity: 'medium',
    category: 'bug',
    title: 'Unfinished AI Placeholder or Stub',
    description: 'AI-generated code often leaves behind TODO/FIXME stubs, "Not implemented" throws, or "// ... existing code" comments.',
    fix: 'Implement the missing logic completely or remove dead stub code before shipping.',
    regex: /\/\/\s*(?:TODO|FIXME)\b|throw\s+new\s+Error\s*\(\s*['"]Not implemented['"]\s*\)|\/\/\s*\.\.\.\s*(?:rest of|existing code|remaining)/gi,
  },
  {
    id: 'PZ017',
    severity: 'medium',
    category: 'reliability',
    title: 'Unbounded Database Query (Missing Limit)',
    description: 'Fetching all rows/documents without pagination or a LIMIT clause causes OOM crashes as data grows.',
    fix: 'Add pagination or an explicit limit (e.g. .limit(50), take: 50, or LIMIT 50) to every list query.',
    regex: /\.find\s*\(\s*\{\s*\}\s*\)|\.findMany\s*\(\s*\)|SELECT\s+\*\s+FROM\s+[a-zA-Z_][\w.]*(?![^\n;]*\bLIMIT\b)/gi,
  },
  {
    id: 'PZ018',
    severity: 'medium',
    category: 'security',
    title: 'Sensitive Data Logged to Console',
    description: 'Logging passwords, tokens, API keys, or authorization headers leaks secrets into server/browser logs.',
    fix: 'Remove sensitive fields from console output or redact them before logging.',
    regex: /console\.(?:log|info|debug|warn)\s*\([^\n)]*\b(?:password|passwd|secret|apiKey|api_key|token|authorization|privateKey)\b/gi,
  },
  {
    id: 'PZ019',
    severity: 'low',
    category: 'quality',
    title: 'Loose Equality Operator (== / !=)',
    description: 'Loose equality performs implicit type coercion in JavaScript and can introduce subtle auth/logic bugs.',
    fix: 'Use strict equality (=== / !==) unless explicitly checking nullish values (== null).',
    check: (content, filePath) => {
      const ext = path.extname(filePath || '').toLowerCase();
      if (ext && !['.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.vue', '.svelte'].includes(ext)) {
        return [];
      }
      const lines = content.split(/\r?\n/);
      const matches = [];
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (/^\s*\/\//.test(line)) continue;
        if (/(?:^|[^=!<>])==(?!=)\s*(?!null\b)/.test(line) || /(?:^|[^!])!=(?!=)\s*(?!null\b)/.test(line)) {
          matches.push({ line: i + 1, match: line.trim() });
        }
      }
      return matches;
    },
  },
  {
    id: 'PZ020',
    severity: 'low',
    category: 'quality',
    title: 'Leftover Debug Statement (debugger / alert)',
    description: 'Leftover debugger statements or blocking alert() dialogs degrade UX and pause execution in DevTools.',
    fix: 'Remove debugger statements and replace browser alert() with non-blocking UI notifications.',
    regex: /\bdebugger\s*;?|\b(?:window\.)?alert\s*\(/g,
  },
];

function maskSecret(str) {
  if (str.length <= 12) return str;
  return `${str.slice(0, 8)}...${str.slice(-4)}`;
}

function indexToLineNumber(content, index) {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

function deduplicateByLine(content, rawMatches) {
  const seen = new Set();
  const result = [];
  for (const item of rawMatches) {
    const line = item.line ?? indexToLineNumber(content, item.index ?? 0);
    if (!seen.has(line)) {
      seen.add(line);
      result.push({ line, match: item.match });
    }
  }
  return result;
}

/**
 * Scan a single file's text content against all file-level rules.
 */
export function scanContent(content, filePath = '<memory>') {
  const findings = [];
  const lines = content.split(/\r?\n/);

  for (const rule of RULES) {
    if (rule.projectLevel) continue;

    let rawMatches = [];
    if (typeof rule.check === 'function') {
      rawMatches = rule.check(content, filePath) || [];
    } else if (rule.regex) {
      const re = new RegExp(rule.regex.source, rule.regex.flags);
      for (const m of content.matchAll(re)) {
        rawMatches.push({ index: m.index, match: m[0].trim() });
      }
    }

    const deduped = deduplicateByLine(content, rawMatches);
    for (const hit of deduped) {
      const lineText = (lines[hit.line - 1] || '').trim();
      if (rule.id !== 'PZ016' && (/^\/\//.test(lineText) || /^\*/.test(lineText))) {
        continue;
      }
      const cleanSnippet = (hit.match || lineText).replace(/\s+/g, ' ').trim();
      findings.push({
        ruleId: rule.id,
        severity: rule.severity,
        category: rule.category,
        title: rule.title,
        description: rule.description,
        fix: rule.fix,
        file: filePath,
        line: hit.line,
        snippet: cleanSnippet.slice(0, 140),
      });
    }
  }

  return findings;
}

/**
 * Calculate 0-100 health score and letter grade from findings.
 */
export function calculateHealthScore(findings) {
  const counts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    total: findings.length,
  };

  let penalty = 0;
  for (const f of findings) {
    if (counts[f.severity] !== undefined) {
      counts[f.severity] += 1;
    }
    penalty += SEVERITY_WEIGHTS[f.severity] ?? 2;
  }

  const score = Math.max(0, Math.min(100, 100 - penalty));
  let grade = 'A';
  let status = 'Production Ready';
  if (score < 25) {
    grade = 'F';
    status = 'Critical Rescue Required';
  } else if (score < 50) {
    grade = 'D';
    status = 'High Risk — Do Not Ship';
  } else if (score < 75) {
    grade = 'C';
    status = 'Needs Patching Before Deploy';
  } else if (score < 90) {
    grade = 'B';
    status = 'Minor Cleanup Needed';
  }

  return { score, grade, status, counts };
}

function isScannableFile(fileName) {
  if (DEFAULT_EXCLUDED_FILES.has(fileName)) return false;
  if (fileName === 'firestore.rules' || fileName === '.env' || fileName.startsWith('.env.')) {
    return true;
  }
  const ext = path.extname(fileName).toLowerCase();
  return SCANNABLE_EXTENSIONS.has(ext);
}

function walkDirectory(dirPath, collected = []) {
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      if (DEFAULT_EXCLUDED_DIRS.has(entry.name)) continue;
      walkDirectory(fullPath, collected);
    } else if (entry.isFile()) {
      if (isScannableFile(entry.name)) {
        collected.push(fullPath);
      }
    }
  }
  return collected;
}

function checkProjectLevelRules(rootDir) {
  const findings = [];
  const envFiles = ['.env', '.env.local'].filter((f) => fs.existsSync(path.join(rootDir, f)));
  if (envFiles.length > 0) {
    const gitignorePath = path.join(rootDir, '.gitignore');
    let ignored = false;
    if (fs.existsSync(gitignorePath)) {
      const gitignoreContent = fs.readFileSync(gitignorePath, 'utf8');
      if (/^\s*\.env(?:\*|\.local)?\s*$/m.test(gitignoreContent)) {
        ignored = true;
      }
    }
    if (!ignored) {
      const rule = RULES.find((r) => r.id === 'PZ010');
      findings.push({
        ruleId: rule.id,
        severity: rule.severity,
        category: rule.category,
        title: rule.title,
        description: rule.description,
        fix: rule.fix,
        file: envFiles[0],
        line: 1,
        snippet: `${envFiles.join(', ')} present without .env entry in .gitignore`,
      });
    }
  }
  return findings;
}

/**
 * Scan a single file on disk.
 */
export function scanFile(filePath) {
  const resolved = path.resolve(filePath);
  const content = fs.readFileSync(resolved, 'utf8');
  const displayPath = path.basename(resolved);
  const findings = scanContent(content, displayPath);
  const health = calculateHealthScore(findings);

  return {
    tool: 'patchzero-local',
    version: '1.0.0',
    target: resolved,
    scannedFiles: 1,
    rulesChecked: RULES.length,
    healthScore: health.score,
    grade: health.grade,
    status: health.status,
    summary: health.counts,
    findings,
  };
}

/**
 * Recursively scan a directory on disk.
 */
export function scanDirectory(dirPath) {
  const resolved = path.resolve(dirPath);
  const files = walkDirectory(resolved);
  const findings = [...checkProjectLevelRules(resolved)];

  for (const file of files) {
    let stat;
    try {
      stat = fs.statSync(file);
    } catch {
      continue;
    }
    // Skip files larger than 1MB to keep local scans fast
    if (stat.size > 1024 * 1024) continue;

    let content;
    try {
      content = fs.readFileSync(file, 'utf8');
    } catch {
      continue;
    }
    // Skip binary files containing null bytes
    if (content.includes('\u0000')) continue;

    const relPath = path.relative(resolved, file) || path.basename(file);
    findings.push(...scanContent(content, relPath));
  }

  const severityRank = { critical: 0, high: 1, medium: 2, low: 3 };
  findings.sort((a, b) => {
    const rankDiff = (severityRank[a.severity] ?? 9) - (severityRank[b.severity] ?? 9);
    if (rankDiff !== 0) return rankDiff;
    if (a.file !== b.file) return a.file.localeCompare(b.file);
    return a.line - b.line;
  });

  const health = calculateHealthScore(findings);

  return {
    tool: 'patchzero-local',
    version: '1.0.0',
    target: resolved,
    scannedFiles: files.length,
    rulesChecked: RULES.length,
    healthScore: health.score,
    grade: health.grade,
    status: health.status,
    summary: health.counts,
    findings,
  };
}

/**
 * Auto-detect file vs directory and run the appropriate scanner.
 */
export function scanTarget(targetPath) {
  const resolved = path.resolve(targetPath);
  const stat = fs.statSync(resolved);
  if (stat.isDirectory()) {
    return scanDirectory(resolved);
  }
  return scanFile(resolved);
}

/**
 * Generate a copy-paste-ready Surgical Fix Prompt for AI coding editors
 * (Cursor, Claude Code, Windsurf, GitHub Copilot, ChatGPT).
 */
export function generateSurgicalPrompt(report) {
  if (!report.findings || report.findings.length === 0) {
    return [
      '# PatchZero Surgical Fix Prompt',
      '',
      `No issues detected across ${report.scannedFiles} file(s). Health Score: ${report.healthScore}/100 (${report.grade}).`,
      'Your code passed all 20 PatchZero local checks!',
    ].join('\n');
  }

  const lines = [
    '# PatchZero Surgical Fix Prompt',
    '',
    'You are a senior security & reliability engineer.',
    `I ran a local static scan (PatchZero) on \`${path.basename(report.target)}\`.`,
    `Current Health Score: **${report.healthScore}/100 (Grade ${report.grade} — ${report.status})**.`,
    `Findings: ${report.summary.critical} critical, ${report.summary.high} high, ${report.summary.medium} medium, ${report.summary.low} low.`,
    '',
    '## Rules for this repair',
    '1. Make **minimal, surgical edits** ONLY to fix the issues listed below.',
    '2. Do NOT rewrite working business logic, rename unrelated symbols, or introduce new external dependencies unless strictly necessary.',
    '3. Keep existing behavior intact while eliminating every critical and high issue.',
    '4. After editing, list each fixed Rule ID (`PZ###`), the exact file/line changed, and how to verify the fix.',
    '',
    '## Issues to Fix (Ordered by Severity)',
  ];

  report.findings.forEach((f, idx) => {
    lines.push(
      `${idx + 1}. **[${f.severity.toUpperCase()}] [${f.ruleId}] ${f.title}**`,
      `   - Location: \`${f.file}:${f.line}\``,
      `   - Matched: \`${f.snippet}\``,
      `   - Required Fix: ${f.fix}`
    );
  });

  lines.push(
    '',
    '## Verification Checklist',
    '- [ ] Re-run `patchzero` locally and confirm Health Score >= 90.',
    '- [ ] Run the existing test suite and verify 0 regressions.',
    '- [ ] Confirm no secrets or `.env` files are staged in git.'
  );

  return lines.join('\n');
}

/**
 * Format human-readable CLI output.
 */
export function formatTextReport(report) {
  const sep = '================================================================';
  const lines = [
    sep,
    `  PatchZero Local v${report.version} — AI Code Rescue Scanner`,
    sep,
    `  Target        : ${report.target}`,
    `  Files Scanned : ${report.scannedFiles} (${report.rulesChecked} rules checked)`,
    `  Health Score  : ${report.healthScore}/100  [Grade ${report.grade} — ${report.status}]`,
    `  Findings      : ${report.summary.total} total (CRITICAL: ${report.summary.critical} | HIGH: ${report.summary.high} | MEDIUM: ${report.summary.medium} | LOW: ${report.summary.low})`,
    sep,
  ];

  if (report.findings.length === 0) {
    lines.push('  [OK] Zero issues detected! Your code is clean.');
  } else {
    lines.push('');
    for (const f of report.findings) {
      const tag = `[${f.severity.toUpperCase().padEnd(8)}]`;
      lines.push(`  ${tag} ${f.ruleId}  ${f.file}:${f.line} — ${f.title}`);
      lines.push(`             Match : ${f.snippet}`);
      lines.push(`             Fix   : ${f.fix}`);
      lines.push('');
    }
    lines.push('  Tip: Run with `--format prompt` to generate a copy-paste Surgical Fix Prompt');
    lines.push('       for Cursor, Claude Code, Windsurf, or ChatGPT.');
  }

  lines.push(sep);
  return lines.join('\n');
}
