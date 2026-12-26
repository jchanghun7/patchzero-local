/**
 * Demo file for PatchZero Local (`patchzero-local`)
 * Intentionally contains common AI-generated ("vibe-coded") security bugs & anti-patterns.
 * Run: node bin/patchzero.js --file examples/buggy-ai-app.js
 *      node bin/patchzero.js --file examples/buggy-ai-app.js --format prompt
 */

import { exec } from 'node:child_process';

// PZ001: Exposed API key (fake demo token)
const OPENAI_API_KEY = 'sk-proj-1234567890abcdef1234567890abcdef';

// PZ009: Hardcoded password / JWT secret
const jwtSecret = 'super-secret-jwt-key-2026';

// PZ014: Hardcoded localhost URL
const API_URL = 'http://localhost:3001/api/orders';

// PZ007: Wildcard CORS policy
export function configureCors(app, cors) {
  app.use(cors('*'));
}

// PZ003 + PZ017: SQL injection + unbounded SELECT *
export async function getUserOrders(db, userId) {
  const query = `SELECT * FROM orders WHERE user_id = '${userId}'`;
  return db.query(query);
}

// PZ004: Dynamic eval()
export function calculateDiscount(formula) {
  return eval(formula);
}

// PZ005: Shell command injection
export function exportReport(fileName) {
  exec(`tar -czf /tmp/${fileName}.tar.gz ./reports`);
}

// PZ015: Predictable Math.random() for session token
export function createSessionToken() {
  const sessionToken = 'sess_' + Math.random().toString(36).slice(2);
  return sessionToken;
}

// PZ012 + PZ013 + PZ018: Unchecked fetch + empty catch + logging secrets
export async function syncUserProfile(user, password) {
  try {
    console.log('Syncing profile with password:', password);
    const res = await fetch(`${API_URL}?user=${user.id}`);
    const data = await res.json();
    return data;
  } catch (err) {
  }
}

// PZ006 + PZ011 + PZ019 + PZ020: React XSS + useEffect infinite loop + loose equality + debugger
export function UserBanner({ htmlBio, role }) {
  const [views, setViews] = useState(0);

  useEffect(() => {
    setViews(views + 1);
  });

  if (role == 'admin') {
    debugger;
  }

  // TODO: implement role-based permission check
  return { dangerouslySetInnerHTML: { __html: htmlBio } };
}
