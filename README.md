# PatchZero Local (`patchzero-local`)

> **Your AI got you 80% there — scan & fix the broken 20% locally.**  
> **AI가 80%까지 만들어준 바이브코딩 앱 — 망가진 마지막 20%를 100% 로컬에서 스캔하고 정밀 수리하세요.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Node.js >= 18](https://img.shields.io/badge/Node.js-%3E%3D18-brightgreen.svg)](https://nodejs.org/)
[![Dependencies: 0](https://img.shields.io/badge/Dependencies-0-success.svg)](#)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-Try%20in%20Browser-6366f1.svg)](https://jchanghun7.github.io/patchzero-local/)

> 🌐 **Live Interactive Demo (No Install Required / 설치 없이 브라우저에서 즉시 체험)**: **[https://jchanghun7.github.io/patchzero-local/](https://jchanghun7.github.io/patchzero-local/)**

`patchzero-local` is a **zero-dependency, MIT-licensed Node.js (ESM) CLI** that recursively scans your local codebase (automatically skipping `node_modules`, `.git`, build folders, and lockfiles), detects **20 common AI-generated ("vibe-coded") security vulnerabilities & production bugs**, scores your project from **0 to 100**, and generates a **copy-paste-ready Surgical Fix Prompt** for Cursor, Claude Code, Windsurf, GitHub Copilot, or ChatGPT.

**Zero cloud uploads. Zero API keys required. 100% offline local execution.**

---

## Quick Start / 빠른 시작

```bash
# 1. Clone & run immediately (zero npm install needed!)
git clone https://github.com/jchanghun7/patchzero-local.git
cd patchzero-local

# 2. Try the built-in buggy AI app demo
node ./bin/patchzero.js --file ./examples/buggy-ai-app.js

# 3. Generate a Surgical Fix Prompt for your AI editor
node ./bin/patchzero.js --file ./examples/buggy-ai-app.js --format prompt

# 4. Scan your own project folder and save the fix prompt
node ./bin/patchzero.js --dir /path/to/your-project --format prompt --out SURGICAL_FIX_PROMPT.md
```

Optional global link (로컬 전역 명령어 등록):
```bash
npm link
patchzero --dir ./src
```

---

## CLI Options / 명령어 옵션

| Option | Description (EN) | 설명 (KR) |
| :--- | :--- | :--- |
| `--dir <path>` | Recursively scan a directory (`node_modules`, `.git` excluded) | 폴더 재귀 스캔 (`node_modules`, `.git` 자동 제외) |
| `--file <path>` | Scan a single file | 단일 파일 스캔 |
| `--format <type>` | Output format: `text` \| `json` \| `prompt` (default: `text`) | 출력 형식: `text` \| `json` \| `prompt` (기본 `text`) |
| `--out <file>` | Write report or prompt directly to a file | 결과를 지정 파일로 저장 |
| `--fail-under <0-100>` | Exit with code `1` if Health Score is below threshold (CI gate) | 건강 점수가 기준 미만이면 종료코드 `1` 반환 (CI용) |
| `-v, --version` | Print CLI version | 버전 출력 |
| `-h, --help` | Show usage help | 도움말 출력 |

---

## 20 Built-in AI Code Rescue Rules / 20대 탐지 규칙

| Rule ID | Severity | Pattern Detected |
| :--- | :--- | :--- |
| `PZ001` | CRITICAL | Exposed API keys / secret tokens (`sk-`, `AIza`, `ghp_`, `AKIA`, `sk_live_`, etc.) |
| `PZ002` | CRITICAL | Open Firestore rules (`allow read, write: if true`) |
| `PZ003` | CRITICAL | SQL string concatenation / template interpolation injection |
| `PZ004` | CRITICAL | Dynamic code execution (`eval()`, `new Function()`) |
| `PZ005` | CRITICAL | Shell command injection (`exec()` / `execSync()` with interpolated input) |
| `PZ006` | HIGH | Raw HTML XSS injection (`dangerouslySetInnerHTML`, `v-html`, `.innerHTML =`) |
| `PZ007` | HIGH | Wildcard CORS policy (`cors('*')`, `origin: '*'`) |
| `PZ008` | HIGH | Disabled TLS verification (`rejectUnauthorized: false`) |
| `PZ009` | HIGH | Hardcoded passwords or JWT secrets |
| `PZ010` | HIGH | `.env` file present without `.env` rule in `.gitignore` |
| `PZ011` | HIGH | Potential React `useEffect` infinite loop (missing dependency array + `set*`) |
| `PZ012` | HIGH | Unchecked `fetch()` response before calling `.json()` |
| `PZ013` | MEDIUM | Empty `catch {}` block swallowing runtime errors |
| `PZ014` | MEDIUM | Hardcoded `localhost` / `127.0.0.1` URLs in app code |
| `PZ015` | MEDIUM | Predictable `Math.random()` used for tokens/secrets/IDs |
| `PZ016` | MEDIUM | Unfinished AI stubs (`TODO`, `FIXME`, `Not implemented`, `// ... existing code`) |
| `PZ017` | MEDIUM | Unbounded DB queries (`find({})`, `findMany()`, `SELECT *` without `LIMIT`) |
| `PZ018` | MEDIUM | Sensitive data (`password`, `token`, `apiKey`) printed to `console.log` |
| `PZ019` | LOW | Loose equality (`==` / `!=` instead of `===` / `!==`) |
| `PZ020` | LOW | Leftover `debugger` or `alert()` statements |

---

## Free Open-Source CLI vs. PatchZero Local Pro (5-in-1 Local Web Studio)

Need a visual drag-and-drop dashboard, interactive pre-launch security checklist, error-log root-cause analyzer, and 1-click surgical prompt workbench — with **zero monthly subscription**?

시각적 드래그&드롭 대시보드, 배포 전 체크리스트 감사기, 에러 로그 역추적기, 1클릭 정밀 수리 프롬프트 빌더까지 한 번에 쓰고 싶다면 **PatchZero Local Pro (5종 로컬 웹 스튜디오)**를 확인해 보세요.

| Feature / 기능 | `patchzero-local` (Free MIT CLI) | `PatchZero Local Pro` (5종 웹 스튜디오) |
| :--- | :---: | :---: |
| 100% Local & Offline (코드 외부 전송 0%) | Yes | Yes |
| 20 AI Vulnerability & Bug Patterns | Yes (CLI) | Yes (Visual Highlight + Interactive Filter) |
| 0–100 Health Score & Severity Breakdown | Terminal Text / JSON | Visual Gauge Dashboard + Category Charts |
| Surgical Fix Prompt Generator | Basic Markdown | Multi-Editor Presets (Cursor / Claude / Windsurf / Copilot) |
| Pre-Launch Security & Deploy Checklist Studio | — | Included (Auth, DB, Payment, Env, SEO) |
| Error Stacktrace & Root-Cause Rescue Workbench | — | Included (Instant Diagnosis & Patch Plan) |
| Zero-Install HTML Launcher (더블클릭 실행) | Node.js CLI | 5-in-1 Browser Web Studio (No Install) |
| Price / 가격 | **Free (MIT)** | **One-time purchase (월 구독료 0원)** |

👉 **Get PatchZero Local Pro (5종 웹 스튜디오 풀패키지)**: [https://ctee.kr/place/onesourcelab](https://ctee.kr/place/onesourcelab)

---

## Running Tests / 테스트 실행

```bash
npm test
```

Runs the full `node:test` unit & CLI integration test suite with zero external test frameworks.

---

## OneSource Lab Open-Source Ecosystem / 원소스랩 오픈소스 생태계

All tools are **100% local-first, zero-subscription, MIT-licensed** utilities built by [OneSource Lab](https://ctee.kr/place/onesourcelab):

| Repository | Category | Description (EN / KR) | Live Demo / Repo |
| :--- | :--- | :--- | :--- |
| **[`onesource-studio`](https://github.com/jchanghun7/onesource-studio)** | Content OS | Local-first multi-channel content repurposing CLI & studio / 1인 크리에이터 멀티채널 콘텐츠 자동 변환 엔진 | [GitHub](https://github.com/jchanghun7/onesource-studio) |
| **[`cashflow-local`](https://github.com/jchanghun7/cashflow-local)** | Finance OS | Offline bank/card CSV analyzer & cashflow runway calculator / 오프라인 가계부·사업자 현금흐름 분석기 | [GitHub](https://github.com/jchanghun7/cashflow-local) |
| **[`quoteflow-local`](https://github.com/jchanghun7/quoteflow-local)** | Freelance OS | Zero-dependency freelance quote, invoice & margin calculator / 프리랜서 견적서·인보이스·수익성 자동 계산기 | [GitHub](https://github.com/jchanghun7/quoteflow-local) |
| **[`patchzero-local`](https://github.com/jchanghun7/patchzero-local)** *(this repo)* | AI Code Rescue | Local AI ("vibe-coded") security scanner & surgical fix prompt CLI / AI 생성 코드 보안 취약점 로컬 스캐너 | [Live Demo](https://jchanghun7.github.io/patchzero-local/) · [GitHub](https://github.com/jchanghun7/patchzero-local) |

---

## License

MIT © 2026 [OneSourceLab](https://ctee.kr/place/onesourcelab)
