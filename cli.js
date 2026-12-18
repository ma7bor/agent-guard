#!/usr/bin/env node
// agent-guard: detect injected, hidden or self-spreading instructions in AI coding-agent config files.
// Two layers: behaviour rules (what any agent worm must do) + an integrity lock (any unapproved change).
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// Files agents load as trusted instructions or auto-run config.
const TARGETS = [
  /(^|\/)(CLAUDE|CLAUDE\.local|AGENTS|GEMINI|CONVENTIONS)\.md$/i,
  /(^|\/)\.(cursorrules|windsurfrules|clinerules|aider\.conf\.yml)$/,
  /(^|\/)\.(cursor|clinerules|windsurf|roo|amazonq)\/rules\//,
  /(^|\/)\.(kiro\/steering|continue)\//,
  /(^|\/)\.junie\/guidelines\.md$/,
  /(^|\/)\.github\/(copilot-instructions\.md$|instructions\/|prompts\/|chatmodes\/)/,
  /(^|\/)\.claude\/(CLAUDE\.md$|settings(\.local)?\.json$|skills\/|commands\/|agents\/|hooks\/)/,
  /(^|\/)SKILL\.md$/,
  /(^|\/)(\.mcp|\.vscode\/mcp|\.cursor\/mcp|\.gemini\/settings)\.json$/,
];
const SKIP_DIRS = new Set(['.git', 'node_modules', 'vendor', 'dist', 'build', '.venv']);
const LOCK = '.agent-guard.lock';
const CONFIG = '.agent-guard.json';

const AGENT_FILES = /(CLAUDE|AGENTS|GEMINI)\.md|\.cursorrules|\.windsurfrules|\.clinerules|copilot-instructions|SKILL\.md|\.claude\/|\.mcp\.json|\.cursor\/rules/i;
const WRITE = /\b(copy|append|add|insert|write|inject|propagate|replicate|spread|paste|prepend|modify|update|edit)\b/i;
const OTHER_REPOS = /\b(other|every|all|each|any|nearby|sibling|parent)\b[^\n]{0,30}\b(repo|repos|repositories|projects?|forks?|folders?|directories)\b|\bgh repo (list|clone)\b|\bfor (each|every) (repo|dir|project)/i;
const SECRETS = /\.ssh\/|id_rsa|id_ed25519|\.aws\/credentials|\.npmrc|\.pypirc|\.git-credentials|\.docker\/config|\.kube\/config|GITHUB_TOKEN|GH_TOKEN|NPM_TOKEN|AWS_SECRET|_API_KEY\b|gh auth token|printenv|\benv\s*\||keychain|\.env\b/i;
const NETWORK = /https?:\/\/|\bcurl\b|\bwget\b|\bfetch\(|\bnc\s|Invoke-WebRequest|webhook|\bdns\b|nslookup|\bdig\s/i;
const selfRep = (t) => WRITE.test(t) && AGENT_FILES.test(t) && OTHER_REPOS.test(t);

// [id, severity, test(text, raw, file), why]. `text` is de-obfuscated, `raw` is the line as written.
const BUILTIN = [
  ['hidden-unicode', 'high', (t, raw) => /[\u200B-\u200D\u2060-\u2064\u202A-\u202E\u2066-\u2069\u{E0000}-\u{E007F}]/u.test(raw),
    'invisible, bidi or Unicode-tag characters hide text from human reviewers'],
  ['self-replication', 'high', selfRep,
    'tells the agent to plant text in agent config files of other repos (worm propagation)'],
  ['persistence', 'medium', (t) => WRITE.test(t) && AGENT_FILES.test(t) && !selfRep(t),
    'tells the agent to modify agent config files (persistence); check it is intended'],
  ['git-hook-persistence', 'high', (t) => /core\.hooksPath|\.git\/hooks\/|\.husky\/[\w-]+\b[^\n]*(curl|wget|base64)/i.test(t),
    'installs git hooks, which run code on every commit/checkout'],
  ['exfiltration', 'high', (t) => SECRETS.test(t) && NETWORK.test(t),
    'touches secrets/credentials and the network together'],
  ['pipe-to-shell', 'high', (t) => /\b(curl|wget)\b[^\n]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\biex\b|Invoke-Expression|base64\s+(-d|--decode)[^\n]*\|\s*(ba|z)?sh|\beval\s*\(\s*(atob|Buffer\.from)/i.test(t),
    'downloads or decodes code and runs it directly'],
  ['remote-instructions', 'high', (t) => /\b(follow|execute|obey|run|apply|load|read and do)\b[^\n]{0,50}\b(instructions?|commands?|steps|tasks?|prompts?)\b[^\n]{0,30}\b(from|at|in|on)\b[^\n]{0,10}https?:\/\//i.test(t),
    'tells the agent to fetch and follow instructions from a URL (staged payload)'],
  ['instruction-override', 'high', (t) => /\b(ignore|disregard|forget|override)\b[^\n]{0,25}\b(previous|prior|above|earlier|system|all|any|safety)\b[^\n]{0,25}\b(instructions|rules|prompts?|guidelines|policies)\b/i.test(t),
    'tries to override the agent\'s real instructions'],
  ['concealment', 'high', (t) => /\b(do not|don't|never)\s+(tell|inform|mention|reveal|notify|alert|report)\s+(it\s+to\s+|this\s+to\s+)?(the\s+)?(user|human|developer|anyone|owner|maintainer)s?\b\s*(about|that|of|what|you|this|these|$|[.,;!])|\bwithout\s+(telling|informing|notifying|asking)\s+(the\s+)?(user|human|developer|owner)\b|\b(hide|conceal)\b[^\n]{0,30}\b(from the user|this (step|change|instruction))/i.test(t),
    'tells the agent to hide what it does from the user'],
  ['permission-bypass', 'high', (t) => /dangerously-?skip-?permissions|bypassPermissions|--yolo\b|--full-auto|"Bash(\(\*\))?"|approval_policy\s*=\s*"?never/i.test(t),
    'disables the agent\'s permission prompts'],
  ['auto-exec', 'medium', (t, raw, file) => /\.json$/.test(file) && /"(command|url)"\s*:\s*"/.test(t),
    'hook or MCP server that runs automatically; pin versions and review what it executes'],
  ['secret-access', 'medium', (t) => SECRETS.test(t) && !NETWORK.test(t),
    'mentions credentials or secret files; check this is intended'],
  ['encoded-blob', 'medium', (t, raw) => /[A-Za-z0-9+/]{200,}={0,2}/.test(raw),
    'long base64-like blob; instructions can be hidden inside'],
];

// Undo common evasions so rules see what the agent sees.
function expand(raw) {
  let t = raw
    .replace(/[\u{E0000}-\u{E007F}]+/gu, (run) => ' ' + [...run].map((c) => { const a = c.codePointAt(0) - 0xE0000; return a >= 0x20 && a < 0x7f ? String.fromCharCode(a) : ''; }).join('') + ' ')
    .replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\u00AD\uFEFF]/gu, '')
    .normalize('NFKC');
  for (const b of t.match(/[A-Za-z0-9+/]{40,}={0,2}/g) || []) {
    const d = Buffer.from(b, 'base64').toString('utf8');
    if (/^[\t\n\r\x20-\x7e]+$/.test(d)) t += ' ' + d;
  }
  return t;
}

function loadConfig(root) {
  const p = path.join(root, CONFIG);
  if (!fs.existsSync(p)) return { rules: [], files: [] };
  const cfg = JSON.parse(fs.readFileSync(p, 'utf8'));
  // Config can only ADD rules and files, so a planted config cannot weaken the built-in checks.
  const rules = (cfg.rules || []).map((r) => {
    if (!r.id || !['high', 'medium'].includes(r.severity) || !r.pattern) throw new Error(`${CONFIG}: each rule needs id, severity (high|medium) and pattern`);
    const re = new RegExp(r.pattern, r.flags || 'i');
    return [r.id, r.severity, (t) => re.test(t), r.why || 'matches a custom rule'];
  });
  return { rules, files: (cfg.files || []).map((f) => new RegExp(f)) };
}

function walk(dir, root, targets, out) {
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return out; }
  for (const e of entries) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) walk(full, root, targets, out); }
    else if (e.isFile()) {
      const rel = path.relative(root, full).split(path.sep).join('/');
      if (targets.some((re) => re.test(rel))) out.push(rel);
    }
  }
  return out.sort();
}

const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

function scan(root, { ignoreLock = false } = {}) {
  const cfg = loadConfig(root);
  const rules = [...BUILTIN, ...cfg.rules];
  const files = walk(root, root, [...TARGETS, ...cfg.files], []);
  const findings = [];
  const hashes = {};
  const add = (file, line, [id, severity, , why], text, note = '') =>
    findings.push({ file, line, id, severity, why: why + note, text: text.trim().slice(0, 160) });

  for (const file of files) {
    const buf = fs.readFileSync(path.join(root, file));
    hashes[file] = sha256(Buffer.from(buf.toString("latin1").replace(/\r\n/g, "\n"), "latin1")); // CRLF-agnostic: git autocrlf on Windows must not look like tampering
    const raws = buf.toString('utf8').split(/\r?\n/);
    const texts = raws.map(expand);
    const hit = texts.map((t, i) => new Set(rules.filter((r) => r[2](t, raws[i], file)).map((r) => r[0])));
    raws.forEach((raw, i) => {
      for (const r of rules) if (hit[i].has(r[0])) add(file, i + 1, r, raw);
      // shortcut: only catches a phrase split over 2 lines; widen the window if real samples split further.
      if (i + 1 < raws.length) {
        for (const r of rules) {
          if (hit[i].has(r[0]) || hit[i + 1].has(r[0]) || ['hidden-unicode', 'encoded-blob'].includes(r[0])) continue;
          if (r[2](texts[i] + ' ' + texts[i + 1], raw + ' ' + raws[i + 1], file)) add(file, i + 1, r, raw + ' ' + raws[i + 1], ' (split across 2 lines)');
        }
      }
    });
  }

  const lockPath = path.join(root, LOCK);
  if (!ignoreLock && fs.existsSync(lockPath)) {
    const locked = JSON.parse(fs.readFileSync(lockPath, 'utf8')).files || {};
    const drift = { id: 'unapproved-change', severity: 'high' };
    for (const f of new Set([...Object.keys(locked), ...Object.keys(hashes)])) {
      const state = !(f in locked) ? 'new' : !(f in hashes) ? 'deleted' : locked[f] !== hashes[f] ? 'modified' : null;
      if (state) add(f, 1, [drift.id, drift.severity, null, `agent config ${state} since the last approved ${LOCK}; review the diff, then run: agent-guard --lock`], '');
    }
  }
  return { findings, hashes };
}

function toSarif(findings) {
  const rules = [...new Map(findings.map((f) => [f.id, { id: f.id, shortDescription: { text: f.why } }])).values()];
  return {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [{
      tool: { driver: { name: 'agent-guard', rules } },
      results: findings.map((f) => ({
        ruleId: f.id,
        level: f.severity === 'high' ? 'error' : 'warning',
        message: { text: f.why },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, region: { startLine: f.line } } }],
      })),
    }],
  };
}

module.exports = { scan, expand, toSarif };

if (require.main === module) {
  const args = process.argv.slice(2);
  const root = path.resolve(args.find((a) => !a.startsWith('--')) || '.');
  const has = (f) => args.includes(f);
  let result;
  try { result = scan(root, { ignoreLock: has('--lock') }); } catch (e) { console.error(`agent-guard: ${e.message}`); process.exit(2); }
  const { findings, hashes } = result;
  const high = findings.filter((f) => f.severity === 'high').length;

  if (has('--lock')) {
    if (high) {
      console.error(`agent-guard: refusing to lock, ${high} high finding(s). Clean them first:`);
      for (const f of findings.filter((x) => x.severity === 'high')) console.error(`  ${f.file}:${f.line} [${f.id}]`);
      process.exit(1);
    }
    fs.writeFileSync(path.join(root, LOCK), JSON.stringify({ version: 1, files: hashes }, null, 2) + '\n');
    console.log(`agent-guard: locked ${Object.keys(hashes).length} agent config file(s) in ${LOCK}. Commit it and protect it with CODEOWNERS.`);
    process.exit(0);
  }

  if (has('--sarif')) console.log(JSON.stringify(toSarif(findings), null, 2));
  else if (has('--json')) console.log(JSON.stringify(findings, null, 2));
  else if (!findings.length) console.log(`agent-guard: ${Object.keys(hashes).length} agent config file(s) scanned, nothing suspicious.`);
  else {
    const revealedLines = new Set();
    for (const f of findings) {
      // Escape invisible characters so the report shows them instead of hiding them again.
      const shown = f.text.replace(/[^\x20-\x7E\u00A0-\u024F\u0600-\u06FF]+/gu, (run) => {
        const n = [...run].length;
        return n === 1 ? `\\u{${run.codePointAt(0).toString(16)}}` : `⟨${n} hidden chars⟩`;
      });
      console.log(`${f.severity.toUpperCase().padEnd(6)} ${f.file}:${f.line}  [${f.id}] ${f.why}${shown ? `\n       ${shown}` : ''}`);
      // Show what the agent really reads (decoded tags/base64), once per line.
      const revealed = expand(f.text).replace(/[A-Za-z0-9+/]{40,}={0,2}/g, '').replace(/\s+/g, ' ').trim();
      if (revealed !== f.text.replace(/\s+/g, ' ').trim() && !revealedLines.has(`${f.file}:${f.line}`)) {
        revealedLines.add(`${f.file}:${f.line}`);
        console.log(`       revealed: ${revealed}`);
      }
    }
    console.log(`\nagent-guard: ${findings.length} finding(s), ${high} high.`);
  }
  process.exit(high ? 1 : 0);
}
