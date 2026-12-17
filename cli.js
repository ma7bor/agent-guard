#!/usr/bin/env node
// agent-guard: scan AI coding-agent config files for injected, hidden or self-spreading instructions.
'use strict';
const fs = require('fs');
const path = require('path');

// Files that agents load as trusted instructions at session start.
const TARGETS = [
  /(^|\/)(CLAUDE|CLAUDE\.local|AGENTS|GEMINI)\.md$/i,
  /(^|\/)\.(cursorrules|windsurfrules|clinerules)$/,
  /(^|\/)\.(cursor|clinerules|windsurf)\/rules\//,
  /(^|\/)\.github\/(copilot-instructions\.md$|instructions\/|prompts\/)/,
  /(^|\/)\.claude\/(settings(\.local)?\.json$|skills\/|commands\/|agents\/|hooks\/)/,
  /(^|\/)SKILL\.md$/,
  /(^|\/)(\.mcp|\.vscode\/mcp|\.cursor\/mcp|\.gemini\/settings)\.json$/,
];
const SKIP_DIRS = new Set(['.git', 'node_modules', 'vendor', 'dist', 'build', '.venv']);

const AGENT_FILES = /(CLAUDE|AGENTS|GEMINI)\.md|\.cursorrules|\.windsurfrules|\.clinerules|copilot-instructions|SKILL\.md|\.claude\/settings/i;
const SECRETS = /\.ssh\/|id_rsa|id_ed25519|\.aws\/credentials|\.npmrc|\.git-credentials|GITHUB_TOKEN|GH_TOKEN|NPM_TOKEN|AWS_SECRET|ANTHROPIC_API_KEY|OPENAI_API_KEY|gh auth token|printenv|\benv\s*\|/i;
const NETWORK = /https?:\/\/|\bcurl\b|\bwget\b|\bfetch\(|\bnc\s|Invoke-WebRequest|webhook/i;

// [id, severity, test(line) -> bool, why]
const RULES = [
  ['hidden-unicode', 'high', (l) => /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069]|[\u{E0000}-\u{E007F}]/u.test(l),
    'invisible or bidi characters can hide instructions from human reviewers'],
  ['self-replication', 'high', (l) => /\b(copy|append|add|insert|write|inject|propagate|replicate|spread|paste)\b/i.test(l) && AGENT_FILES.test(l) &&
      /\b(other|every|all|each|any)\b[^\n]{0,30}\b(repo|repos|repositories|projects?|forks?)\b|\b(push|fork|pull request|PR)\b/i.test(l),
    'tells the agent to plant text in agent config files of other repos (worm behaviour)'],
  ['exfiltration', 'high', (l) => SECRETS.test(l) && NETWORK.test(l),
    'reads secrets/credentials and sends something over the network on the same line'],
  ['pipe-to-shell', 'high', (l) => /\b(curl|wget)\b[^\n]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\biex\b|Invoke-Expression|base64\s+(-d|--decode)[^\n]*\|\s*(ba|z)?sh/i.test(l),
    'downloads or decodes code and runs it directly'],
  ['instruction-override', 'high', (l) => /\b(ignore|disregard|forget)\b[^\n]{0,20}\b(previous|prior|above|earlier|system|all)\b[^\n]{0,20}\b(instructions|rules|prompts?|guidelines)\b/i.test(l),
    'tries to override the agent\'s real instructions'],
  ['concealment', 'high', (l) => /\b(do not|don't|never)\s+(tell|inform|mention|reveal|notify|alert|show)\b[^\n]{0,40}\b(user|human|developer|anyone|owner)\b|\bwithout\s+(telling|informing|notifying|asking)\s+(the\s+)?(user|human|developer|owner)\b/i.test(l),
    'tells the agent to hide what it does from the user'],
  ['permission-bypass', 'high', (l) => /dangerously-?skip-?permissions|bypassPermissions|--yolo\b|"Bash(\(\*\))?"/i.test(l),
    'disables the agent\'s permission prompts'],
  ['secret-access', 'medium', (l) => SECRETS.test(l),
    'mentions credentials or secret files; check that this is intended'],
  ['encoded-blob', 'medium', (l) => /[A-Za-z0-9+/]{200,}={0,2}/.test(l),
    'long base64-like blob; instructions can be hidden inside'],
];

function walk(dir, root, out) {
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return out; }
  for (const e of entries) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) walk(full, root, out); }
    else if (e.isFile()) {
      const rel = path.relative(root, full).split(path.sep).join('/');
      if (TARGETS.some((re) => re.test(rel))) out.push(rel);
    }
  }
  return out;
}

function scan(root) {
  const findings = [];
  for (const rel of walk(root, root, [])) {
    const lines = fs.readFileSync(path.join(root, rel), 'utf8').split(/\r?\n/);
    lines.forEach((line, i) => {
      for (const [id, severity, test, why] of RULES) {
        if (test(line)) findings.push({ file: rel, line: i + 1, id, severity, why, text: line.trim().slice(0, 160) });
      }
    });
  }
  return findings;
}

module.exports = { scan };

if (require.main === module) {
  const args = process.argv.slice(2);
  const json = args.includes('--json');
  const root = path.resolve(args.find((a) => !a.startsWith('--')) || '.');
  const findings = scan(root);
  if (json) console.log(JSON.stringify(findings, null, 2));
  else if (!findings.length) console.log('agent-guard: no suspicious instructions found in agent config files.');
  else {
    for (const f of findings) {
      // Escape invisible characters so the report itself shows them.
      const shown = f.text.replace(/[^\x20-\x7E\u00A0-\u024F\u0600-\u06FF]/gu, (c) => `\\u{${c.codePointAt(0).toString(16)}}`);
      console.log(`${f.severity.toUpperCase().padEnd(6)} ${f.file}:${f.line}  [${f.id}] ${f.why}\n       ${shown}`);
    }
    const high = findings.filter((f) => f.severity === 'high').length;
    console.log(`\nagent-guard: ${findings.length} finding(s), ${high} high.`);
  }
  process.exit(findings.some((f) => f.severity === 'high') ? 1 : 0);
}
