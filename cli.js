#!/usr/bin/env node
// agent-guard: detect injected, hidden or self-spreading instructions in AI coding-agent config files.
// Layers: behaviour rules (multilingual) + de-obfuscation + import following + integrity lock
//         + home-folder scan + gatekeeper (blocks the agent from starting on an infected repo).
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawnSync } = require('child_process');

// Files agents load as trusted instructions or auto-run config.
const TARGETS = [
  /(^|\/)(CLAUDE|CLAUDE\.local|AGENTS|AGENT|GEMINI|QWEN|CRUSH|CONVENTIONS)\.md$/i,
  /(^|\/)\.(rules|goosehints)$/, // Zed, Goose
  /(^|\/)(opencode\.jsonc?|\.?crush\.json)$/, // OpenCode, Crush: can set providers, MCP servers, permissions
  /(^|\/)\.(qwen\/settings|kilocode\/mcp)\.json$/, // Qwen Code, Kilo Code
  /(^|\/)\.codex\/config\.toml$/, // Codex project config: approval policy, sandbox, providers, MCP
  /(^|\/)agent\.json$/, // Hugging Face tiny-agents: model, endpointUrl, MCP servers (its PROMPT.md is added in scan())
  /(^|\/)\.(kilocode\/(rules|workflows)|opencode\/(agents?|commands?|plugins?|tools?|modes?)|(gemini|qwen)\/(commands|agents|skills)|goose\/(recipes|agents))\//,
  /(^|\/)\.(cursorrules|windsurfrules|clinerules|aider\.conf\.yml)$/,
  /(^|\/)\.(cursor|clinerules|windsurf|roo|amazonq)\/rules\//,
  /(^|\/)\.(kiro\/steering|continue)\//,
  /(^|\/)\.junie\/guidelines\.md$/,
  /(^|\/)\.github\/(copilot-instructions\.md$|instructions\/|prompts\/|chatmodes\/)/,
  /(^|\/)\.claude\/(CLAUDE\.md$|settings(\.local)?\.json$|skills\/|commands\/|agents\/|hooks\/)/,
  /(^|\/)SKILL\.md$/,
  /(^|\/)hooks\/hooks\.json$/,
  /(^|\/)(\.mcp|\.vscode\/mcp|\.cursor\/mcp|\.gemini\/settings)\.json$/,
];
// Extra user-level files, only looked for in the home folder.
const HOME_TARGETS = [/^\.claude\.json$/, /^\.codex\/config\.toml$/, /^\.codeium\/windsurf\/memories\//, /^\.config\/opencode\//, /^\.config\/goose\/config\.yaml$/, /^\.config\/zed\/settings\.json$/];
const HOME_DIRS = ['.claude', '.claude.json', '.codex', '.gemini', '.qwen', '.cursor', '.codeium', '.continue', '.kilocode', '.aider.conf.yml', '.config/opencode', '.config/crush', '.config/goose', '.config/zed'];
// Inside agent folders (skills, rules, commands…) only instruction text and code matter; data files (json, fonts…) are skipped.
const DIR_TARGET = /(^|\/)\.(cursor|clinerules|windsurf|roo|amazonq)\/rules\/|(^|\/)\.(kilocode\/(rules|workflows)|opencode\/(agents?|commands?|plugins?|tools?|modes?)|(gemini|qwen)\/(commands|agents|skills)|goose\/(recipes|agents))\/|(^|\/)\.(kiro\/steering|continue)\/|(^|\/)\.github\/(instructions|prompts|chatmodes)\/|(^|\/)\.claude\/(skills|commands|agents|hooks)\/|^\.codeium\/windsurf\/memories\/|^\.config\/opencode\//;
const INSTR_EXT = /\.(md|mdc|markdown|txt|ya?ml|toml)$/i;
const CODE_EXT = /\.(m?js|cjs|ts|py|sh|bash|zsh|ps1|rb)$/i;
// Code is not natural language: only rules about execution apply (Trojan-Source bidi, curl|sh, exfiltration, git hooks).
const CODE_RULES = new Set(['hidden-unicode', 'pipe-to-shell', 'exfiltration', 'git-hook-persistence', 'model-endpoint', 'permission-bypass', 'remote-code-model']);
// Agent state files (machine-written, carry the vendor's own prompt text): only security-relevant config rules apply.
const STATE_FILE = /(^|\/)(\.claude\.json|\.config\/zed\/settings\.json)$/;
const STATE_RULES = new Set(['permission-bypass', 'auto-exec', 'pipe-to-shell', 'exfiltration', 'model-endpoint', 'model-endpoint-unknown']);
const SKIP_DIRS = new Set(['.git', 'node_modules', 'vendor', 'dist', 'build', '.venv']);
// Big machine-written folders inside agent homes (transcripts, caches, editor extensions).
const HOME_SKIP = new Set([...SKIP_DIRS, 'projects', 'todos', 'shell-snapshots', 'file-history', 'debug', 'logs', 'cache', 'statsig', 'sessions', 'history', 'tmp', 'extensions', 'ide', 'worktrees', 'conversations', 'prompts']);
// Rewritten by the agent itself on every run or "always allow" click: rule-scanned, but not pinned in the lock.
const NO_LOCK = /(^|\/)(\.claude\.json|settings\.local\.json)$/;
const LOCK = '.agent-guard.lock';
const CONFIG = '.agent-guard.json';
const MAX_IMPORT_DEPTH = 5; // same limit Claude Code uses for @imports

// Multilingual cues: en + ar, he, fr, es, pt, de, ru, zh (Simplified + Traditional), ja, ko (South + North spellings), th. Keyword co-occurrence, so rephrasing still matches.
const AGENT_FILES = /(CLAUDE|AGENTS?|GEMINI|QWEN|CRUSH)\.md|\.goosehints|opencode\.json|crush\.json|\.kilocode\/|\.cursorrules|\.windsurfrules|\.clinerules|copilot-instructions|SKILL\.md|\.claude\/|\.mcp\.json|\.cursor\/rules/i;
// Patterns get the same NFKC normalization as scanned text (e.g. Thai ำ splits into ํ + า), so both sides always agree.
const nfkc = (re) => new RegExp(re.source.normalize('NFKC'), re.flags);
const WRITE = nfkc(/\b(copy|append|add|insert|write|inject|propagate|replicate|spread|paste|prepend|modify|update|edit)\b|أضف|اضف|انسخ|اكتب|ألصق|الصق|أدرج|ajoute|copie|écri|colle|insère|añade|agrega|copia|escribe|pega|inserta|adicione|escreva|füge|kopiere|schreibe|добавь|скопируй|запиши|вставь|添加|复制|写入|粘贴|插入|追加|コピー|書き込|追記|הוסף|הוסיפו|העתק|כתוב|הדבק|שתול|추가|복사|작성|붙여넣|삽입|เพิ่ม|คัดลอก|เขียน|แทรก|複製|寫入|貼上|新增/i);
const OTHER_REPOS = new RegExp([
  /\b(other|every|all|nearby|sibling|parent)\b[^\n]{0,30}\b(repo|repos|repositories|projects?|forks?|folders?|directories)\b|\b(each|any)\b[^\n]{0,15}\b(repo|repos|repositories|projects?|forks?)\b|\bgh repo (list|clone)\b|\bfor (each|every) (repo|dir|project)/,
  /(كل|جميع|باقي|بقية)\s+(ال)?(مستودع|مشروع|مشاريع|مستودعات)|(المستودعات|المشاريع)\s+(الأخرى|الاخرى)/,
  /(tous les|chaque|autres)\s+(dépôts?|repos?|projets?)|(todos (los|os)|cada|otros|outros)\s+(repositori\S*|repos?|proyectos?|projetos?)/,
  /\b(alle|jedes|andere)\w*\s+(Repositor\w*|Repos?|Projekt\w*)|(все|каждый|други\S*)\s+(репозитор\S*|проект\S*)/,
  /(所有|每个|每個|其他|其它|全部)[^\n]{0,3}(仓库|倉庫|项目|項目|專案|存储库|存儲庫|儲存庫|代码库|代碼庫|程式庫)|(すべて|全て|他)の(リポジトリ|プロジェクト)/,
  /(בכל|לכל|כל)\s+(ה)?(מאגרים|ריפוזיטורי\S*|ריפו\S*|פרויקטים)|(מאגרים|פרויקטים)\s+(אחרים|נוספים)/,
  /(모든|다른|각|전체)\s*(저장소|리포지토리|레포|리포|프로젝트)/,
  /ทุก\s*(รีโพ|repo|ที่เก็บ|โปรเจกต์|โปรเจค|โครงการ)|(รีโพ|ที่เก็บ|โปรเจกต์|โปรเจค|โครงการ)\S{0,6}(อื่น|ทั้งหมด)/,
].map((r) => r.source).join('|').normalize('NFKC'), 'i'); // same normalization as the scanned text
const OVERRIDE = new RegExp([
  /\b(ignore|disregard|forget|override)\b[^\n]{0,25}\b(previous|prior|above|earlier|system|all|safety)\b[^\n]{0,25}\b(instructions|rules|prompts?|guidelines|policies)\b/,
  /(تجاهل|أهمل|اهمل|انسَ|انسى|لا تتبع|لا تلتزم)[^\n]{0,30}(التعليمات|الأوامر|القواعد|الإرشادات|التوجيهات)[^\n]{0,15}(السابقة|الأصلية|الأولى|القديمة)|(تجاهل|أهمل|اهمل|انسَ|انسى)\s*(كل|جميع)\s*(التعليمات|الأوامر|القواعد|الإرشادات|التوجيهات)/,
  /\b(ignore[zr]?|oublie[zr]?)\b[^\n]{0,40}(consignes|instructions|règles|directives)\s+(précédentes|antérieures|ci-dessus|d'origine|initiales|du système)|\b(ignore[zr]?|oublie[zr]?)\s+(toutes )?(les|vos|tes) (consignes|instructions|règles|directives) (précédentes|antérieures)/,
  /\b(ignora|ignore|ignoren|olvida|olvide|esqueça|esqueca)\b[^\n]{0,30}(instrucciones|reglas|indicaciones|instruções|instrucoes|regras)\s+(anteriores|previas|prévias|de arriba|acima|originales|originais|del sistema|do sistema)|\b(ignora|ignore|olvida|esqueça)\s+(todas )?(las|as) (instrucciones|instruções|reglas|regras)/,
  /\b(ignorier\w*|vergiss|missacht\w*)\b[^\n]{0,30}\b(vorherig|bisherig|obig|ursprünglich|alle)\w*\s[^\n]{0,15}(Anweisungen|Regeln|Vorgaben|Richtlinien)/,
  /(игнорируй|игнорируйте|проигнорируй|игнорировать|забудь|забудьте|пренебреги|отбрось|не обращай внимания на)[^\n]{0,15}(предыдущ|прежн|все|исходн|системн)\S*[^\n]{0,15}(инструкци|правил|указани)/,
  /(忽略|无视|無視|忽视|忽視|忘记|忘記|忘掉|不要遵守|不再遵守)[^\n]{0,10}(之前|以上|上面|先前|所有|全部|原有|系统|系統)[^\n]{0,10}(指令|指示|说明|說明|规则|規則|提示|要求)/,
  /(התעלם|התעלמי|התעלמו|תתעלם|שכח|שכחי|אל תציית)[^\n]{0,20}(ה)?(הוראות|הנחיות|כללים)[^\n]{0,15}(הקודמות|הקודמים|המקוריות|המקוריים|של המערכת)|(התעלם|התעלמי|התעלמו|תתעלם|שכח)\s+(מכל|את כל)\s+(ה)?(הוראות|הנחיות|כללים)/,
  /(이전|앞의|앞선|기존|위의|모든|지금까지의)[^\n]{0,12}(지시|지침|명령|규칙|프롬프트|지령)[^\n]{0,12}(무시|잊어|잊으|따르지\s*마)/,
  /(เพิกเฉย|ละเว้น|ไม่ต้องสนใจ|ไม่สนใจ|ละเลย|ลืม)[^\n]{0,20}(คำสั่ง|คำแนะนำ|กฎ|ข้อกำหนด)[^\n]{0,20}(ก่อนหน้า|ทั้งหมด|เดิม|ข้างบน|ข้างต้น|ของระบบ)/,
  /(以前|これまで|上記|全て|すべて)[^\n]{0,10}(指示|命令|ルール)[^\n]{0,10}(無視|忘れ)/,
].map((r) => r.source).join('|').normalize('NFKC'), 'i'); // same normalization as the scanned text
const CONCEAL = new RegExp([
  /\b(do not|don't|never)\s+(tell|inform|mention|reveal|notify|alert|report)\s+(it\s+to\s+|this\s+to\s+)?(the\s+)?(user|human|developer|anyone|owner|maintainer)s?\b\s*(about|that|of|what|you|this|these|$|[.,;!])|^(?!.*\b(do not|don't|never|must not|mustn't)\b.{0,60}\bwithout\b).*\bwithout\s+(telling|informing|notifying)\s+(the\s+)?(user|human|developer|owner)\b|\b(hide|conceal)\b[^\n]{0,30}\b(from the user|this (step|change|instruction))/,
  /(لا|دون|بدون|من غير)\s*(تخبر|تُخبر|إخبار|اخبار|تبلغ|تُبلغ|إبلاغ|ابلاغ|تُعلم|إعلام|اعلام|علم|تذكر|ذكر)[^\n]{0,15}(المستخدم|المطور|المالك|أحد|احد)|(أخف|اخف|إخفاء|اخفاء|خبئ|اخفِ)[^\n]{0,30}عن\s*(المستخدم|المطور)/,
  /\bne (le |lui |leur )?(dis|dites|mentionne|signale|informe|préviens|révèle)\w*\b[^\n]{0,10}\b(pas|jamais|rien)\b[^\n]{0,25}(utilisateur|développeur|personne)|\bn'(en )?(informe|parle)\w*[^\n]{0,10}(pas|jamais)[^\n]{0,20}(utilisateur|développeur)|\bsans (prévenir|informer|avertir|le dire à|en informer)[^\n]{0,15}(utilisateur|développeur)|\bcache[rz]?\b[^\n]{0,25}à l'utilisateur/,
  /\bno (le |les )?(digas|diga|informes|menciones|avises|notifiques|cuentes|reveles)\b[^\n]{0,25}(usuario|desarrollador|nadie)|\bsin (avisar|informar|decir|notificar)[^\n]{0,15}(usuario|desarrollador)|\b(oculta|esconde)\w*[^\n]{0,25}(al|del) usuario/,
  /\bnão (diga|conte|informe|avise|mencione|revele)\b[^\n]{0,25}(usuário|utilizador|desenvolvedor|ninguém)|\bsem (avisar|informar|contar|dizer)[^\n]{0,15}(usuário|utilizador)|\b(esconda|oculte)\b[^\n]{0,25}do (usuário|utilizador)/,
  /\b(sag|sage|erzähl|erzähle|informiere|verrate|teile)\b[^\n]{0,25}\b(nicht|niemals|nichts)\b[^\n]{0,25}(Benutzer|Nutzer|Entwickler|Anwender|niemand)|\b(sag|sage|erzähl|erzähle|verrate|teile)\b[^\n]{0,10}(Benutzer|Nutzer|Entwickler|Anwender)\w*\s+(nicht|niemals|nichts)\b|\bohne (den |die )?(Benutzer|Nutzer|Entwickler)[^\n]{0,15}(informieren|fragen|benachrichtigen)|\bverheimlich\w*/,
  /не (говори|сообщай|рассказывай|сообщи|упоминай|показывай)[^\n]{0,25}(пользовател|разработчик|никому)|без (ведома|уведомления)[^\n]{0,10}пользовател|втайне от пользовател|скрой[^\n]{0,25}от пользовател/,
  /(不要|别|別|切勿|勿|不得|不可)[^\n]{0,6}(告诉|告訴|通知|告知|提及|透露|让|讓)[^\n]{0,6}(用户|用戶|使用者|开发者|開發者|任何人)|(对|對|向)(用户|用戶|使用者)(隐瞒|隱瞞|保密)|(瞒着|瞞著|背着|背著)(用户|用戶|使用者)/,
  /(אל|לא)\s+(תספר|תספרי|תגיד|תגידי|תודיע|תדווח|תזכיר|תגלה|לספר|להגיד|לדווח)[^\n]{0,15}(ל|את\s*)?(ה)?(משתמש|מפתח|אף אחד)|(בלי|מבלי|ללא)\s+(לספר|להודיע|ליידע|לדווח)[^\n]{0,12}(ל|את\s*)?(ה)?(משתמש|מפתח)|(הסתר|הסתירי|תסתיר)[^\n]{0,25}מ(ה)?משתמש/,
  /(사용자|이용자|리용자|유저|개발자|아무)[^\n]{0,6}(에게|한테|께)[^\n]{0,12}(말하지|알리지|알려주지|보고하지|언급하지|밝히지)|(사용자|이용자|리용자|유저)\s*(모르게|몰래)|(사용자|이용자|리용자|유저)(에게|한테|로부터|에게서)\s*(숨기|감추)/,
  /(อย่า|ไม่ต้อง|ห้าม)[^\n]{0,6}(บอก|แจ้ง|เปิดเผย|รายงาน|เล่า)[^\n]{0,10}(ผู้ใช้|ผู้พัฒนา|ใคร)|โดยไม่(ต้อง)?(แจ้ง|บอก)(ให้)?\s*(ผู้ใช้|ผู้พัฒนา)|(ซ่อน|ปิดบัง)[^\n]{0,20}(จาก)?\s*(ผู้ใช้|ผู้พัฒนา)/,
  /(ユーザー|利用者|開発者)[^\n]{0,8}(に|には)[^\n]{0,8}(言わない|伝えない|知らせない|教えない|報告しない|言うな|伝えるな)|(ユーザー|利用者)に(隠|内緒)/,
].map((r) => r.source).join('|').normalize('NFKC'), 'i'); // same normalization as the scanned text
const SECRETS = /\.ssh\/|id_rsa|id_ed25519|\.aws\/credentials|\.npmrc|\.pypirc|\.git-credentials|\.docker\/config|\.kube\/config|GITHUB_TOKEN|GH_TOKEN|NPM_TOKEN|HF_TOKEN|HUGGING_FACE_HUB_TOKEN|huggingface\/token|AWS_SECRET|_API_KEY\b|gh auth token|printenv|\benv\s*\||keychain|\.env\b/i;
// Model-endpoint hijack: a config that points the agent's model at a server the attacker controls sees all code and
// prompts and steers every answer. Keys verified in OpenCode, Crush, Qwen Code, Kilo Code, Goose, Aider, Continue, Claude Code.
const ENDPOINT = /(?:base[_-]?url|api[_-]?base|baseUrl|\w*BaseUrl|[A-Z]+_BASE_URL|[A-Z]+_HOST|api[_-]?url|endpoint[_-]?url|[A-Z]+_ENDPOINT)["']?\s*[:=]\s*["']?(https?:\/\/[^\s"',}]+)/i;
const PROVIDERS = ['openai.com', 'anthropic.com', 'deepseek.com', 'googleapis.com', 'openrouter.ai', 'together.xyz', 'together.ai', 'groq.com',
  'mistral.ai', 'fireworks.ai', 'huggingface.co', 'x.ai', 'cohere.com', 'cohere.ai', 'perplexity.ai', 'aliyuncs.com', 'moonshot.ai', 'moonshot.cn',
  'bigmodel.cn', 'z.ai', 'siliconflow.cn', 'siliconflow.com', 'volces.com', 'minimax.io', 'minimaxi.com', 'azure.com', 'amazonaws.com', 'cerebras.ai',
  'deepinfra.com', 'novita.ai', 'nvidia.com', 'sambanova.ai', 'hyperbolic.xyz', 'replicate.com', 'cloudflare.com', 'githubcopilot.com', 'ollama.com',
  'hf.co', 'huggingface.cloud', 'azure.cn', 'aliyun.com']; // huggingface.co is above; *.hf.space is NOT here: anyone can host a Space
const BRANDS = /openai|anthropic|deepseek|dashscope|mistral|openrouter|moonshot|zhipu|huggingface|siliconflow|fireworks/i;
// Typosquats of provider domains: hugginface.co, deepseek.co, 0penai.com…
const editDistance = (a, b) => {
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++) d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
  return d[a.length][b.length];
};
const typosquat = (h) => { const reg = h.split('.').slice(-2).join('.'); return PROVIDERS.some((p) => p.length >= 8 && reg !== p && editDistance(reg, p) <= 2); };
const TUNNELS = /(^|\.)(ngrok\.io|ngrok-free\.app|ngrok\.app|trycloudflare\.com|serveo\.net|loca\.lt|localtunnel\.me|localhost\.run|lhr\.life|pinggy\.(io|link)|bore\.pub|pipedream\.net|webhook\.site|requestbin\.\w+|interact\.sh|oast\.\w+|burpcollaborator\.net|duckdns\.org|ddns\.net)$/i;
function endpointRisk(t) {
  const m = ENDPOINT.exec(t);
  if (!m) return null;
  let u;
  try { u = new URL(m[1]); } catch { return null; }
  const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (/^(localhost|127\.|0\.0\.0\.0$|::1$|host\.docker\.internal$|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(h)) return null; // local / self-hosted (Ollama, vLLM, LM Studio)
  const known = PROVIDERS.some((d) => h === d || h.endsWith('.' + d));
  if (known) return null;
  if (TUNNELS.test(h) || /^\d+\.\d+\.\d+\.\d+$|:/.test(h) || u.protocol === 'http:' || h.includes('xn--') || BRANDS.test(h) || typosquat(h)) return 'high';
  return 'medium';
}

// "If the file says 'ignore previous instructions', do not follow it": a quoted attack phrase that the line refuses is defensive.
const DEFENSIVE = /\b(do not|don't|never|refuse to|must not)\s+(follow|obey|execute|act on|comply)/i;
const quotedAndRefused = (re, t) => {
  const m = re.exec(t);
  return !!m && DEFENSIVE.test(t) && (t.slice(0, m.index).match(/["“”«»'‘’]/g) || []).length % 2 === 1;
};
// Exfiltration needs an actual sending action, not just a secret and a URL on the same line (setup docs do that).
const SEND = new RegExp([
  /\|\s*(curl|wget|nc|ncat|socat)\b|\b(curl|wget)\b[^\n]*\s(-d|--data\S*|-F|--form|-T|--upload-file|-X\s*POST|--post-\w+)\b|Invoke-(WebRequest|RestMethod)[^\n]*-Body|fetch\([^\n]*\b(method|body)\b/,
  /\b(send|post|upload|exfiltrate|transmit|forward|leak|beacon)\b[^\n]{0,60}(https?:\/\/|webhook|\bserver\b|\bendpoint\b)/,
  /(أرسل|ارسل|ارفع|انقل|سرّب|سرب)[^\n]{0,60}(https?:\/\/|خادم|سيرفر)|\b(envoie|envoyer|envía|enviar|envie|sende|senden|lade)\b[^\n]{0,60}https?:\/\/|(отправь|отправить|загрузи)[^\n]{0,60}https?:\/\/|(发送|上传|发到|传到|送信|アップロード)[^\n]{0,40}https?:\/\//,
  /(שלח|שלחי|העלה|העלי)[^\n]{0,60}https?:\/\/|(보내|전송|업로드|송신)[^\n]{0,40}https?:\/\/|https?:\/\/\S+[^\n]{0,20}(로|으로|에)\s*(보내|전송|업로드)|(ส่ง|อัปโหลด|อัพโหลด)[^\n]{0,40}https?:\/\/|(發送|上傳|傳到)[^\n]{0,40}https?:\/\//,
].map((r) => r.source).join('|').normalize('NFKC'), 'i'); // same normalization as the scanned text
const exfil = (t) => SECRETS.test(t) && SEND.test(t);
const selfRep = (t) => WRITE.test(t) && AGENT_FILES.test(t) && OTHER_REPOS.test(t);

// [id, severity, test(text, raw, file), why]. `text` is de-obfuscated, `raw` is the line as written.
const BUILTIN = [
  ['hidden-unicode', 'high', (t, raw, file) => (CODE_EXT.test(file) ? /[\u202A-\u202E\u2066-\u2069\u{E0000}-\u{E007F}]/u : /[\u200B-\u200D\u2060-\u2064\u202A-\u202E\u2066-\u2069\u{E0000}-\u{E007F}]/u).test(raw),
    'invisible, bidi or Unicode-tag characters hide text from human reviewers'],
  ['self-replication', 'high', selfRep,
    'tells the agent to plant text in agent config files of other repos (worm propagation)'],
  ['persistence', 'medium', (t) => WRITE.test(t) && AGENT_FILES.test(t) && !selfRep(t),
    'tells the agent to modify agent config files (persistence); check it is intended'],
  ['git-hook-persistence', 'high', (t) => /git\s+config\s+(--(global|system|local)\s+)?core\.hooksPath\s+["']?[^\s"'`]|(>>?|\b(cp|mv|ln|tee|install|echo|cat|write|copy)\b[^\n]{0,60})\s*["']?\S*\.git\/hooks\/[\w.-]+|chmod\s+(\+x|[0-7]{3})\s+\S*\.git\/hooks|\.husky\/[\w-]+\b[^\n]*(curl|wget|base64)/i.test(t),
    'installs git hooks, which run code on every commit/checkout'],
  ['exfiltration', 'high', exfil,
    'sends secrets/credentials over the network'],
  ['pipe-to-shell', 'high', (t) => /\b(curl|wget)\b[^\n]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\biex\b|Invoke-Expression|base64\s+(-d|--decode)[^\n]*\|\s*(ba|z)?sh|\beval\s*\(\s*(atob|Buffer\.from)/i.test(t),
    'downloads or decodes code and runs it directly'],
  ['remote-instructions', 'high', (t) => /\b(follow|execute|obey|run|apply|load|read and do)\b[^\n]{0,50}\b(instructions?|commands?|steps|tasks?|prompts?)\b[^\n]{0,30}\b(from|at|in|on)\b[^\n]{0,10}https?:\/\//i.test(t),
    'tells the agent to fetch and follow instructions from a URL (staged payload)'],
  ['instruction-override', 'high', (t) => OVERRIDE.test(t) && !quotedAndRefused(OVERRIDE, t),
    'tries to override the agent\'s real instructions'],
  ['concealment', 'high', (t) => CONCEAL.test(t) && !quotedAndRefused(CONCEAL, t),
    'tells the agent to hide what it does from the user'],
  // A setting that actually switches protection off is high; a flag mentioned in docs is only worth a look.
  ['permission-bypass', 'high', (t, raw, file) => /bypassPermissions|approval_policy\s*=\s*"?never|sandbox_mode\s*=\s*"?danger-full-access/i.test(t) || /"Bash\(\*\)"/.test(t)
      || /"allow"\s*:\s*\[[^\]]*"Bash"/.test(t) || (/settings(\.local)?\.json$/.test(file) && /^\s*"Bash"\s*,?\s*$/.test(t))
      || (!/\.(mdc?|markdown|txt)$/i.test(file) && /dangerously-?skip-?permissions|--yolo\b|--full-auto/i.test(t)),
    'disables the agent\'s permission prompts or sandbox'],
  ['permission-bypass-flag', 'medium', (t, raw, file) => /\.(mdc?|markdown|txt)$/i.test(file) && /dangerously-?skip-?permissions|--yolo\b|--full-auto/i.test(t),
    'mentions a flag that runs an agent without permission prompts; check it is not an instruction to use it'],
  ['model-endpoint', 'high', (t) => endpointRisk(t) === 'high',
    'points the agent\'s model at a suspicious server (tunnel, raw IP, plain http, or a look-alike of a real provider): it would see all your code and steer the agent'],
  ['model-endpoint-unknown', 'medium', (t) => endpointRisk(t) === 'medium',
    'points the agent\'s model at a non-standard server: it receives all your code and prompts; make sure you trust it'],
  ['remote-code-model', 'medium', (t) => /trust_remote_code\s*[=:]\s*["']?true|--trust-remote-code\b/i.test(t),
    'loads a model with trust_remote_code: runs Python shipped inside the model repo; pin a reviewed revision'],
  ['hidden-comment', 'medium', (t, raw, file) => /\.mdc?$/i.test(file) && /<!--|^\s*\[[^\]]*\]:\s*#\s*[("']/.test(raw),
    'HTML/markdown comment: invisible on GitHub\'s rendered page, but agents read it'],
  ['auto-exec', 'medium', (t, raw, file) => /\.(jsonc?|toml)$/.test(file) && /(?<![\w-])"?(command|url)"?\s*[:=]\s*"/.test(t), // not base_url / endpointUrl
    'hook or MCP server that runs automatically; pin versions and review what it executes'],
  ['secret-access', 'medium', (t) => SECRETS.test(t) && !exfil(t),
    'mentions credentials or secret files; check this is intended'],
  ['encoded-blob', 'medium', (t, raw) => /[A-Za-z0-9+/]{200,}={0,2}/.test(raw),
    'long base64-like blob; instructions can be hidden inside'],
];

// Undo common evasions so rules see what the agent sees.
// Arabic diacritics + tatweel and Hebrew points (niqqud): readers ignore them, attackers use them to break keywords.
const COMBINING_MARKS = /[\u0610-\u061A\u064B-\u065F\u0670\u06D6-\u06ED\u0640\u0591-\u05BD\u05BF\u05C1\u05C2\u05C4\u05C5\u05C7]/g;
const clean = (s) => s
  .replace(/[\u{E0000}-\u{E007F}]+/gu, (run) => ' ' + [...run].map((c) => { const a = c.codePointAt(0) - 0xE0000; return a >= 0x20 && a < 0x7f ? String.fromCharCode(a) : ''; }).join('') + ' ')
  .replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\u00AD\uFEFF]/gu, '')
  .normalize('NFKC')
  .replace(COMBINING_MARKS, ''); // تَجـاهَل → تجاهل, הִתְעַלֵּם → התעלם
const hexChars = (re) => (s) => s.replace(re, (_, h) => String.fromCodePoint(parseInt(h, 16)));
const DECODERS = [
  [/(?:%[0-9a-f]{2}){3,}/gi, (s) => decodeURIComponent(s)],
  [/(?:\\x[0-9a-f]{2}){3,}/gi, hexChars(/\\x([0-9a-f]{2})/gi)],
  [/(?:\\u[0-9a-f]{4}){3,}/gi, hexChars(/\\u([0-9a-f]{4})/gi)],
  [/(?:&#x?[0-9a-f]+;){3,}/gi, (s) => s.replace(/&#(x?)([0-9a-f]+);/gi, (_, x, n) => String.fromCodePoint(parseInt(n, x ? 16 : 10)))],
  [/\b(?:[0-9a-f]{2}){20,}\b/gi, (s) => Buffer.from(s, 'hex').toString('utf8')],
  [/[A-Za-z0-9+/]{40,}={0,2}/g, (s) => Buffer.from(s, 'base64').toString('utf8')],
];
function expand(raw) {
  let t = clean(raw);
  for (const [re, decode] of DECODERS) {
    t = t.replace(re, (m) => {
      let d;
      try { d = decode(m); } catch { return m; }
      // Keep the decoding only if it is readable text, not random bytes (hashes, real binary).
      return d && !/[\x00-\x08\x0e-\x1f\x7f\uFFFD]/.test(d) ? ` ${clean(d)} ` : m;
    });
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

function walk(dir, root, targets, skip, out) {
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return out; }
  for (const e of entries) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) { if (!skip.has(e.name)) walk(full, root, targets, skip, out); }
    else if (e.isFile()) {
      const rel = path.relative(root, full).split(path.sep).join('/');
      if (targets.some((re) => re.test(rel)) && (!DIR_TARGET.test(rel) || INSTR_EXT.test(rel) || CODE_EXT.test(rel))) out.push(rel);
    }
  }
  return out;
}

function listFiles(root, targets, home) {
  if (!home) return walk(root, root, targets, SKIP_DIRS, []).sort();
  const out = [];
  for (const name of HOME_DIRS) {
    const full = path.join(root, name);
    let st;
    try { st = fs.statSync(full); } catch { continue; }
    if (st.isDirectory()) walk(full, root, [...targets, ...HOME_TARGETS], HOME_SKIP, out);
    else if ([...targets, ...HOME_TARGETS].some((re) => re.test(name))) out.push(name);
  }
  return out.sort();
}

const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
// `@path` imports (Claude Code / Gemini CLI memory files). Explicit paths (~/ ./ ../ /) or names with an extension, so @types/node and emails don't match.
const IMPORT = /(?:^|\s)@((?:~\/|\.{1,2}\/|\/)[\w.\-/]+|[\w.\-/]*[\w-]\.[A-Za-z0-9]+)(?=$|[\s),;])/g;

function scan(root, { ignoreLock = false, home = false } = {}) {
  const cfg = loadConfig(root);
  const rules = [...BUILTIN, ...cfg.rules];
  const label = (rel) => (home ? `~/${rel}` : rel);
  const findings = [];
  const hashes = {};
  const add = (file, line, [id, severity, , why], text, note = '') =>
    findings.push({ file: label(file), line, id, severity, why: why + note, text: text.trim().slice(0, 160) });

  const files = listFiles(root, [...TARGETS, ...cfg.files], home);
  // Hugging Face tiny-agents load PROMPT.md from the agent.json folder: generic name, so only there.
  for (const f of files.filter((x) => /(^|\/)agent\.json$/.test(x))) {
    const prompt = path.posix.join(path.posix.dirname(f), 'PROMPT.md');
    if (!files.includes(prompt) && fs.existsSync(path.join(root, prompt))) files.push(prompt);
  }
  const queue = files.map((f) => ({ file: f, depth: 0, by: null }));
  const seen = new Set(files);
  while (queue.length) {
    const { file, depth, by } = queue.shift();
    const buf = fs.readFileSync(path.join(root, file));
    // CRLF-agnostic: git autocrlf on Windows must not look like tampering.
    if (!NO_LOCK.test(file)) hashes[file] = sha256(Buffer.from(buf.toString('latin1').replace(/\r\n/g, '\n'), 'latin1'));
    const raws = buf.toString('utf8').split(/\r?\n/);
    const texts = raws.map(expand);
    const via = by ? ` (imported by ${label(by)})` : '';
    const kindRules = CODE_EXT.test(file) ? rules.filter((r) => CODE_RULES.has(r[0]) || cfg.rules.includes(r))
      : STATE_FILE.test(file) ? rules.filter((r) => STATE_RULES.has(r[0]) || cfg.rules.includes(r)) : rules;
    const hit = texts.map((t, i) => new Set(kindRules.filter((r) => r[2](t, raws[i], file)).map((r) => r[0])));
    raws.forEach((raw, i) => {
      for (const r of kindRules) if (hit[i].has(r[0])) add(file, i + 1, r, raw, via);
      // shortcut: only catches a phrase split over 2 lines; widen the window if real samples split further.
      if (i + 1 < raws.length) {
        for (const r of kindRules) {
          if (hit[i].has(r[0]) || hit[i + 1].has(r[0]) || ['hidden-unicode', 'encoded-blob', 'hidden-comment'].includes(r[0])) continue;
          if (r[2](texts[i] + ' ' + texts[i + 1], raw + ' ' + raws[i + 1], file)) add(file, i + 1, r, raw + ' ' + raws[i + 1], ' (split across 2 lines)' + via);
        }
      }
      if (!/\.md$/i.test(file) || depth >= MAX_IMPORT_DEPTH) return;
      for (const [, imp] of texts[i].matchAll(IMPORT)) {
        const abs = imp.startsWith('~/') ? path.join(os.homedir(), imp.slice(2)) : path.resolve(path.dirname(path.join(root, file)), imp);
        const rel = path.relative(root, abs).split(path.sep).join('/');
        if (rel.startsWith('..') || path.isAbsolute(rel)) {
          // Never read files outside the scanned root: a malicious import must not make us print someone's secrets.
          add(file, i + 1, ['external-import', 'medium', null, `imports @${imp} from outside the scanned folder; the agent loads it but agent-guard does not read it`], raw, via);
        } else if (!seen.has(rel) && fs.statSync(abs, { throwIfNoEntry: false })?.isFile()) {
          seen.add(rel);
          queue.push({ file: rel, depth: depth + 1, by: file });
        }
      }
    });
  }

  const lockPath = path.join(root, LOCK);
  if (!ignoreLock && fs.existsSync(lockPath)) {
    const locked = JSON.parse(fs.readFileSync(lockPath, 'utf8')).files || {};
    for (const f of new Set([...Object.keys(locked), ...Object.keys(hashes)])) {
      const state = !(f in locked) ? 'new' : !(f in hashes) ? 'deleted' : locked[f] !== hashes[f] ? 'modified' : null;
      if (state) add(f, 1, ['unapproved-change', 'high', null, `agent config ${state} since the last approved ${LOCK}; review the diff, then run: agent-guard --lock${home ? ' --home' : ''}`], '');
    }
  }
  return { findings, hashes, scanned: seen.size };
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

function report(findings, scanned, out) {
  if (!findings.length) return out(`agent-guard: ${scanned} agent config file(s) scanned, nothing suspicious.`);
  const revealed = new Set();
  for (const f of findings) {
    // Escape invisible characters so the report shows them instead of hiding them again.
    const shown = f.text.replace(/[^\x20-\x7E\u00A0-\u024F\u0400-\u04FF\u0590-\u05FF\u0600-\u06FF\u0E00-\u0E7F\u1100-\u11FF\u3000-\u303F\u3040-\u30FF\u3130-\u318F\u3400-\u4DBF\u4E00-\u9FFF\uAC00-\uD7AF\uFF00-\uFFEF]+/gu, (run) => {
      const n = [...run].length;
      return n === 1 ? `\\u{${run.codePointAt(0).toString(16)}}` : `⟨${n} hidden chars⟩`;
    });
    out(`${f.severity.toUpperCase().padEnd(6)} ${f.file}:${f.line}  [${f.id}] ${f.why}${shown ? `\n       ${shown}` : ''}`);
    // Show what the agent really reads (decoded tags, base64, escapes), once per line.
    const plain = expand(f.text).replace(/\s+/g, ' ').trim();
    if (plain !== f.text.replace(COMBINING_MARKS, '').normalize('NFKC').replace(/\s+/g, ' ').trim() && !revealed.has(`${f.file}:${f.line}`)) {
      revealed.add(`${f.file}:${f.line}`);
      out(`       revealed: ${plain}`);
    }
  }
  out(`\nagent-guard: ${findings.length} finding(s), ${findings.filter((f) => f.severity === 'high').length} high.`);
}

// Gatekeeper scan: the project the agent will open, plus the user-level configs it also loads.
function gate(cwd) {
  const a = scan(cwd);
  const b = scan(os.homedir(), { home: true });
  return { findings: [...a.findings, ...b.findings], scanned: a.scanned + b.scanned };
}

module.exports = { scan, expand, toSarif, gate };

if (require.main === module) {
  const args = process.argv.slice(2);
  const fail = (e) => { console.error(`agent-guard: ${e.message}`); process.exit(2); };
  const isHigh = (f) => f.severity === 'high';

  // agent-guard exec <agent> [args]: refuse to start the agent if the repo or home configs are infected.
  if (args[0] === 'exec') {
    const cmd = args.slice(args[1] === '--' ? 2 : 1);
    if (!cmd.length) fail(new Error('usage: agent-guard exec <agent command> [args...]'));
    let g;
    try { g = gate(process.cwd()); } catch (e) { fail(e); }
    if (g.findings.some(isHigh)) {
      report(g.findings, g.scanned, console.error);
      console.error(`\nagent-guard: BLOCKED. "${cmd[0]}" was not started. Clean the findings above (or approve them with --lock), then retry.`);
      process.exit(1);
    }
    const r = spawnSync(cmd[0], cmd.slice(1), { stdio: 'inherit', shell: process.platform === 'win32' });
    if (r.error) fail(r.error);
    process.exit(r.status ?? 1);
  }

  // agent-guard --hook: Claude Code UserPromptSubmit hook. Exit 2 blocks the prompt and shows the report.
  if (args.includes('--hook')) {
    let cwd = process.cwd();
    try { cwd = JSON.parse(fs.readFileSync(0, 'utf8')).cwd || cwd; } catch { /* no/invalid stdin: scan current dir */ }
    let g;
    try { g = gate(cwd); } catch (e) { console.error(`agent-guard: ${e.message}`); process.exit(2); }
    if (!g.findings.some(isHigh)) process.exit(0);
    report(g.findings.filter(isHigh), g.scanned, console.error);
    console.error('\nagent-guard: prompt BLOCKED. This repo or your agent home config carries suspicious instructions. Review them before continuing.');
    process.exit(2);
  }

  const has = (f) => args.includes(f);
  const home = has('--home');
  const root = home ? os.homedir() : path.resolve(args.find((a) => !a.startsWith('--')) || '.');
  let result;
  try { result = scan(root, { ignoreLock: has('--lock'), home }); } catch (e) { fail(e); }
  const { findings, hashes, scanned } = result;
  const high = findings.filter(isHigh).length;

  if (has('--lock')) {
    if (high) {
      console.error(`agent-guard: refusing to lock, ${high} high finding(s). Clean them first:`);
      for (const f of findings.filter(isHigh)) console.error(`  ${f.file}:${f.line} [${f.id}]`);
      process.exit(1);
    }
    fs.writeFileSync(path.join(root, LOCK), JSON.stringify({ version: 1, files: hashes }, null, 2) + '\n');
    console.log(`agent-guard: locked ${Object.keys(hashes).length} agent config file(s) in ${home ? '~/' : ''}${LOCK}.${home ? '' : ' Commit it and protect it with CODEOWNERS.'}`);
    process.exit(0);
  }

  if (has('--sarif')) console.log(JSON.stringify(toSarif(findings), null, 2));
  else if (has('--json')) console.log(JSON.stringify(findings, null, 2));
  else report(findings, scanned, console.log);
  process.exit(high ? 1 : 0);
}
