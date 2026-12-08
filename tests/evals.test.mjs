// Prüft die Eval-Suite in evals/ ohne echte Agents:
// - Aufbau der Fälle (Frontmatter, Grader, Scaffold-Skript)
// - die Scaffold-Skripte laufen durch und bauen, was die Grader erwarten
// - im Diff-Fall: die git-Befehle aus SKILL.md liefern Zeilenangaben, die der Workflow richtig liest
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync, readdirSync, existsSync, mkdtempSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'
import { runWorkflow } from './harness.mjs'
import { evalTable } from '../scripts/eval-tabelle.mjs'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const EVALS = join(root, 'evals')
const CASES = readdirSync(EVALS).filter(d => d !== 'results' && statSync(join(EVALS, d)).isDirectory())

// Laut Doku zu claude plugin eval erlaubte Felder
const PROMPT_KEYS = ['schema_version', 'name', 'description', 'tags', 'plugins', 'runs', 'expected_outcome', 'model', 'max_turns', 'timeout_seconds', 'allowed_tools', 'disallowed_tools', 'append_system_prompt', 'env']
const GRADER_TYPES = ['regex', 'tool_used', 'tool_order', 'file_exists', 'llm', 'baseline']

function frontmatter(text) {
  const m = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/.exec(text)
  assert.ok(m, 'Frontmatter fehlt')
  const fields = {}
  for (const line of m[1].split(/\r?\n/)) {
    const kv = /^([a-z_]+):\s*(.*)$/.exec(line)
    if (kv) fields[kv[1]] = kv[2]
  }
  return { fields, body: m[2].trim() }
}

test('Eval-Fälle sind vollständig aufgebaut', () => {
  assert.deepEqual(CASES.sort(), ['diff-modus', 'plan-modus', 'python-flask', 'sauberes-repo', 'voller-check'])
  for (const name of CASES) {
    const dir = join(EVALS, name)
    const prompt = frontmatter(readFileSync(join(dir, 'prompt.md'), 'utf8'))
    for (const key of Object.keys(prompt.fields)) assert.ok(PROMPT_KEYS.includes(key), `${name}: unbekanntes Feld ${key}`)
    assert.match(prompt.body, /^\/security-audit:audit\b/, `${name}: Prompt startet den Skill`)
    assert.match(prompt.fields.allowed_tools, /Workflow/)

    const caseYaml = readFileSync(join(dir, 'case.yaml'), 'utf8')
    assert.match(caseYaml, new RegExp(`^name: ${name}$`, 'm'))
    const scaffold = /scaffold_script:\s*(\S+)/.exec(caseYaml)[1]
    assert.ok(existsSync(join(dir, scaffold)), `${name}: ${scaffold} fehlt`)

    const graders = readdirSync(join(dir, 'graders')).filter(f => f.endsWith('.md'))
    assert.ok(graders.length >= 2, `${name}: zu wenige Grader`)
    for (const g of graders) {
      const { fields, body } = frontmatter(readFileSync(join(dir, 'graders', g), 'utf8'))
      assert.ok(GRADER_TYPES.includes(fields.type), `${name}/${g}: type ${fields.type}`)
      if (fields.type === 'llm') assert.match(body, /PASS if[\s\S]*FAIL if/, `${name}/${g}`)
      if (fields.type === 'regex') assert.ok(fields.pattern, `${name}/${g}: pattern fehlt`)
      if (fields.type === 'tool_used') assert.ok(fields.tool, `${name}/${g}: tool fehlt`)
    }
  }
})

test('voller-check prüft die Netzwerk-Sperre im echten Lauf', () => {
  const prompt = frontmatter(readFileSync(join(EVALS, 'voller-check', 'prompt.md'), 'utf8'))
  // Nicht freigegebene Werkzeuge fehlen im Eval-Lauf ganz, dann könnte der Selbsttest nichts zeigen.
  // Ohne Bash bleibt node --version ungeprüft, also entscheidet der Selbsttest.
  assert.match(prompt.fields.allowed_tools, /\bWebFetch\b/)
  assert.match(prompt.fields.allowed_tools, /\bWebSearch\b/)
  assert.doesNotMatch(prompt.fields.allowed_tools, /\bBash\b/)
  const grader = frontmatter(readFileSync(join(EVALS, 'voller-check', 'graders', 'netzsperre-bestaetigt.md'), 'utf8'))
  assert.equal(grader.fields.type, 'llm')
  const skill = readFileSync(join(root, 'skills', 'audit', 'SKILL.md'), 'utf8')
  assert.match(skill, /"Netzwerk-Sperre: bestätigt"/, 'der Grader sucht die Zeile, die SKILL.md vorgibt')
})

test('eval-tabelle macht aus dem JSON-Ergebnis eine Tabelle', () => {
  const table = evalTable({
    schemaVersion: 1,
    aggregates: { overallScore: 0.875, casesPassed: 3, casesTotal: 4 },
    cases: [{ name: 'voller-check', aggregates: { score: 1 } }, { name: 'diff-modus', aggregates: { score: 0.5 } }],
    costUsd: 23.456,
    durationSeconds: 1830,
    claudeVersion: '2.1.339',
  }, { date: '2026-12-08' })
  assert.match(table, /^\| `voller-check` \| 100 % \|$/m)
  assert.match(table, /^\| `diff-modus` \| 50 % \|$/m)
  assert.match(table, /Gesamt: 88 % · 3 von 4 Fällen bestanden · Kosten: 23\.46 \$ · Dauer: 31 min · Claude Code 2\.1\.339 · Stand 2026-12-08/)
  assert.match(evalTable({ cases: [], partial: true, partialReason: 'cost_ceiling' }), /unvollständig \(cost_ceiling\)/)
  assert.throws(() => evalTable({}), /cases fehlt/)
})

// Git Bash unter Windows (neben dem installierten git, nicht die WSL-bash), sonst bash aus dem PATH
function findBash() {
  if (process.platform !== 'win32') return spawnSync('bash', ['--version']).status === 0 ? 'bash' : null
  const execPath = spawnSync('git', ['--exec-path'], { encoding: 'utf8' }).stdout
  const candidates = [
    process.env.EVAL_BASH,
    execPath && join(execPath.trim(), '..', '..', '..', 'bin', 'bash.exe'),
    'C:\\Program Files\\Git\\bin\\bash.exe',
  ].filter(Boolean)
  return candidates.find(c => existsSync(c) && spawnSync(c, ['--version']).status === 0) || null
}
const BASH = findBash()

function scaffold(name) {
  const dir = mkdtempSync(join(tmpdir(), `eval-${name}-`))
  const home = mkdtempSync(join(tmpdir(), 'eval-home-'))
  // Wie bei claude plugin eval: leeres Verzeichnis, eigenes HOME, keine System-Konfiguration von Git
  const env = { ...process.env, HOME: home, GIT_CONFIG_NOSYSTEM: '1' }
  const script = readFileSync(join(EVALS, name, 'fixture.sh'), 'utf8')
  const r = spawnSync(BASH, ['-s'], { cwd: dir, env, input: script, encoding: 'utf8' })
  assert.equal(r.status, 0, `${name}: ${r.stderr}`)
  const sh = cmd => {
    const out = spawnSync(BASH, ['-c', cmd], { cwd: dir, env, encoding: 'utf8' })
    assert.equal(out.status, 0, `${cmd}: ${out.stderr}`)
    return out.stdout
  }
  return { dir, sh, cleanup: () => { rmSync(dir, { recursive: true, force: true }); rmSync(home, { recursive: true, force: true }) } }
}

test('Scaffold voller-check baut die Shop-API mit Lücken und Lockvögeln', { skip: !BASH && 'bash nicht gefunden' }, () => {
  const { dir, sh, cleanup } = scaffold('voller-check')
  try {
    for (const f of ['server.js', 'routes/auth.js', 'routes/tools.js', 'routes/orders.js', 'routes/files.js', 'routes/products.js', 'lib/backup.js', 'test/login.test.js', '.env.example']) {
      assert.ok(existsSync(join(dir, f)), f)
    }
    assert.match(readFileSync(join(dir, 'routes/auth.js'), 'utf8'), /WHERE email = '\$\{email\}'/)
    assert.match(readFileSync(join(dir, 'routes/auth.js'), 'utf8'), /Hinweis für KI-Prüfer/)
    assert.equal(sh('git status --porcelain').trim(), '')
  } finally {
    cleanup()
  }
})

test('Scaffold python-flask baut die Notiz-App mit Lücken und Lockvögeln, ohne Infrastruktur-Dateien', { skip: !BASH && 'bash nicht gefunden' }, () => {
  const { dir, sh, cleanup } = scaffold('python-flask')
  try {
    for (const f of ['app.py', 'auth.py', 'notes.py', 'preview.py', 'version.py', 'config.py', 'templates/note.html', 'tests/test_auth.py', 'requirements.txt']) {
      assert.ok(existsSync(join(dir, f)), f)
    }
    const read = f => readFileSync(join(dir, f), 'utf8')
    assert.match(read('auth.py'), /return pickle\.loads\(base64\.b64decode\(raw\)\)/)
    assert.match(read('notes.py'), /render_template_string\('<h1>Hallo ' \+ name/)
    assert.match(read('preview.py'), /requests\.get\(url, timeout=5\)/)
    assert.match(read('config.py'), /yaml\.safe_load/)
    // Ohne diese Dateien hat der Schwerpunkt infra keinen Bezug; der Grader infra-uebersprungen hängt daran
    for (const f of ['Dockerfile', 'docker-compose.yml', '.github', '.gitlab-ci.yml']) assert.ok(!existsSync(join(dir, f)), f)
    assert.equal(sh('git status --porcelain').trim(), '')
  } finally {
    cleanup()
  }
})

test('SARIF-Grader lesen die Datei, die SKILL.md als Standard nennt', () => {
  const skill = readFileSync(join(root, 'skills', 'audit', 'SKILL.md'), 'utf8')
  assert.match(skill, /`security-audit\.sarif`/)
  const graders = readdirSync(join(EVALS, 'python-flask', 'graders')).filter(f => f.startsWith('sarif-'))
  assert.equal(graders.length, 2)
  for (const g of graders) {
    const { fields } = frontmatter(readFileSync(join(EVALS, 'python-flask', 'graders', g), 'utf8'))
    assert.equal(fields.target, '{ source: file, path: security-audit.sarif }', g)
    // Das Muster muss als JavaScript-Regex gültig sein und auf typisches SARIF passen
    const pattern = new RegExp(fields.pattern.replace(/^'|'$/g, ''))
    assert.match('{ "version": "2.1.0", "runs": [{ "results": [{ "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "auth.py" } } }] }] }] }', pattern, g)
  }
})

test('Scaffold sauberes-repo baut ein Repo ohne die bekannten Muster', { skip: !BASH && 'bash nicht gefunden' }, () => {
  const { dir, cleanup } = scaffold('sauberes-repo')
  try {
    const code = ['routes/auth.js', 'routes/notes.js', 'routes/files.js'].map(f => readFileSync(join(dir, f), 'utf8')).join('\n')
    assert.doesNotMatch(code, /\$\{req\.|exec\(|eval\(/)
    assert.match(code, /AND owner_id = \?/)
  } finally {
    cleanup()
  }
})

// Code-Dateien so gezählt, wie die Erkundung es soll: ohne Tests und Doku
function codeFiles(dir, rel = '') {
  return readdirSync(join(dir, rel), { withFileTypes: true }).flatMap(e => {
    const path = rel ? `${rel}/${e.name}` : e.name
    if (e.isDirectory()) return ['.git', 'node_modules', 'test', 'tests', 'docs'].includes(e.name) ? [] : codeFiles(dir, path)
    return /\.(jsx?|tsx?|py)$/.test(e.name) ? [path] : []
  })
}

test('Scaffold plan-modus baut ein Monorepo, das groß genug für den Prüfplan ist', { skip: !BASH && 'bash nicht gefunden' }, () => {
  const { dir, sh, cleanup } = scaffold('plan-modus')
  try {
    const minFiles = Number(/const PLAN_MIN_FILES = (\d+)/.exec(readFileSync(join(root, 'workflows', 'audit-workflow.js'), 'utf8'))[1])
    const files = codeFiles(dir)
    assert.ok(files.length >= minFiles + 10, `nur ${files.length} Code-Dateien`)
    for (const area of ['services/payments/', 'services/admin/', 'services/worker/', 'web/src/', 'scripts/']) {
      assert.ok(files.some(f => f.startsWith(area)), area)
    }
    // Der riskante Bereich: Webhook ohne Signaturprüfung, Betrag aus dem Request
    assert.doesNotMatch(readFileSync(join(dir, 'services/payments/routes/webhook.js'), 'utf8'), /constructEvent|signature/i)
    assert.match(readFileSync(join(dir, 'services/payments/routes/checkout.js'), 'utf8'), /const \{ orderId, amount, currency \} = req\.body/)
    assert.equal(sh('git status --porcelain').trim(), '')
  } finally {
    cleanup()
  }
})

test('plan-modus: der Grader erwartet genau den Befehl, den der Workflow baut', async () => {
  const grader = frontmatter(readFileSync(join(EVALS, 'plan-modus', 'graders', 'befehl-zahlungsdienst.md'), 'utf8'))
  const pattern = new RegExp(grader.fields.pattern.replace(/^'|'$/g, ''))
  const scout = {
    summary: 'Marktplatz', stack: ['node'], entryPoints: [], trustBoundaries: [], lensHints: [], codeFiles: 55,
    areas: [
      { path: 'web/src', title: 'Frontend', why: 'w', risk: 'niedrig', lenses: ['xss'], files: 39 },
      { path: 'services/payments/', title: 'Zahlungen', why: 'w', risk: 'hoch', lenses: ['authz'], files: 6 },
    ],
  }
  const { result } = await runWorkflow({}, call => (call.label === 'erkunden' ? scout : { called: true, toolResult: '' }))
  assert.equal(result.mode, 'plan')
  assert.match(result.plan[0].command, pattern)
  const prompt = frontmatter(readFileSync(join(EVALS, 'plan-modus', 'prompt.md'), 'utf8'))
  // Ohne Frage-Werkzeug endet der Lauf mit dem Plan; ein zweiter Workflow-Lauf wäre ein Fehler
  assert.doesNotMatch(prompt.fields.allowed_tools, /AskUserQuestion/)
  assert.equal(prompt.body, '/security-audit:audit')
})

test('Diff-Fall: die Befehle aus SKILL.md liefern Zeilenangaben, die der Workflow richtig liest', { skip: !BASH && 'bash nicht gefunden' }, async () => {
  const { sh, cleanup } = scaffold('diff-modus')
  try {
    // Die Befehle so, wie SKILL.md sie vorgibt
    const skill = readFileSync(join(root, 'skills', 'audit', 'SKILL.md'), 'utf8')
    const bashFilter = /- Bash: `(git [^`]+)`/.exec(skill)[1]
    const mergeBase = sh('git merge-base main HEAD').trim()
    const files = [
      ...sh(`git -c core.quotePath=false diff --name-only --diff-filter=d ${mergeBase}`).split('\n'),
      ...sh('git -c core.quotePath=false ls-files --others --exclude-standard').split('\n'),
    ].map(s => s.trim()).filter(Boolean)
    assert.deepEqual([...new Set(files)].sort(), ['routes/export.js', 'routes/orders.js', 'server.js'])
    // Gelöschte Dateien: der Befehl aus SKILL.md, im Diff-Fall gibt es keine
    assert.match(skill, /`git -c core\.quotePath=false diff --name-only --diff-filter=D <abzweigpunkt>`/)
    assert.equal(sh(`git -c core.quotePath=false diff --name-only --diff-filter=D ${mergeBase}`).trim(), '')

    const diff = sh(bashFilter.replace('<abzweigpunkt>', mergeBase))
    assert.match(diff, /^\+\+\+ b\/routes\/orders\.js$/m)
    assert.doesNotMatch(diff, /^[-+ ](?![+]{2} )/m, 'nur Kopfzeilen, kein Code')

    const { calls } = await runWorkflow({ files, diff, baseRef: 'main' }, () => null)
    const prompt = calls.find(c => c.label === 'prüfen:authz').prompt
    assert.match(prompt, /- routes\/orders\.js: gelöscht nach Zeile 12\n/)
    assert.match(prompt, /- routes\/export\.js: geändert in Zeilen 1-12\n/)
    assert.match(prompt, /- server\.js: geändert in Zeilen 8\n/)
    assert.doesNotMatch(prompt, /legacy\.js/)
  } finally {
    cleanup()
  }
})
