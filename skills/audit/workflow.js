export const meta = {
  name: 'security-audit',
  description: 'Repo erkunden, 15 Security-Agents (max. 5 gleichzeitig) suchen P0/P1-Lücken, je 4 Funde prüfen 3 Agents gegen',
  whenToUse: 'Sicherheitscheck eines Repos auf kritische (P0) und hohe (P1) Schwachstellen',
  phases: [
    { title: 'Erkunden', detail: '1 Agent kartiert Repo und Angriffsfläche' },
    { title: 'Prüfen', detail: '15 Agents mit je einem Schwerpunkt, höchstens 5 gleichzeitig' },
    { title: 'Validieren', detail: 'Funde in Gruppen zu 4, jede Gruppe prüfen 3 Agents aus eigener Sicht, Mehrheit entscheidet' },
  ],
}

// ---------------------------------------------------------------------------
// Eingaben
// ---------------------------------------------------------------------------

const input = typeof args === 'string' ? { scope: args } : (args && typeof args === 'object' ? args : {})
const SCOPE = typeof input.scope === 'string' && input.scope.trim() ? input.scope.trim() : '.'
const MAX_PARALLEL = Number.isInteger(input.maxParallel) ? Math.max(1, Math.min(10, input.maxParallel)) : 5
const MIN_CONFIDENCE = 7
const VOTES_NEEDED = 2
// Gegenprüfung: Funde werden in Gruppen zu BATCH_SIZE aufgeteilt, jede Gruppe prüfen alle 3 Prüfer.
const BATCH_SIZE = 4
// Obergrenze für gegengeprüfte Funde (3 * 48 / 4 = 36 Prüfer-Agents). Der Rest wird als "ungeprüft" zurückgegeben.
const MAX_VALIDATED = 48
// Zusammenführen: gleiche Kategorie bis 5 Zeilen Abstand, verschiedene Kategorien bis 2 Zeilen.
const MERGE_LINES_SAME_CATEGORY = 5
const MERGE_LINES_OTHER_CATEGORY = 2

// ---------------------------------------------------------------------------
// Die 15 Schwerpunkte (je ein Agent)
// ---------------------------------------------------------------------------

const LENSES = [
  {
    id: 'injection',
    name: 'SQL-/NoSQL-/Query-Injection',
    focus: 'String-Verkettung oder Template-Strings in SQL-, NoSQL-, LDAP-, GraphQL- oder ORM-Raw-Queries, unsichere Query-Builder, $where/$regex/Operatoren aus Nutzereingaben, dynamisches SQL in Stored Procedures.',
  },
  {
    id: 'command-exec',
    name: 'Command Injection & Codeausführung',
    focus: 'exec/spawn/system/shell=True mit Eingaben, eval/new Function/vm, Server-Side Template Injection, dynamische Imports oder require aus Eingaben, Ausführung hochgeladener oder heruntergeladener Skripte.',
  },
  {
    id: 'authn',
    name: 'Authentifizierung & Sessions',
    focus: 'Login-Logik, Passwort-Hashing, JWT (alg none, fehlende Signaturprüfung, schwache oder hartkodierte Secrets), Session-Fixation, Passwort-Reset-Flows, Token-Lebensdauer, Auth-Umgehung über Sonderpfade, OAuth/OIDC-Fehler (state, redirect_uri).',
  },
  {
    id: 'authz',
    name: 'Autorisierung & Zugriffskontrolle',
    focus: 'Endpunkte ohne Rechteprüfung, IDOR (Objekt-IDs ohne Besitzprüfung), Rechteausweitung, Mandantentrennung, Admin-Funktionen ohne Rollencheck, Prüfungen nur im Frontend.',
  },
  {
    id: 'secrets',
    name: 'Geheimnisse & Zugangsdaten',
    focus: 'Hartkodierte API-Keys, Passwörter, Tokens, private Schlüssel und Connection-Strings in Code, Config, Docker- oder CI-Dateien, eingecheckte .env-Dateien. Nur echte, wahrscheinlich gültige Geheimnisse, keine Platzhalter oder Testwerte.',
  },
  {
    id: 'crypto',
    name: 'Kryptografie',
    focus: 'Schwache Verfahren (MD5/SHA1 für Passwörter, ECB, DES), hartkodierte Schlüssel oder IVs, Math.random/random für Tokens, abgeschaltete TLS-Zertifikatsprüfung, selbstgebaute Krypto, fehlende Integritätsprüfung signierter Daten.',
  },
  {
    id: 'xss',
    name: 'XSS & clientseitige Injection',
    focus: 'dangerouslySetInnerHTML, v-html, innerHTML, |safe, ungeescapte Templates, DOM-XSS über location oder postMessage, Markdown/HTML-Rendering ohne Sanitizer, JSONP, CSP-Ausnahmen mit konkretem Einfallstor.',
  },
  {
    id: 'ssrf',
    name: 'SSRF & ausgehende Anfragen',
    focus: 'Server-Requests an URLs aus Nutzereingaben (fetch, axios, requests, curl), Webhooks, Bild- oder PDF-Renderer, Proxy-Endpunkte, Zugriff auf Cloud-Metadaten (169.254.169.254). Open Redirects nur, wenn mit weiterem Schaden verkettet.',
  },
  {
    id: 'files',
    name: 'Dateizugriff & Path Traversal',
    focus: 'Pfade aus Eingaben ohne Normalisierung, ../ in Downloads oder Uploads, Zip Slip, Uploads, die ausgeführt oder ungeprüft ausgeliefert werden, beliebiges Lesen oder Schreiben von Dateien, Symlink-Angriffe.',
  },
  {
    id: 'deserialization',
    name: 'Deserialisierung & Parser',
    focus: 'pickle, yaml.load, Java-/.NET-Deserialisierung, PHP unserialize, XXE in XML-Parsern, Prototype Pollution (merge/extend/set mit Eingaben).',
  },
  {
    id: 'web-config',
    name: 'CSRF, CORS & Cookies',
    focus: 'Zustandsändernde Endpunkte ohne CSRF-Schutz bei Cookie-Auth, CORS mit reflektiertem Origin plus credentials, Wildcard-Origins an sensiblen APIs, Session-Cookies ohne HttpOnly/Secure/SameSite. Nur melden, wenn daraus ein konkreter Angriff folgt.',
  },
  {
    id: 'logic',
    name: 'Geschäftslogik & Eingabeprüfung',
    focus: 'Mass Assignment (Rolle, Preis, Besitzer aus dem Request-Body), Race Conditions bei Geld, Kontingenten oder Gutscheinen, fehlende serverseitige Prüfung mit Sicherheitsfolge, Umgehen von Freigabe-Schritten, unsichere Standardwerte.',
  },
  {
    id: 'supply-chain',
    name: 'Abhängigkeiten & Lieferkette',
    focus: 'Zuerst, was offline im Repo prüfbar ist: install-/postinstall-Skripte, ungepinnte oder fremde GitHub Actions, Dependency Confusion bei internen Paketnamen, Nachladen von Code von fremden URLs zur Laufzeit. Dann Abhängigkeiten mit kritischen CVEs: Version aus dem Lockfile nehmen, die Advisory nachschlagen und nur melden, wenn die betroffene Funktion im Projekt erreichbar ist.',
    advisoryLookup: true,
  },
  {
    id: 'infra',
    name: 'Infrastruktur, Container & CI/CD',
    focus: 'Dockerfiles, Compose, Kubernetes, Terraform: privilegierte Container, offene Admin-Ports, Debug-Modus in Produktion, Standardpasswörter. CI: pull_request_target mit Checkout fremden Codes, Script-Injection über github.event-Felder in run-Schritten, Secrets in Logs, zu weite Token-Rechte.',
  },
  {
    id: 'data-exposure',
    name: 'Datenabfluss & LLM-Integrationen',
    focus: 'Sensible Daten (Passwort-Hashes, Tokens, personenbezogene Daten) in API-Antworten, Logs oder Fehlermeldungen, Stacktraces nach außen. Bei LLM-Anbindungen: Prompt Injection, die zu Tool-Aufrufen, Datenabfluss oder Rechteausweitung führt, Systemprompts mit Geheimnissen.',
  },
]

const LENS_IDS = LENSES.map(l => l.id)

// ---------------------------------------------------------------------------
// Die 3 Prüfer (je ein Agent, jeder mit eigener Sicht)
// ---------------------------------------------------------------------------

const VALIDATORS = [
  {
    id: 'reachability',
    name: 'Erreichbarkeit',
    focus: 'Kommt eine nicht vertrauenswürdige Eingabe wirklich bis zu dieser Stelle? Verfolge Routen, Handler, Middleware und Auth-Guards rückwärts. Ist der Code überhaupt in Benutzung (kein toter Code, kein Test, kein Beispiel)?',
  },
  {
    id: 'mitigations',
    name: 'Technische Korrektheit & Schutzmaßnahmen',
    focus: 'Stimmt die Behauptung über den Code? Gibt es Schutz, den der Melder übersehen hat: Validierung, Escaping durch das Framework, parametrisierte Queries, CSRF-Middleware, Konfiguration, die den Pfad abschaltet?',
  },
  {
    id: 'impact',
    name: 'Auswirkung & Schweregrad',
    focus: 'Angenommen, der Angriff klappt: Was erreicht ein Angreifer konkret? Passt P0 bzw. P1 laut Rubrik, oder ist es eher P2? Prüfe dabei auch selbst, ob der Fund im Code besteht.',
  },
]

// ---------------------------------------------------------------------------
// Gemeinsame Texte
// ---------------------------------------------------------------------------

const RUBRIC = [
  'Schweregrade (nur diese beiden werden gemeldet):',
  '- P0 (kritisch): von außen ohne oder mit trivialen Voraussetzungen ausnutzbar und führt zu Codeausführung auf dem Server, vollständiger Umgehung der Anmeldung, Übernahme fremder Konten, Zugriff auf Daten aller Nutzer oder Mandanten, oder es liegen gültige produktive Geheimnisse offen.',
  '- P1 (hoch): realistisch ausnutzbar, braucht aber eine Voraussetzung (angemeldeter Nutzer, bestimmte Konfiguration, Mitwirkung des Opfers). Beispiele: IDOR auf sensible Daten, Rechteausweitung, Stored XSS, SSRF ins interne Netz, Path Traversal mit Dateizugriff, SQL-Injection hinter dem Login.',
  '',
  'Nicht melden (P2 und darunter):',
  '- fehlende Security-Header, Härtung oder Best Practices ohne konkreten Angriffsweg',
  '- Denial of Service, Ressourcenerschöpfung, fehlendes Rate-Limiting, ReDoS',
  '- theoretische Probleme ohne erreichbaren Pfad von einer nicht vertrauenswürdigen Quelle',
  '- Funde in Tests, Fixtures, Beispielen, Doku oder lokalen Entwickler-Skripten',
  '- veraltete Abhängigkeiten ohne bekannte, im Projekt tatsächlich erreichbare Schwachstelle',
  '- Platzhalter-Secrets (z. B. in .env.example), Log-Spoofing, Open Redirect ohne weiteren Schaden',
  '- Speichersicherheit in speichersicheren Sprachen',
].join('\n')

// allowAdvisoryLookup: nur für Abhängigkeiten. Ohne Nachschlagen sind CVE-Funde reines Modellwissen und oft veraltet.
function readOnlyRules(allowAdvisoryLookup) {
  const rules = [
    'Arbeite nur lesend: nichts ändern, nichts anlegen, nichts installieren, keine Builds, Tests oder Server starten.',
    'Nutze Read, Grep und Glob. Falls eine Shell verfügbar ist, nur lesende Befehle wie git ls-files, git log, git grep.',
    'Gib Geheimnisse nie im Klartext wieder: höchstens die ersten 4 Zeichen, den Rest als ***.',
  ]
  if (allowAdvisoryLookup) {
    rules.push(
      'Netzwerk: Erlaubt ist nur das Nachschlagen von Sicherheitshinweisen zu Abhängigkeiten mit WebSearch und WebFetch, z. B. auf osv.dev, github.com/advisories oder nvd.nist.gov.',
      'Schick dabei nur Name und Version öffentlicher Pakete nach außen. Nie Code, Pfade, Repo-Namen, interne Paketnamen oder andere Projektdaten.',
      'Eine CVE meldest bzw. bestätigst du nur, wenn du die Advisory nachgeschlagen hast. Nenne die Kennung (CVE oder GHSA) und den betroffenen Versionsbereich. Ist kein Nachschlagen möglich, keine CVE-Funde.'
    )
  } else {
    rules.push('Keine Netzwerkzugriffe.')
  }
  return rules.join('\n')
}

// ---------------------------------------------------------------------------
// Schemas
// ---------------------------------------------------------------------------

const SCOUT_SCHEMA = {
  type: 'object',
  properties: {
    summary: { type: 'string', description: 'Was das Projekt ist und tut, 3 bis 6 Sätze' },
    stack: { type: 'array', items: { type: 'string' }, description: 'Sprachen, Frameworks, Datenbanken, Hosting' },
    entryPoints: { type: 'array', items: { type: 'string' }, description: 'Pfad und was dort von außen hereinkommt' },
    trustBoundaries: { type: 'array', items: { type: 'string' }, description: 'Wo nicht vertrauenswürdige Daten ins System gelangen' },
    lensHints: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          lensId: { type: 'string', enum: LENS_IDS },
          paths: { type: 'array', items: { type: 'string' } },
          note: { type: 'string' },
        },
        required: ['lensId', 'paths', 'note'],
      },
    },
  },
  required: ['summary', 'stack', 'entryPoints', 'trustBoundaries', 'lensHints'],
}

const FINDINGS_SCHEMA = {
  type: 'object',
  properties: {
    findings: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          title: { type: 'string' },
          severity: { type: 'string', enum: ['P0', 'P1'] },
          category: { type: 'string', enum: LENS_IDS },
          file: { type: 'string', description: 'Pfad relativ zum Repo-Root' },
          line: { type: 'integer', minimum: 0 },
          description: { type: 'string' },
          exploit: { type: 'string', description: 'Konkreter Angriffsweg in 2 bis 4 Sätzen' },
          evidence: { type: 'string', description: 'Kurzer Codeauszug, höchstens 10 Zeilen, Geheimnisse maskiert' },
          fix: { type: 'string' },
          confidence: { type: 'integer', minimum: 1, maximum: 10 },
        },
        required: ['title', 'severity', 'category', 'file', 'line', 'description', 'exploit', 'evidence', 'fix', 'confidence'],
      },
    },
    checked: { type: 'string', description: 'Kurz: welche Bereiche und Dateien geprüft wurden' },
  },
  required: ['findings', 'checked'],
}

const VERDICT_SCHEMA = {
  type: 'object',
  properties: {
    verdicts: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          id: { type: 'string' },
          isReal: { type: 'boolean' },
          severity: { type: 'string', enum: ['P0', 'P1', 'P2'] },
          reason: { type: 'string' },
        },
        required: ['id', 'isReal', 'severity', 'reason'],
      },
    },
  },
  required: ['verdicts'],
}

// ---------------------------------------------------------------------------
// Hilfsfunktionen
// ---------------------------------------------------------------------------

// Arbeitet die Liste mit höchstens `limit` gleichzeitig laufenden Agents ab.
// Sobald einer fertig ist, startet der nächste.
async function runPool(items, limit, fn) {
  const results = new Array(items.length).fill(null)
  let nextIndex = 0
  async function worker() {
    while (nextIndex < items.length) {
      const i = nextIndex++
      try {
        results[i] = await fn(items[i], i)
      } catch (err) {
        results[i] = null
        log(`Agent ${i + 1} ist ausgefallen: ${String((err && err.message) || err)}`)
      }
    }
  }
  const workers = []
  for (let w = 0; w < Math.min(limit, items.length); w++) workers.push(worker())
  await Promise.all(workers)
  return results
}

// "Nur lesend" wird über den Plugin-Agent security-audit:auditor erzwungen (agents/auditor.md:
// Edit, Write, NotebookEdit und Bash gesperrt). Der erste Aufruf (die Erkundung) testet, ob sich der
// Agent-Typ nutzen lässt. Wenn nicht, läuft der ganze Check mit dem Standard-Agent weiter, und
// "nur lesend" gilt dann nur per Anweisung im Prompt.
const AUDITOR_AGENT = 'security-audit:auditor'
let auditorAgentWorks = null // null: noch nicht getestet

async function runAgent(prompt, opts) {
  if (auditorAgentWorks !== false) {
    let reason = 'kein Ergebnis'
    try {
      const result = await agent(prompt, { ...opts, agentType: AUDITOR_AGENT })
      if (result) {
        auditorAgentWorks = true
        return result
      }
      if (auditorAgentWorks === true) return result
    } catch (err) {
      if (auditorAgentWorks === true) throw err
      reason = String((err && err.message) || err)
    }
    if (auditorAgentWorks !== false) {
      auditorAgentWorks = false
      log(`Agent-Typ ${AUDITOR_AGENT} nicht nutzbar (${reason}). Weiter mit dem Standard-Agent; "nur lesend" gilt dann nur per Anweisung.`)
    }
  }
  return agent(prompt, opts)
}

function normPath(p) {
  return String(p || '').replace(/\\/g, '/').replace(/^\.\//, '').toLowerCase()
}

function severityRank(s) {
  return s === 'P0' ? 0 : s === 'P1' ? 1 : 2
}

function bullets(list) {
  return list && list.length ? list.map(x => `- ${x}`).join('\n') : '- (keine Angaben)'
}

// ---------------------------------------------------------------------------
// Phase 1: Repo erkunden
// ---------------------------------------------------------------------------

phase('Erkunden')

const scoutPrompt = `Du bereitest einen Sicherheitscheck vor und kartierst dafür das Repository im aktuellen Arbeitsverzeichnis.
Scope: ${SCOPE} (relativ zum Arbeitsverzeichnis).

${readOnlyRules(false)}

Finde heraus:
1. Was das Projekt ist, welcher Stack verwendet wird und wie es betrieben wird (Dockerfile, CI, Deploy-Konfiguration).
2. Die Einstiegspunkte: HTTP-Routen und Controller, API-Handler, Formulare, Datei-Uploads, Webhooks, Queues, CLI, Cron-Jobs, LLM-Anbindungen.
3. Die Vertrauensgrenzen: wo Daten von Nutzern, fremden Systemen oder Modellen ins System kommen, und wie Anmeldung und Rechte geregelt sind.
4. Für jeden der folgenden Schwerpunkte die Dateien oder Ordner, die ein Prüfer zuerst ansehen sollte, plus eine kurze Notiz. Gib für jeden Schwerpunkt einen Eintrag in lensHints ab, auch wenn er hier kaum relevant ist (dann leere paths und eine kurze Begründung).

Schwerpunkte:
${LENSES.map(l => `- ${l.id}: ${l.name}`).join('\n')}

Halte dich kurz und konkret: Pfade statt Prosa. Antworte auf Deutsch.`

let scout = null
try {
  scout = await runAgent(scoutPrompt, { label: 'erkunden', phase: 'Erkunden', schema: SCOUT_SCHEMA, effort: 'low' })
} catch (err) {
  scout = null
}

const map = scout || { summary: '(Erkundung ausgefallen)', stack: [], entryPoints: [], trustBoundaries: [], lensHints: [] }
if (!scout) log('Die Erkundung ist ausgefallen. Die Prüfer erkunden das Repo selbst.')
else log(`Repo erkundet: ${(map.stack || []).slice(0, 6).join(', ') || 'Stack unklar'}`)

const repoContext = `Projekt: ${map.summary}
Stack: ${(map.stack || []).join(', ') || '(unbekannt)'}

Einstiegspunkte:
${bullets(map.entryPoints)}

Vertrauensgrenzen:
${bullets(map.trustBoundaries)}`

// ---------------------------------------------------------------------------
// Phase 2: 15 Prüfer, höchstens MAX_PARALLEL gleichzeitig
// ---------------------------------------------------------------------------

phase('Prüfen')
log(`${LENSES.length} Prüfer starten, höchstens ${MAX_PARALLEL} gleichzeitig.`)

function reviewerPrompt(lens) {
  const hint = (map.lensHints || []).find(h => h.lensId === lens.id)
  const hintText = hint
    ? `${hint.note}\nZuerst ansehen:\n${bullets(hint.paths)}`
    : 'Keine Hinweise aus der Erkundung. Suche selbst nach passenden Stellen.'

  return `Du bist Security-Engineer und prüfst ein Repository auf schwere Sicherheitslücken.

Dein Schwerpunkt: ${lens.name}
Worauf du achtest: ${lens.focus}

Scope: ${SCOPE} (relativ zum Arbeitsverzeichnis). Dateien außerhalb darfst du lesen, um Datenflüsse nachzuvollziehen.

Was die Erkundung über das Repo herausgefunden hat:
${repoContext}

Hinweise für deinen Schwerpunkt:
${hintText}

${readOnlyRules(Boolean(lens.advisoryLookup))}

Vorgehen:
1. Finde die Stellen, die zu deinem Schwerpunkt passen: erst mit Grep nach typischen Mustern suchen, dann die Treffer lesen.
2. Verfolge für jeden Kandidaten den Weg von einer nicht vertrauenswürdigen Quelle (HTTP-Request, Formular, Upload, Webhook, fremdes System, LLM-Ausgabe) bis zur gefährlichen Stelle.
3. Prüfe, ob etwas den Angriff verhindert: Middleware, Validierung, Framework-Schutz wie ORM-Parameter oder Template-Escaping.
4. Melde nur, was danach als P0 oder P1 übrig bleibt.

${RUBRIC}

Regeln für jeden Fund:
- file: Pfad relativ zum Repo-Root; line: die Zeile der gefährlichen Stelle.
- exploit: wer greift über welchen Einstieg mit welcher Eingabe an, und was ist das Ergebnis.
- evidence: kurzer Codeauszug, höchstens 10 Zeilen.
- confidence: 1 bis 10; alles unter ${MIN_CONFIDENCE} nicht melden.
- Findest du nebenbei etwas Schweres außerhalb deines Schwerpunkts, melde es mit der passenden category.
- Keine Funde sind ein gültiges Ergebnis. Lieber nichts melden als raten.

Antworte auf Deutsch.`
}

const reviews = await runPool(LENSES, MAX_PARALLEL, lens =>
  runAgent(reviewerPrompt(lens), { label: `prüfen:${lens.id}`, phase: 'Prüfen', schema: FINDINGS_SCHEMA })
)

const failedLenses = LENSES.filter((_, i) => !reviews[i])
if (failedLenses.length) log(`Ausgefallen: ${failedLenses.map(l => l.name).join(', ')}`)

const coverage = LENSES.map((lens, i) => ({
  lens: lens.name,
  status: reviews[i] ? 'geprüft' : 'ausgefallen',
  findings: reviews[i] ? (reviews[i].findings || []).length : 0,
  checked: reviews[i] ? reviews[i].checked : '',
}))

// Alle Funde einsammeln, schwache verwerfen
const raw = []
let lowConfidence = 0
reviews.forEach((r, i) => {
  if (!r) return
  for (const f of r.findings || []) {
    if (!f || (f.severity !== 'P0' && f.severity !== 'P1')) continue
    if ((f.confidence || 0) < MIN_CONFIDENCE) {
      lowConfidence++
      continue
    }
    raw.push({ ...f, reportedBy: [LENSES[i].id] })
  }
})
if (lowConfidence) log(`${lowConfidence} Funde mit Konfidenz unter ${MIN_CONFIDENCE} verworfen.`)

// Doppelte zusammenführen. Gleiche Datei und
// - gleiche Kategorie: höchstens MERGE_LINES_SAME_CATEGORY Zeilen auseinander, oder
// - andere Kategorie: höchstens MERGE_LINES_OTHER_CATEGORY Zeilen auseinander (dieselbe Stelle aus zwei Schwerpunkten gesehen).
// Der stärkste Fund bleibt Hauptfund; die übrigen Meldungen anderer Kategorien landen in alsoReported.
raw.sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || (b.confidence || 0) - (a.confidence || 0))
const merged = []
for (const f of raw) {
  const dup = merged.find(m => {
    if (normPath(m.file) !== normPath(f.file)) return false
    const distance = Math.abs((m.line || 0) - (f.line || 0))
    if (m.categories.includes(f.category)) return distance <= MERGE_LINES_SAME_CATEGORY
    // Ohne Zeilenangabe (0) keine kategorieübergreifende Zusammenführung
    if (!m.line || !f.line) return false
    return distance <= MERGE_LINES_OTHER_CATEGORY
  })
  if (dup) {
    for (const lensId of f.reportedBy) if (!dup.reportedBy.includes(lensId)) dup.reportedBy.push(lensId)
    if (!dup.categories.includes(f.category)) {
      dup.categories.push(f.category)
      dup.alsoReported.push({ category: f.category, severity: f.severity, title: f.title, line: f.line, exploit: f.exploit })
    }
    continue
  }
  merged.push({ ...f, categories: [f.category], alsoReported: [] })
}
merged.forEach((f, i) => { f.id = `F${i + 1}` })
log(`${raw.length} Funde gemeldet, ${merged.length} nach dem Zusammenführen.`)

// ---------------------------------------------------------------------------
// Phase 3: Gegenprüfung in Gruppen, je Gruppe 3 Prüfer
// ---------------------------------------------------------------------------

phase('Validieren')

let confirmed = []
let rejected = []
let unvalidated = []
let validationAgents = 0
let validationAgentsFailed = 0

if (merged.length === 0) {
  log('Keine Funde, die Gegenprüfung entfällt.')
} else {
  // merged ist nach Schwere und Konfidenz sortiert: die stärksten Funde werden geprüft
  const toValidate = merged.slice(0, MAX_VALIDATED)
  unvalidated = merged.slice(MAX_VALIDATED).map(f => ({
    id: f.id,
    title: f.title,
    severity: f.severity,
    category: f.category,
    file: f.file,
    line: f.line,
    confidence: f.confidence,
  }))
  if (unvalidated.length) {
    log(`${unvalidated.length} Funde über der Obergrenze von ${MAX_VALIDATED} werden nicht gegengeprüft und als ungeprüft gemeldet.`)
  }

  // Gruppen nach Ort bilden, damit ein Prüfer zusammenhängenden Code am Stück liest
  const byLocation = toValidate.slice().sort((a, b) =>
    normPath(a.file).localeCompare(normPath(b.file)) || (a.line || 0) - (b.line || 0)
  )
  const batches = []
  for (let i = 0; i < byLocation.length; i += BATCH_SIZE) batches.push(byLocation.slice(i, i + BATCH_SIZE))

  const jobs = []
  batches.forEach((batch, b) => VALIDATORS.forEach(v => jobs.push({ batch, b, v })))
  validationAgents = jobs.length
  log(`${toValidate.length} Funde in ${batches.length} Gruppen: ${jobs.length} Prüfer-Agents, höchstens ${MAX_PARALLEL} gleichzeitig.`)

  const validatorPrompt = (v, batch) => {
    const needsLookup = batch.some(f => f.categories.includes('supply-chain'))
    const items = batch.map(f => ({
      id: f.id,
      title: f.title,
      severity: f.severity,
      category: f.category,
      file: f.file,
      line: f.line,
      description: f.description,
      exploit: f.exploit,
      evidence: f.evidence,
      alsoReported: f.alsoReported.length ? f.alsoReported : undefined,
    }))

    return `Du prüfst Funde aus einem Sicherheitscheck gegen. Andere Agents haben sie gemeldet; viele solcher Funde sind Fehlalarme. Prüfe jeden Fund selbst am echten Code und übernimm die Begründung der Melder nicht ungeprüft.

Deine Sicht: ${v.name}
${v.focus}

Scope: ${SCOPE} (relativ zum Arbeitsverzeichnis).

Was über das Repo bekannt ist:
${repoContext}

${readOnlyRules(needsLookup)}

${RUBRIC}

Für jeden Fund: Öffne die Datei an der angegebenen Stelle und verfolge Aufrufer und Datenfluss so weit, wie es für ein Urteil nötig ist.
- isReal: true nur, wenn der Angriffsweg im Code tatsächlich besteht. Im Zweifel false.
- severity: P0, P1 oder P2 (P2 = besteht, ist aber nicht schwer genug für P0 oder P1).
- reason: 1 bis 3 Sätze mit dem entscheidenden Beleg (Datei:Zeile).
- alsoReported: Andere Schwerpunkte haben an derselben Stelle etwas gemeldet. Bewerte den Hauptfund; beschreibt eine dieser Meldungen ein eigenständiges Problem, das besteht, sag das in reason.
- Abhängigkeiten mit CVE: nur isReal true, wenn du die Advisory selbst nachgeschlagen hast, die installierte Version im betroffenen Bereich liegt und die betroffene Funktion im Projekt erreichbar ist.
Gib für jede id genau ein Urteil ab. Antworte auf Deutsch.

Funde:
${JSON.stringify(items, null, 2)}`
  }

  const results = await runPool(jobs, MAX_PARALLEL, job =>
    runAgent(validatorPrompt(job.v, job.batch), {
      label: `validieren:${job.v.id}:${job.b + 1}`,
      phase: 'Validieren',
      schema: VERDICT_SCHEMA,
    })
  )

  // Urteile pro Fund einsammeln
  const notesById = {}
  jobs.forEach((job, j) => {
    const r = results[j]
    if (!r) validationAgentsFailed++
    for (const f of job.batch) {
      if (!notesById[f.id]) notesById[f.id] = []
      const verdict = r ? (r.verdicts || []).find(x => x && x.id === f.id) : null
      if (verdict) {
        notesById[f.id].push({ validator: job.v.name, isReal: verdict.isReal, severity: verdict.severity, reason: verdict.reason })
      }
    }
  })
  if (validationAgentsFailed) {
    log(`${validationAgentsFailed} von ${jobs.length} Prüfer-Agents sind ausgefallen. Bestätigt wird trotzdem nur mit ${VOTES_NEEDED} Stimmen.`)
  }

  for (const f of toValidate) {
    const notes = notesById[f.id] || []
    const yes = notes.filter(n => n.isReal && (n.severity === 'P0' || n.severity === 'P1'))
    const p0Votes = yes.filter(n => n.severity === 'P0').length
    const missingVotes = VALIDATORS.length - notes.length

    if (yes.length >= VOTES_NEEDED) {
      confirmed.push({
        id: f.id,
        severity: p0Votes >= VOTES_NEEDED ? 'P0' : 'P1',
        reportedSeverity: f.severity,
        title: f.title,
        category: f.category,
        categories: f.categories,
        file: f.file,
        line: f.line,
        description: f.description,
        exploit: f.exploit,
        evidence: f.evidence,
        fix: f.fix,
        reportedBy: f.reportedBy,
        alsoReported: f.alsoReported,
        votes: `${yes.length}/${VALIDATORS.length}`,
        missingVotes,
        validatorNotes: notes,
      })
    } else {
      rejected.push({
        id: f.id,
        title: f.title,
        reportedSeverity: f.severity,
        file: f.file,
        line: f.line,
        votes: `${yes.length}/${VALIDATORS.length}`,
        missingVotes,
        reasons: notes.filter(n => !(n.isReal && (n.severity === 'P0' || n.severity === 'P1'))).map(n => `${n.validator}: ${n.reason}`),
      })
    }
  }

  confirmed.sort((a, b) => severityRank(a.severity) - severityRank(b.severity))
  log(`${confirmed.length} bestätigt, ${rejected.length} verworfen.`)
}

return {
  scope: SCOPE,
  repo: { summary: map.summary, stack: map.stack || [] },
  stats: {
    reviewers: LENSES.length,
    reviewersFailed: failedLenses.length,
    maxParallel: MAX_PARALLEL,
    rawFindings: raw.length,
    droppedLowConfidence: lowConfidence,
    afterMerge: merged.length,
    validationAgents,
    validationAgentsFailed,
    unvalidated: unvalidated.length,
    confirmed: confirmed.length,
    rejected: rejected.length,
    readOnlyEnforced: auditorAgentWorks,
  },
  confirmed,
  rejected,
  unvalidated,
  gaps: failedLenses.map(l => l.name),
  coverage,
}
