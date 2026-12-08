// PreToolUse-Hook für WebFetch und WebSearch.
//
// Die Agents des security-audit-Workflows lesen fremden Code. Damit ein Repo sie nicht dazu bringt,
// Daten an eine fremde Adresse zu schicken, dürfen sie nur Sicherheitshinweise nachschlagen:
// - security-audit:advisory-auditor: WebFetch nur auf die Advisory-Seiten unten,
//   WebSearch nur mit allowed_domains aus SEARCH_ALLOWED
// - security-audit:auditor: gar kein Netzwerk
// Für alle anderen Agents und die Hauptsitzung tut der Hook nichts.
//
// Claude Code übergibt bei Aufrufen aus einem Subagent agent_type (Hooks-Referenz, gemeinsame Eingabefelder),
// bei Plugin-Agents mit Plugin-Präfix. Plugin-Agents können laut Subagent-Doku keine eigenen hooks im
// Frontmatter haben, deshalb ein Plugin-Hook, der jeden WebFetch- und WebSearch-Aufruf sieht.
// Startet der Hook nicht (kein Node), lässt Claude Code den Aufruf durch. SKILL.md prüft deshalb vorher
// node und schaltet den CVE-Abgleich ab, wenn das nicht klappt. Zusätzlich startet workflows/audit-workflow.js
// einen Selbsttest: Ein Advisory-Agent ruft https://sperrtest.invalid/<kennung> auf, und nur wenn der Beleg aus
// lockProof() beim Agent ankommt, gibt es Netzwerk. Die Kennung erzeugt die Skill für jeden Lauf neu.
import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'

const ADVISORY = 'security-audit:advisory-auditor'
const AUDITOR = 'security-audit:auditor'
// Muss zu LOCK_MARKER in workflows/audit-workflow.js passen (ein Test prüft das)
const MARKER = '[sa-netzsperre]'
// Muss zu LOCK_TEST_HOST in workflows/audit-workflow.js passen (ein Test prüft das)
const LOCK_TEST_HOST = 'sperrtest.invalid'

const FETCH_ALLOWED = [
  { host: 'osv.dev' },
  { host: 'api.osv.dev' },
  { host: 'nvd.nist.gov' },
  { host: 'services.nvd.nist.gov' },
  { host: 'github.com', path: '/advisories' },
  { host: 'api.github.com', path: '/advisories' },
]
const SEARCH_ALLOWED = ['osv.dev', 'github.com', 'nvd.nist.gov']

function fetchAllowed(url) {
  let u
  try {
    u = new URL(String(url))
  } catch {
    return false
  }
  if (u.protocol !== 'https:' || u.username || u.password || u.port) return false
  return FETCH_ALLOWED.some(rule =>
    u.hostname === rule.host && (!rule.path || u.pathname === rule.path || u.pathname.startsWith(`${rule.path}/`))
  )
}

// Beleg für den Selbsttest: die ersten 32 Hex-Zeichen von SHA-256(MARKER + kennung), nur für die Testadresse.
// Der Workflow rechnet dasselbe nach. Den Marker allein könnte eine Datei im geprüften Repo dem Agent vorsagen,
// den Beleg nicht: Er hängt an der Kennung des Laufs, und ausrechnen kann ihn kein Modell.
function lockProof(url) {
  let u
  try {
    u = new URL(String(url))
  } catch {
    return ''
  }
  const m = /^\/([0-9a-f]{32,64})\/?$/.exec(u.pathname)
  if (u.hostname !== LOCK_TEST_HOST || !m) return ''
  return createHash('sha256').update(`${MARKER}${m[1]}`).digest('hex').slice(0, 32)
}

function searchAllowed(input) {
  const domains = Array.isArray(input.allowed_domains) ? input.allowed_domains : []
  return domains.length > 0 && domains.every(d => SEARCH_ALLOWED.includes(String(d).trim().toLowerCase()))
}

// Liefert den Grund für eine Sperre oder null, wenn der Aufruf durchgehen darf.
function decide(event) {
  const type = event && event.agent_type
  if (type !== ADVISORY && type !== AUDITOR) return null
  const tool = event.tool_name
  if (tool !== 'WebFetch' && tool !== 'WebSearch') return null
  if (type === AUDITOR) return `${AUDITOR} arbeitet ohne Netzwerk.`
  const input = event.tool_input || {}
  if (tool === 'WebFetch' && !fetchAllowed(input.url)) {
    return 'Gesperrt: Erlaubt sind nur https://osv.dev, https://api.osv.dev, https://github.com/advisories, https://api.github.com/advisories und https://nvd.nist.gov.'
  }
  if (tool === 'WebSearch' && !searchAllowed(input)) {
    return `Gesperrt: WebSearch nur mit allowed_domains aus ${SEARCH_ALLOWED.join(', ')}.`
  }
  return null
}

let event = null
try {
  event = JSON.parse(readFileSync(0, 'utf8'))
} catch {
  // Ohne lesbare Eingabe ist nicht erkennbar, ob ein Agent dieses Plugins fragt: nichts tun.
  process.exit(0)
}

const reason = decide(event)
if (reason) {
  const proof = event.tool_name === 'WebFetch' ? lockProof(event.tool_input && event.tool_input.url) : ''
  process.stdout.write(JSON.stringify({
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason: `${MARKER} ${proof ? `Beleg ${proof}. ` : ''}${reason}`,
    },
  }))
}
process.exit(0)
