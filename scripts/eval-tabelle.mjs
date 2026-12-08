// Macht aus dem JSON-Ergebnis von "claude plugin eval ... --json <datei>" eine Markdown-Tabelle für die README.
//   node scripts/eval-tabelle.mjs evals/results/letzter-lauf.json
// Genutzt werden nur die dokumentierten Felder: aggregates, cases[].name, cases[].aggregates.score,
// partial, costUsd, durationSeconds, claudeVersion.
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

const percent = x => (typeof x === 'number' ? `${Math.round(x * 100)} %` : '–')
const usd = x => (typeof x === 'number' ? `${x.toFixed(2)} $` : '–')
const minutes = s => (typeof s === 'number' ? `${Math.round(s / 60)} min` : '–')

export function evalTable(result, { date } = {}) {
  if (!result || typeof result !== 'object' || !Array.isArray(result.cases)) {
    throw new Error('Kein Ergebnis von claude plugin eval: cases fehlt')
  }
  const lines = [
    '| Fall | Trefferquote |',
    '| --- | --- |',
    ...result.cases.map(c => `| \`${c.name}\` | ${percent(c.aggregates && c.aggregates.score)} |`),
  ]
  const a = result.aggregates || {}
  const facts = [
    `Gesamt: ${percent(a.overallScore)}`,
    typeof a.casesPassed === 'number' && typeof a.casesTotal === 'number' ? `${a.casesPassed} von ${a.casesTotal} Fällen bestanden` : null,
    `Kosten: ${usd(result.costUsd)}`,
    `Dauer: ${minutes(result.durationSeconds)}`,
    result.claudeVersion ? `Claude Code ${result.claudeVersion}` : null,
    date ? `Stand ${date}` : null,
  ].filter(Boolean)
  lines.push('', facts.join(' · '))
  if (result.partial) lines.push('', `Achtung: Lauf unvollständig (${result.partialReason || 'ohne Grund'}), die Zahlen gelten nur für die fertigen Fälle.`)
  return lines.join('\n')
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  const [file, date] = process.argv.slice(2)
  if (!file) {
    console.error('Aufruf: node scripts/eval-tabelle.mjs <ergebnis.json> [datum]')
    process.exit(1)
  }
  console.log(evalTable(JSON.parse(readFileSync(file, 'utf8')), { date }))
}
