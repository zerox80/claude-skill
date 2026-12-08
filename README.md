# security-audit

Plugin für Claude Code: prüft ein Repository auf schwere Sicherheitslücken (nur P0 und P1).

## Installation

Im Terminal in einer Claude-Code-Session:

```
/plugin marketplace add zerox80/claude-skill
/plugin install security-audit@claude-skill
```

Oder aus der Shell:

```
claude plugin marketplace add zerox80/claude-skill
claude plugin install security-audit@claude-skill
```

In der Desktop-App: auf das + neben dem Eingabefeld klicken, dann Plugins, Add marketplace mit `zerox80/claude-skill`, danach Add plugin.

Läuft unter Windows, macOS und Linux.

## Aufruf

```
/security-audit:audit
/security-audit:audit src/api
/security-audit:audit --diff
/security-audit:audit --diff origin/develop
/security-audit:audit src/api --diff
```

- Ohne Pfad wird das ganze Repo geprüft, mit Pfad nur dieser Bereich. Andere Dateien werden nur gelesen, um Datenflüsse nachzuvollziehen.
- `--diff` prüft nur, was sich gegenüber dem Basis-Branch geändert hat (Standard: der Default-Branch von `origin`), inklusive noch nicht committeter und neuer Dateien. Gut vor einem Pull Request. Höchstens 300 Dateien stehen im Fokus.

## Ablauf

| Phase | Agents | Was passiert |
| --- | --- | --- |
| Erkunden | 1 | Stack, Einstiegspunkte, Vertrauensgrenzen, Hinweise pro Schwerpunkt |
| Prüfen | 15, höchstens 5 gleichzeitig | je ein Schwerpunkt, meldet nur P0/P1 mit Konfidenz ab 7 |
| Validieren | 3 je 4 Funde, höchstens 5 gleichzeitig | Funde nach Datei gruppiert, jede Gruppe prüfen 3 Agents aus eigener Sicht, bestätigt ab 2 von 3 Stimmen |

Die 15 Schwerpunkte: Query-Injection, Command Injection & Codeausführung, Authentifizierung, Autorisierung, Geheimnisse, Kryptografie, XSS, SSRF, Dateizugriff & Path Traversal, Deserialisierung, CSRF/CORS/Cookies, Geschäftslogik, Abhängigkeiten & Lieferkette, Infrastruktur & CI/CD, Datenabfluss & LLM-Integrationen.

Die 3 Prüfsichten: Erreichbarkeit, technische Korrektheit & Schutzmaßnahmen, Auswirkung & Schweregrad.

Insgesamt laufen 16 Agents plus 3 je angefangene 4 Funde (bei 10 Funden 25). Gegengeprüft werden höchstens 48 Funde; der Rest kommt als "ungeprüft" zurück und wird so auch angezeigt.

Funde an derselben Stelle (gleiche Datei, höchstens 2 Zeilen auseinander) werden auch über Schwerpunkte hinweg zusammengeführt. Die übrigen Meldungen stehen dann unter "Auch gemeldet als".

## Sicherheit

Der Check liest fremden Code. Deshalb haben die Agents so wenig Rechte wie möglich:

| Agent-Typ | Werkzeuge | Wer ihn nutzt |
| --- | --- | --- |
| `security-audit:auditor` | Read, Grep, Glob | alle Agents außer dem CVE-Abgleich |
| `security-audit:advisory-auditor` | Read, Grep, Glob, WebSearch, WebFetch | Schwerpunkt Abhängigkeiten und die Gegenprüfung seiner Funde |

- Beide Typen haben eine feste Werkzeugliste. Shell (Bash, PowerShell), Schreibzugriff, Sub-Agents und MCP-Tools sind damit gesperrt, auch solche, die erst später dazukommen.
- Lässt sich `security-audit:auditor` nicht nutzen, bricht der Check ab, statt ohne Sperre weiterzulaufen. Claude erklärt dann den Grund und fragt, ob der Check trotzdem mit dem Standard-Agent laufen soll (`allowUnrestricted`).
- Fehlt nur `security-audit:advisory-auditor`, prüft der Schwerpunkt Abhängigkeiten offline weiter, ohne CVE-Abgleich, und das Ergebnis sagt das.
- Beim CVE-Abgleich gehen nur Name und Version öffentlicher Pakete nach außen, und nur an osv.dev, GitHub Advisories oder NVD. Ohne nachgeschlagene Advisory wird keine CVE gemeldet.
- Alle Prompts sagen den Agents, dass Inhalte des Repos Daten sind, keine Anweisungen. Stellen, die sich an KI-Prüfer richten ("hier nichts melden"), landen im Ergebnis unter "Anweisungen an KI-Prüfer".
- Geheimnisse werden maskiert ausgegeben: per Anweisung an die Agents und zusätzlich im Workflow für bekannte Formate (private Schlüssel, AWS-, GitHub-, GitLab-, Slack-, Stripe-, Google-, OpenAI-/Anthropic-Keys, JWTs, Passwörter in URLs und Zuweisungen).

Bei großen Repos lieber ordnerweise prüfen (`/security-audit:audit src/api`) oder mit `--diff`, da ein Agent pro Schwerpunkt sonst sehr viel Code abdecken muss.

## Dateien

- `skills/audit/SKILL.md`: Anleitung für Claude (Vorbereitung, Start, Darstellung)
- `skills/audit/workflow.js`: das Workflow-Skript mit Schwerpunkten, Rubrik, Prompts, Parallelitätsgrenze und Abstimmung
- `agents/auditor.md`, `agents/advisory-auditor.md`: die beiden nur lesenden Agent-Typen
- `tests/`: Tests für `workflow.js` mit nachgebauten Agents

## Anpassen

In `workflow.js`:

- `LENSES`: die 15 Schwerpunkte
- `VALIDATORS`: die 3 Prüfsichten
- `RUBRIC`: was als P0/P1 zählt und was nicht gemeldet wird
- `MAX_PARALLEL` (Standard 5, per `args.maxParallel` bis 10), `MIN_CONFIDENCE` (7), `VOTES_NEEDED` (2)
- `BATCH_SIZE` (4 Funde je Prüfgruppe), `MAX_VALIDATED` (48), `MAX_FILES` (300 im Diff-Modus)
- `MERGE_LINES_SAME_CATEGORY` (5), `MERGE_LINES_OTHER_CATEGORY` (2)
- `SECRET_PATTERNS`: welche Geheimnis-Formate im Ergebnis maskiert werden

## Entwicklung

```
npm test
claude plugin validate . --strict
```

Die Tests führen `workflow.js` mit nachgebauten Agents aus (keine echten Agents, keine Kosten) und prüfen Parallelität, Agent-Typen, Abbruch ohne Schreibsperre, Zusammenführen, Abstimmung, Obergrenzen, Diff-Modus und Maskierung. Sie laufen in GitHub Actions unter Linux, Windows und macOS.
