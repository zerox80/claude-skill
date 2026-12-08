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

## Aufruf

```
/security-audit:audit
/security-audit:audit src/api
```

Ohne Pfad wird das ganze Repo geprüft, mit Pfad nur dieser Bereich (andere Dateien werden nur gelesen, um Datenflüsse nachzuvollziehen).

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

Alle Agents laufen als Plugin-Agent `security-audit:auditor`: Edit, Write, NotebookEdit und Bash sind gesperrt, sie können also nur lesen. Lässt sich der Agent-Typ nicht nutzen, läuft der Check mit dem Standard-Agent weiter und sagt das im Ergebnis. Geheimnisse werden maskiert ausgegeben.

Netzwerk nutzt nur der Schwerpunkt Abhängigkeiten (und die Gegenprüfung seiner Funde): Er schlägt CVEs auf osv.dev, GitHub Advisories oder NVD nach und schickt dabei nur Name und Version öffentlicher Pakete nach außen. Ohne nachgeschlagene Advisory wird keine CVE gemeldet.

Bei großen Repos lieber ordnerweise prüfen (`/security-audit:audit src/api`), da ein Agent pro Schwerpunkt sonst sehr viel Code abdecken muss.

## Dateien

- `skills/audit/SKILL.md`: Anleitung für Claude (Vorbereitung, Start, Darstellung)
- `skills/audit/workflow.js`: das Workflow-Skript mit Schwerpunkten, Rubrik, Prompts, Parallelitätsgrenze und Abstimmung
- `agents/auditor.md`: der nur lesende Agent-Typ, den alle Agents des Workflows nutzen

## Anpassen

In `workflow.js`:

- `LENSES`: die 15 Schwerpunkte
- `VALIDATORS`: die 3 Prüfsichten
- `RUBRIC`: was als P0/P1 zählt und was nicht gemeldet wird
- `MAX_PARALLEL` (Standard 5), `MIN_CONFIDENCE` (7), `VOTES_NEEDED` (2)
- `BATCH_SIZE` (4 Funde je Prüfgruppe), `MAX_VALIDATED` (48)
- `MERGE_LINES_SAME_CATEGORY` (5), `MERGE_LINES_OTHER_CATEGORY` (2)
