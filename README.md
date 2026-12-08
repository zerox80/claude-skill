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
| Validieren | 3 | jeder prüft alle Funde aus eigener Sicht, bestätigt ab 2 von 3 Stimmen |

Die 15 Schwerpunkte: Query-Injection, Command Injection & Codeausführung, Authentifizierung, Autorisierung, Geheimnisse, Kryptografie, XSS, SSRF, Dateizugriff & Path Traversal, Deserialisierung, CSRF/CORS/Cookies, Geschäftslogik, Abhängigkeiten & Lieferkette, Infrastruktur & CI/CD, Datenabfluss & LLM-Integrationen.

Die 3 Prüfsichten: Erreichbarkeit, technische Korrektheit & Schutzmaßnahmen, Auswirkung & Schweregrad.

Alle Agents arbeiten nur lesend. Geheimnisse werden maskiert ausgegeben.

## Dateien

- `skills/audit/SKILL.md`: Anleitung für Claude (Vorbereitung, Start, Darstellung)
- `skills/audit/workflow.js`: das Workflow-Skript mit Schwerpunkten, Rubrik, Prompts, Parallelitätsgrenze und Abstimmung

## Anpassen

In `workflow.js`:

- `LENSES`: die 15 Schwerpunkte
- `VALIDATORS`: die 3 Prüfsichten
- `RUBRIC`: was als P0/P1 zählt und was nicht gemeldet wird
- `MAX_PARALLEL` (Standard 5), `MIN_CONFIDENCE` (7), `VOTES_NEEDED` (2)
