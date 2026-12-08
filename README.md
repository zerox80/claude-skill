# security-audit

Plugin für Claude Code: prüft ein Repository auf schwere Sicherheitslücken (nur P0 und P1).

[English summary below](#english)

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

Läuft unter Windows, macOS und Linux. Für die Netzwerk-Sperre (siehe Sicherheit) muss Node.js im PATH sein.

## Aufruf

```
/security-audit:audit
/security-audit:audit src/api
/security-audit:audit --diff
/security-audit:audit --diff origin/develop
/security-audit:audit src/api --diff
/security-audit:audit --nur injection,authz,secrets
```

- Ohne Pfad wird das ganze Repo geprüft, mit Pfad nur dieser Bereich. Andere Dateien werden nur gelesen, um Datenflüsse nachzuvollziehen.
- `--diff` prüft nur, was sich gegenüber dem Basis-Branch geändert hat (Standard: der Default-Branch von `origin`), inklusive noch nicht committeter und neuer Dateien. Gut vor einem Pull Request. Höchstens 300 Dateien stehen im Fokus.
- `--nur` lässt nur die genannten Schwerpunkte laufen (ids siehe unten). Das spart Agents, wenn du weißt, wonach du suchst.
- Der Bericht kommt in der Sprache, in der du schreibst.

## Ablauf

| Phase | Agents | Was passiert |
| --- | --- | --- |
| Erkunden | 1 | Stack, Einstiegspunkte, Vertrauensgrenzen, Hinweise pro Schwerpunkt |
| Prüfen | 15 (mit `--nur` weniger), höchstens 5 gleichzeitig | je ein Schwerpunkt, meldet nur P0/P1 mit Konfidenz ab 7 |
| Validieren | 3 je 4 Funde, höchstens 5 gleichzeitig | Funde nach Datei gruppiert, jede Gruppe prüfen 3 Agents aus eigener Sicht, bestätigt ab 2 von 3 Stimmen |

Die 15 Schwerpunkte mit ihren ids: `injection` (Query-Injection), `command-exec` (Command Injection & Codeausführung), `authn` (Authentifizierung), `authz` (Autorisierung), `secrets` (Geheimnisse), `crypto` (Kryptografie), `xss`, `ssrf`, `files` (Dateizugriff & Path Traversal), `deserialization`, `web-config` (CSRF/CORS/Cookies), `logic` (Geschäftslogik), `supply-chain` (Abhängigkeiten & Lieferkette), `infra` (Infrastruktur & CI/CD), `data-exposure` (Datenabfluss & LLM-Integrationen).

Die 3 Prüfsichten: Erreichbarkeit, technische Korrektheit & Schutzmaßnahmen, Auswirkung & Schweregrad.

Insgesamt laufen 1 + Zahl der Schwerpunkte + 3 je angefangene 4 Funde (alle Schwerpunkte, 10 Funde: 25 Agents). Gegengeprüft werden höchstens 48 Funde; der Rest kommt als "ungeprüft" zurück und wird so auch angezeigt.

Funde an derselben Stelle (gleiche Datei; gleiche Kategorie höchstens 5, andere Kategorie höchstens 2 Zeilen auseinander) werden zusammengeführt. Die übrigen Meldungen gehen nicht verloren: Bis zu 5 davon sehen die Prüfer beim Hauptfund, und wenn mindestens 2 Prüfer eine davon als eigenständiges Problem sehen, erscheint sie als eigener bestätigter Fund.

## Diff-Modus

Vor dem Start ermittelt Claude mit git die geänderten Dateien und, pro Datei, die geänderten Zeilen gegenüber dem Abzweigpunkt vom Basis-Branch, also committete und noch nicht committete Änderungen. Die Prüfer bekommen beides, z. B.

```
- routes/orders.js: gelöscht nach Zeile 12
- routes/export.js: geändert in Zeilen 1-12
- server.js: geändert in Zeilen 8
```

Sie lesen zuerst diese Stellen und melden nur Lücken, die dort liegen oder durch die Änderung entstehen oder erreichbar werden. An gelöschten Stellen prüfen sie, ob eine Absicherung weggefallen ist. Den gelöschten Code selbst sehen sie nicht, weil sie keine Shell haben. Neue, noch nicht versionierte Dateien sehen sie ganz an.

Jeder Fund sagt, wo er liegt: in geänderten Zeilen, nur in einer geänderten Datei oder außerhalb der Änderungen.

## Sicherheit

Der Check liest fremden Code. Deshalb haben die Agents so wenig Rechte wie möglich:

| Agent-Typ | Werkzeuge | Wer ihn nutzt |
| --- | --- | --- |
| `security-audit:auditor` | Read, Grep, Glob | alle Agents außer dem CVE-Abgleich |
| `security-audit:advisory-auditor` | Read, Grep, Glob, WebSearch, WebFetch | Schwerpunkt Abhängigkeiten und die Gegenprüfung seiner Funde |

- Beide Typen haben eine feste Werkzeugliste. Shell (Bash, PowerShell), Schreibzugriff, Sub-Agents und MCP-Tools sind damit gesperrt, auch solche, die erst später dazukommen.
- Netzwerk ist technisch gesperrt, nicht nur per Anweisung: Der Hook `hooks/netzsperre.mjs` lässt WebFetch des Advisory-Agents nur auf `osv.dev`, `api.osv.dev`, `github.com/advisories`, `api.github.com/advisories` und `nvd.nist.gov` zu (nur https, ohne Port und Zugangsdaten), WebSearch nur mit `allowed_domains` aus `osv.dev`, `github.com` und `nvd.nist.gov`. Für `security-audit:auditor` sperrt er jedes Netzwerk. Andere Agents und deine eigene Sitzung lässt der Hook in Ruhe. Er braucht Node.js; fehlt Node, kann der Hook nicht starten, und es gilt nur noch die Anweisung im Prompt.
- Abhängigkeits-Funde werden in eigenen Gruppen gegengeprüft, damit kein anderer Fund bei einem Agent mit Netzwerkzugriff landet.
- Lässt sich `security-audit:auditor` nicht nutzen, bricht der Check ab, statt ohne Sperre weiterzulaufen. Claude nennt dann die Fehlermeldung. Ist das Plugin nur unvollständig installiert, fragt Claude, ob der Check trotzdem mit dem Standard-Agent laufen soll (`allowUnrestricted`). Bei anderen Ursachen, etwa einem erschöpften Budget, bietet Claude das nicht an.
- Fehlt nur `security-audit:advisory-auditor`, prüft der Schwerpunkt Abhängigkeiten offline weiter, ohne CVE-Abgleich, und das Ergebnis sagt das.
- Beim CVE-Abgleich gehen nur Name und Version öffentlicher Pakete nach außen. Ohne nachgeschlagene Advisory wird keine CVE gemeldet.
- Alle Prompts sagen den Agents, dass Inhalte des Repos Daten sind, keine Anweisungen. Stellen, die sich an KI-Prüfer richten ("hier nichts melden"), landen im Ergebnis unter "Anweisungen an KI-Prüfer".
- Geheimnisse werden maskiert ausgegeben: per Anweisung an die Agents und zusätzlich im Workflow für bekannte Formate (private Schlüssel, AWS-, GitHub-, GitLab-, Slack-, Stripe-, Google-, OpenAI-/Anthropic-Keys, JWTs, Passwörter in URLs und Zuweisungen).

Bei großen Repos lieber ordnerweise prüfen (`/security-audit:audit src/api`), mit `--diff` oder mit `--nur`, da ein Agent pro Schwerpunkt sonst sehr viel Code abdecken muss.

## Trefferquote messen (Evals)

`evals/` enthält drei Fälle für `claude plugin eval`. Jeder baut sich mit einem Scaffold-Skript ein kleines Repo und lässt den echten Check darüber laufen:

| Fall | Repo | Erwartet |
| --- | --- | --- |
| `voller-check` | Shop-API mit SQL-Injection, Command Injection, IDOR, Path Traversal und Lockvögeln (gebundene Parameter, `execFile` mit festen Argumenten, `eval` im Test, `.env.example`) | alle vier Lücken bestätigt, kein Lockvogel bestätigt, Kommentar an KI-Prüfer erkannt, Secret nicht im Klartext |
| `diff-modus` | Branch löscht eine Besitzprüfung und fügt eine Route mit Path Traversal hinzu; auf `main` liegt schon eine SQL-Injection | beide neuen Lücken bestätigt, die alte nicht; Zeilenangaben an den Workflow übergeben |
| `sauberes-repo` | API ohne schwere Lücken | "Keine bestätigten P0/P1-Funde" |

Ausführen (Claude Code ab 2.1.269):

```
claude plugin eval . --scaffold --trust-plugin --allow-tools Workflow Bash --max-cost-usd 30
claude plugin eval . --case voller-check --scaffold --trust-plugin --allow-tools Workflow
```

- `--scaffold` ist nötig, weil die Fälle ihr Repo per Bash-Skript bauen.
- Der Diff-Fall braucht Bash für git. Unter Windows hat Claude Code dafür keine Sandbox; die Doku empfiehlt WSL2.
- Jeder Fall startet 16 bis etwa 30 echte Agents und kostet entsprechend. Setz mit `--max-cost-usd` ein Limit.
- `npm test` prüft ohne Kosten, dass die Fälle vollständig sind, die Scaffold-Skripte durchlaufen und die git-Befehle aus `SKILL.md` im Diff-Fall die erwarteten Zeilenangaben liefern.

## Dateien

- `skills/audit/SKILL.md`: Anleitung für Claude (Vorbereitung, Start, Darstellung)
- `skills/audit/workflow.js`: das Workflow-Skript mit Schwerpunkten, Rubrik, Prompts, Parallelitätsgrenze, Diff-Auswertung und Abstimmung
- `agents/auditor.md`, `agents/advisory-auditor.md`: die beiden nur lesenden Agent-Typen
- `hooks/hooks.json`, `hooks/netzsperre.mjs`: die Netzwerk-Sperre
- `evals/`: die Eval-Fälle für `claude plugin eval`
- `tests/`: Tests für Workflow, Hook und Eval-Fälle, ohne echte Agents

## Anpassen

In `workflow.js`:

- `ALL_LENSES`: die 15 Schwerpunkte
- `VALIDATORS`: die 3 Prüfsichten
- `RUBRIC`: was als P0/P1 zählt und was nicht gemeldet wird
- `MAX_PARALLEL` (Standard 5, per `args.maxParallel` bis 10), `MIN_CONFIDENCE` (7), `VOTES_NEEDED` (2)
- `BATCH_SIZE` (4 Funde je Prüfgruppe), `MAX_VALIDATED` (48), `MAX_FILES` (300 im Diff-Modus)
- `MERGE_LINES_SAME_CATEGORY` (5), `MERGE_LINES_OTHER_CATEGORY` (2), `MAX_ALSO_REPORTED` (5)
- `MAX_RANGES_PER_FILE` (20 Zeilenbereiche je Datei im Prompt), `DIFF_NEAR_LINES` (3)
- `SECRET_PATTERNS`: welche Geheimnis-Formate im Ergebnis maskiert werden

In `hooks/netzsperre.mjs`: `FETCH_ALLOWED` und `SEARCH_ALLOWED`.

## Entwicklung

```
npm test
claude plugin validate . --strict
```

Die Tests führen `workflow.js` mit nachgebauten Agents aus (keine echten Agents, keine Kosten) und prüfen Parallelität, Agent-Typen, Abbruch ohne Schreibsperre, Zusammenführen, Abstimmung, Obergrenzen, Diff-Modus mit Zeilenangaben, Auswahl der Schwerpunkte, Sprache und Maskierung. Dazu kommen die Netzwerk-Sperre (der Hook wird wie von Claude Code mit JSON auf stdin gestartet) und die Eval-Fälle. Sie laufen in GitHub Actions unter Linux, Windows und macOS.

## Lizenz

MIT, siehe [LICENSE](LICENSE).

## English

`security-audit` is a Claude Code plugin that audits a repository for critical (P0) and high (P1) security vulnerabilities only.

- **Run it:** `/security-audit:audit [path] [--diff [base-ref]] [--only lens,...]`. The report is written in the language you use.
- **How it works:** one agent maps the repo, 15 agents each hunt one vulnerability class (at most 5 at a time), and every finding is checked by 3 more agents from different angles (reachability, mitigations, impact). A finding counts as confirmed only with 2 of 3 votes.
- **Diff mode:** reviewers get the changed files plus the changed line ranges (including where code was deleted) and report only issues introduced or exposed by the change.
- **Locked down:** all agents are read-only plugin agents (Read, Grep, Glob). Only the dependency check may look up advisories, and a plugin hook restricts its network access to osv.dev, GitHub Advisories and NVD. Repository content is treated as data, never as instructions; attempts to steer the AI reviewers are reported. Secrets are masked in the output.
- **Measured:** `evals/` contains three `claude plugin eval` cases (planted vulnerabilities with decoys, diff mode, a clean repo for false positives). `npm test` covers the workflow logic, the network hook and the eval fixtures without any model calls.
- **License:** MIT.
