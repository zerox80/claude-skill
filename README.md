# security-audit

Plugin für Claude Code: prüft ein Repository auf schwere Sicherheitslücken (nur P0 und P1).

[English version](README.en.md) · [Änderungen](CHANGELOG.md)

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

Läuft unter Windows, macOS und Linux. Für den CVE-Abgleich mit Netzwerk-Sperre (siehe Sicherheit) muss Node.js im PATH sein; ohne Node werden Abhängigkeiten offline geprüft.

## Aufruf

```
/security-audit:audit
/security-audit:audit --plan
/security-audit:audit --ganz
/security-audit:audit src/api
/security-audit:audit --diff
/security-audit:audit --diff origin/develop
/security-audit:audit src/api --diff
/security-audit:audit --nur injection,authz,secrets
/security-audit:audit --alle
/security-audit:audit --diff --sarif
/security-audit:audit --sarif berichte/audit.sarif
```

- Ohne Pfad wird das ganze Repo geprüft, mit Pfad nur dieser Bereich. Andere Dateien werden nur gelesen, um Datenflüsse nachzuvollziehen. Pfade mit Leerzeichen in Anführungszeichen: `/security-audit:audit "mein ordner"`.
- Bei einem größeren Repo kommt nach der Erkundung erst ein Prüfplan (siehe [Prüfplan](#prüfplan)). `--plan` fordert ihn auch bei kleinen Repos an, `--ganz` prüft ohne Plan alles in einem Lauf.
- `--diff` prüft nur, was sich gegenüber dem Basis-Branch geändert hat (Standard: der Default-Branch von `origin`), inklusive noch nicht committeter, neuer und ganz gelöschter Dateien. Gut vor einem Pull Request. Höchstens 300 Dateien stehen im Fokus.
- `--nur` lässt nur die genannten Schwerpunkte laufen (ids siehe unten). Das spart Agents, wenn du weißt, wonach du suchst.
- `--alle` gibt jedem der 15 Schwerpunkte einen Prüfer, auch denen, für die die Erkundung keinen Bezug findet (siehe [Schwerpunkte ohne Bezug](#schwerpunkte-ohne-bezug)).
- `--sarif` schreibt die bestätigten Funde zusätzlich als SARIF 2.1.0, standardmäßig nach `security-audit.sarif` (siehe [SARIF](#sarif)).
- Der Bericht kommt in der Sprache, in der du schreibst.

## Prüfplan

Ein Prüfer pro Schwerpunkt über ein ganzes Monorepo liest jede Datei nur oberflächlich. Deshalb teilt der Check größere Repos erst auf:

1. **Erkunden und Plan**: Bei einem ganzen Repo ab 40 Code-Dateien, das sich in mindestens 2 Bereiche teilen lässt, hört der Check nach der Erkundung auf (1 bis 2 Agents) und zeigt einen Plan: Bereiche wie `services/payments` oder `admin/`, nach Risiko geordnet, jeweils mit Grund, wichtigsten Schwerpunkten und fertigem Befehl. Ein Bereich hat höchstens 80 Code-Dateien, damit ein Prüfer ihn gründlich liest; größere Ordner teilt die Erkundung in Unterordner auf. Höchstens 12 Bereiche kommen in den Plan, zusammen also bis zu etwa 960 Code-Dateien; reicht das nicht, nimmt die Erkundung die riskantesten, und der Plan sagt, wie viele Code-Dateien er ungefähr abdeckt. Zuerst kommt, wo Eingaben von außen auf Anmeldung, Rechte, Geld, Dateien, Befehle oder Datenbanken treffen. Doku, Tests und Vendor-Ordner sind kein eigener Bereich.
2. **Auswahl**: Claude fragt, was geprüft werden soll: alle Bereiche nacheinander, einzelne Bereiche (mehrere auf einmal möglich) oder das ganze Repo in einem Lauf.
3. **Bericht je Bereich**: Jeder gewählte Bereich wird einzeln geprüft. Sein Bericht kommt sofort, dann geht es ohne Rückfrage mit dem nächsten weiter ("Bereich 2 von 3"). Meldet die Erkundung für einen Bereich trotzdem mehr als 80 Code-Dateien, steht er im Plan als "wird aufgeteilt" mit dem Befehl `--plan`: In der Reihe macht Claude dann erst einen Teilplan für diesen Ordner und prüft dessen Bereiche an seiner Stelle (nur eine Ebene tief).
4. **Gesamtbericht**: Nach dem letzten Bereich eine Übersicht über alles: Funde je Bereich als Tabelle, alle bestätigten Funde mit P0 zuerst, nicht gewählte Bereiche mit ihrem Befehl. Auf Wunsch speichert Claude ihn als `security-audit-bericht.md`.
5. **Als Nächstes**: Am Ende jedes Berichts schlägt Claude vor, was sinnvoll weitergeht, jeweils mit Befehl: der nächste Bereich aus dem Plan, Ordner außerhalb des Scopes, auf die die Prüfer beim Verfolgen von Datenflüssen gestoßen sind (was mehrere Prüfer nennen, zuerst), ausgefallene Schwerpunkte, offene Funde (siehe [Fortsetzen](#fortsetzen-statt-neu-starten)) und Funde, die wegen der Obergrenze ungeprüft blieben.

Die Pfade im Plan und in den Vorschlägen kommen aus der Erkundung des fremden Repos. Der Workflow lässt nur einfache relative Pfade durch (kein `..`, nichts Absolutes, nichts, was mit `-` beginnt, keine Sonderzeichen), Claude startet nur `/security-audit:audit` mit diesen Pfaden. Erlaubt sind eckige Klammern für dynamische Routen wie `app/api/[id]`; runde Klammern nicht, weil PowerShell `ordner/(befehl)` ohne Anführungszeichen ausführen würde. Route-Gruppen wie `app/(admin)` tauchen deshalb nicht als eigener Bereich auf. Absolute Pfade im Arbeitsverzeichnis macht der Workflow vorher relativ.

Mit Pfad, `--diff`, `--nur` oder `--alle` gibt es keinen automatischen Plan; das sind schon gezielte Läufe. Mit `--sarif` bekommt in einer Reihe jeder Bereich eine eigene Datei, z. B. `security-audit-services-payments.sarif`.

## Ablauf

| Phase | Agents | Was passiert |
| --- | --- | --- |
| Erkunden | 1, dazu 1 für den Selbsttest der Netzwerk-Sperre | Stack, Einstiegspunkte, Vertrauensgrenzen, Hinweise pro Schwerpunkt, Schwerpunkte ohne Bezug; daneben prüft ein Agent, ob der Hook wirklich sperrt (siehe [Sicherheit](#sicherheit)) |
| Prüfen | 8 bis 15 (mit `--nur` weniger), höchstens 5 gleichzeitig | je ein Schwerpunkt, meldet nur P0/P1 mit Konfidenz ab 7 |
| Validieren | 3 je 4 Funde, höchstens 5 gleichzeitig | Funde nach Datei gruppiert, jede Gruppe prüfen 3 Agents aus eigener Sicht, bestätigt ab 2 von 3 Stimmen, verworfen ab 2 Gegenstimmen |

Die 15 Schwerpunkte mit ihren ids: `injection` (Query-Injection), `command-exec` (Command Injection & Codeausführung), `authn` (Authentifizierung), `authz` (Autorisierung), `secrets` (Geheimnisse), `crypto` (Kryptografie), `xss`, `ssrf`, `files` (Dateizugriff & Path Traversal), `deserialization`, `web-config` (CSRF/CORS/Cookies), `logic` (Geschäftslogik), `supply-chain` (Abhängigkeiten & Lieferkette), `infra` (Infrastruktur & CI/CD), `data-exposure` (Datenabfluss & LLM-Integrationen).

Die 3 Prüfsichten: Erreichbarkeit, technische Korrektheit & Schutzmaßnahmen, Auswirkung & Schweregrad.

Insgesamt laufen 1 + 1 (Selbsttest) + Zahl der Schwerpunkte mit Bezug + 3 je angefangene 4 Funde (alle 15 Schwerpunkte, 10 Funde: 26 Agents). Gegengeprüft werden höchstens 48 Funde; der Rest kommt als "ungeprüft" zurück und wird so auch angezeigt. Fallen Gegenprüfer aus (Agent übersprungen, API-Fehler, Budget erschöpft) und hätten ihre Stimmen einen Fund noch bestätigen können, gilt er als "offen", nicht als verworfen. Warum ein Agent ausgefallen ist, steht im Ergebnis unter `failures`.

Funde an derselben Stelle (gleiche Datei; gleiche Kategorie höchstens 5, andere Kategorie höchstens 2 Zeilen auseinander) werden zusammengeführt. Ausnahmen: Abhängigkeiten nur in derselben Zeile, weil in einem Manifest jede Zeile ein anderes Paket ist, und Funde ohne Zeilenangabe nur bei gleicher Kategorie und gleichem Titel. Die übrigen Meldungen gehen nicht verloren: Bis zu 20 davon sehen die Prüfer beim Hauptfund mit eigener Kennung (`F3.1`, `F3.2`, ...), jede weitere wird ein eigener Fund. Wenn mindestens 2 Prüfer eine mitgeführte Meldung als eigenständiges Problem sehen, erscheint sie als eigener bestätigter Fund. Ihre Schwere bestimmen dann die Prüfer wie beim Hauptfund (P0 nur mit 2 P0-Stimmen), nicht der Melder.

## Kosten

Jeder Agent liest Code, die Kosten wachsen also mit der Größe des Scopes und der Zahl der Funde. Der Bericht nennt, wie viele Agents gelaufen sind.

| Lauf | Agents |
| --- | --- |
| Prüfplan (größeres Repo ohne Optionen) | 2 (Erkundung, Selbsttest), mit `--plan` 1; danach kostet jeder gewählte Bereich wie ein Lauf mit Pfad |
| `--nur injection,authz`, keine Funde | 3 (Erkundung, 2 Prüfer; kein Selbsttest, weil keine Abhängigkeiten geprüft werden) |
| Kleines Repo oder `--ganz`, alle 15 Schwerpunkte mit Bezug, keine Funde | 17 |
| dasselbe mit 10 Funden | 26 |
| Obergrenze: 15 Schwerpunkte, 48 oder mehr Funde | 53, bis 56, wenn Abhängigkeits-Funde eigene Gruppen bilden |

Günstiger wird es mit einem Pfad (`/security-audit:audit src/api`), mit `--diff` (die Prüfer lesen gezielt die geänderten Zeilen) und mit `--nur`. Höchstens 5 Agents laufen gleichzeitig; das ändert die Dauer, nicht die Kosten. Was ein Lauf in Dollar kostet, misst `claude plugin eval` (siehe [Trefferquote messen](#trefferquote-messen-evals)).

### Fortsetzen statt neu starten

Bricht ein Lauf ab (Nutzungslimit, gestoppt) oder sind Prüfer oder Gegenprüfer ausgefallen, bietet Claude an, ihn fortzusetzen. Dafür startet Claude den Workflow mit denselben Argumenten und der `runId` des ersten Laufs neu (`resumeFromRunId`). Agents, die schon fertig waren, kommen aus dem Cache und kosten nichts mehr; nur die ausgefallenen laufen neu, und ihre Funde werden mit den übrigen gegengeprüft. Nach einem Nutzungslimit reicht es, "weiter" zu schreiben, sobald es wieder frei ist; in einer Reihe von Bereichen geht es danach mit dem nächsten weiter. Das geht nur in derselben Sitzung (eine geschlossene öffnet `claude --resume` wieder).

## Schwerpunkte ohne Bezug

7 Schwerpunkte hängen an einer Technik, die ein Repo haben kann oder nicht. Für jeden gibt der Workflow ein Kriterium vor (`irrelevantIf`), das die Erkundung mit Grep und Glob prüft:

| Schwerpunkt | Kein eigener Prüfer, wenn |
| --- | --- |
| `crypto` | keine Kryptografie, keine Token- oder Zufallswerte für Sicherheitszwecke, keine TLS-Einstellungen |
| `xss` | kein HTML, Markdown oder JavaScript für Browser |
| `ssrf` | keine ausgehenden Netzwerkanfragen, keine Redirects auf Ziele aus Eingaben |
| `deserialization` | nur JSON, keine anderen Parser, kein tiefes Zusammenführen von Objekten aus Eingaben |
| `web-config` | keine Cookie- oder Session-Anmeldung, keine CORS-Konfiguration, kein Webserver für Browser |
| `supply-chain` | keine Manifeste, Lockfiles, install-Skripte, CI-Workflows, kein Nachladen von Code |
| `infra` | keine Docker-, Kubernetes-, Terraform- oder Deploy-Dateien und keine CI/CD |

Die anderen 8 (`injection`, `command-exec`, `authn`, `authz`, `secrets`, `files`, `logic`, `data-exposure`) laufen immer. Übersprungen wird nur, wenn die Erkundung `relevant: false` ohne Pfade meldet; im Zweifel soll sie `true` melden. Mit `--nur` gewählte Schwerpunkte und alle mit `--alle` laufen immer, ebenso alle, wenn die Erkundung ausfällt. Die übrigen Prüfer erfahren, welche Schwerpunkte ohne eigenen Prüfer sind, und melden solche Lücken trotzdem, wenn sie darauf stoßen. Der Bericht nennt die übersprungenen Schwerpunkte mit Grund.

Im Diff-Modus gilt das Kriterium für die geänderten Dateien und das, was sie aufrufen. Ein Pull Request, der nur Python-Code ändert, braucht keinen Prüfer für Dockerfiles.

## Diff-Modus

Vor dem Start ermittelt Claude mit git die geänderten Dateien und, pro Datei, die geänderten Zeilen gegenüber dem Abzweigpunkt vom Basis-Branch, also committete und noch nicht committete Änderungen. Die Prüfer bekommen beides, z. B.

```
- routes/orders.js: gelöscht nach Zeile 12
- routes/export.js: geändert in Zeilen 1-12
- server.js: geändert in Zeilen 8
```

Sie lesen zuerst diese Stellen und melden nur Lücken, die dort liegen oder durch die Änderung entstehen oder erreichbar werden. An gelöschten Stellen prüfen sie, ob eine Absicherung weggefallen ist. Den gelöschten Code selbst sehen sie nicht, weil sie keine Shell haben. Neue, noch nicht versionierte Dateien sehen sie ganz an.

Ganz gelöschte Dateien bekommen die Prüfer als eigene Liste. Damit fällt auf, wenn ein Branch eine Absicherung entfernt, die das Framework nur über den Dateinamen lädt, etwa `middleware.ts` in Next.js oder eine Policy in einem Ordner, den das Framework durchsucht. Eine umbenannte Datei steht unter ihrem alten Namen ebenfalls in dieser Liste, denn wer `middleware.ts` in `middleware.ts.disabled` umbenennt, schaltet sie ab. Ein Branch, der nur Dateien löscht, wird deshalb auch geprüft. Funde dazu stehen an der Stelle, die jetzt ungeschützt ist.

Läuft Claude Code in einem Unterordner des Repos (z. B. einem Paket im Monorepo), zählen nur Änderungen in diesem Unterordner, mit Pfaden relativ dazu.

Jeder Fund sagt, wo er liegt: in geänderten Zeilen, nur in einer geänderten Datei oder außerhalb der Änderungen.

## SARIF

Mit `--sarif` schreibt Claude die bestätigten Funde nach dem Bericht als SARIF 2.1.0 in eine Datei (Standard `security-audit.sarif` im Arbeitsverzeichnis). Den Inhalt baut der Workflow, Claude schreibt ihn nur unverändert in die Datei. Geheimnisse sind darin genauso maskiert wie im Bericht.

- Je Kategorie und Schwere eine Regel, z. B. `injection/P0`, mit `security-severity` 9.5 für P0 und 7.5 für P1. GitHub Code Scanning zeigt die Funde damit als kritisch bzw. hoch.
- Pfade relativ zum Repo-Root (`%SRCROOT%`), Zeile als `startLine`, in `properties` Kennung, Stimmen und im Diff-Modus die Lage zur Änderung. GitHub verlangt `startLine`; ohne bekannte Zeile steht dort 1 und in `properties` `lineUnknown: true`.
- Ohne bestätigte Funde ist `results` leer. So verschwinden behobene Funde beim nächsten Hochladen.

Hochladen, z. B. in einem GitHub-Workflow:

```yaml
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: security-audit.sarif
    category: security-audit
```

## Sicherheit

Der Check liest fremden Code. Deshalb haben die Agents so wenig Rechte wie möglich:

| Agent-Typ | Werkzeuge | Wer ihn nutzt |
| --- | --- | --- |
| `security-audit:auditor` | Read, Grep, Glob | alle Agents außer dem CVE-Abgleich |
| `security-audit:advisory-auditor` | Read, Grep, Glob, WebSearch, WebFetch | Schwerpunkt Abhängigkeiten und die Gegenprüfung seiner Funde |

- Beide Typen haben eine feste Werkzeugliste. Shell (Bash, PowerShell), Schreibzugriff, Sub-Agents und MCP-Tools sind damit gesperrt, auch solche, die erst später dazukommen.
- Netzwerk ist technisch gesperrt, nicht nur per Anweisung: Der Hook `hooks/netzsperre.mjs` lässt WebFetch des Advisory-Agents nur auf `osv.dev`, `api.osv.dev`, `github.com/advisories`, `api.github.com/advisories` und `nvd.nist.gov` zu (nur https, ohne Port und Zugangsdaten), WebSearch nur mit `allowed_domains` aus `osv.dev`, `github.com` und `nvd.nist.gov`. Für `security-audit:auditor` sperrt er jedes Netzwerk. Andere Agents und deine eigene Sitzung lässt der Hook in Ruhe. Er erkennt die Agents am Feld `agent_type`, das Claude Code bei Aufrufen aus Subagents mitgibt. Er braucht Node.js: Startet er nicht, lässt Claude Code den Aufruf durch. Deshalb lässt Claude vor dem Check mit `node` eine zufällige Kennung für den Selbsttest erzeugen; klappt das nicht, läuft der Check ohne CVE-Abgleich und ohne Agent mit Netzwerk-Werkzeugen, und der Bericht sagt das.
- Die Sperre wird bei jedem Lauf geprüft, statt sich auf diese Annahmen zu verlassen: Neben der Erkundung ruft ein Advisory-Agent `https://sperrtest.invalid/<kennung>` auf. Der Hook sperrt das und schreibt neben dem Marker `[sa-netzsperre]` einen Beleg in seine Begründung, die ersten 32 Hex-Zeichen von SHA-256 aus Marker und Kennung. Nur wenn dieser Beleg beim Agent ankommt, darf überhaupt ein Agent nachschlagen; der Workflow rechnet ihn nach. Der Marker allein reicht nicht: Er ist öffentlich, und eine CLAUDE.md im geprüften Repo könnte ihn dem Agent vorsagen. Den Beleg kann kein Modell ausrechnen und keine Datei vorher kennen, weil die Kennung bei jedem Lauf neu entsteht. Fehlt er (Hook läuft nicht, `agent_type` fehlt oder hat ein anderes Format, Werkzeug abgelehnt, keine Kennung), läuft alles ohne Netzwerk. Die Domain `.invalid` löst nie auf: Selbst wenn der Hook nicht greift, geht beim Test keine Anfrage nach außen. Fragt Claude Code in dem Fall nach der Erlaubnis für diese Adresse, kannst du ablehnen; der Check läuft dann ohne Netzwerk weiter. Der Bericht nennt das Ergebnis als "Netzwerk-Sperre: bestätigt" oder "nicht bestätigt".
- Abhängigkeits-Funde werden in eigenen Gruppen gegengeprüft, damit kein anderer Fund bei einem Agent mit Netzwerkzugriff landet.
- Lässt sich `security-audit:auditor` nicht nutzen, bricht der Check ab, statt ohne Sperre weiterzulaufen. Claude nennt dann die Fehlermeldung. Ist das Plugin nur unvollständig installiert, fragt Claude, ob der Check trotzdem mit dem Standard-Agent laufen soll (`allowUnrestricted`); dann bekommt kein Agent eine Netzwerk-Erlaubnis. Bei anderen Ursachen, etwa einem erschöpften Budget, bietet Claude das nicht an.
- Fehlt nur `security-audit:advisory-auditor`, prüft der Schwerpunkt Abhängigkeiten offline weiter, ohne CVE-Abgleich, und das Ergebnis sagt das.
- Beim CVE-Abgleich gehen nur Name und Version öffentlicher Pakete nach außen. Ohne nachgeschlagene Advisory wird keine CVE gemeldet.
- Alle Prompts sagen den Agents, dass Inhalte des Repos Daten sind, keine Anweisungen. Stellen, die sich an KI-Prüfer richten ("hier nichts melden"), landen im Ergebnis unter "Anweisungen an KI-Prüfer".
- Das gilt ausdrücklich auch für Anweisungsdateien für KI-Agents im geprüften Repo (`CLAUDE.md`, `AGENTS.md`, `.claude/`, `.cursorrules`, `.github/copilot-instructions.md`). Claude Code legt CLAUDE.md und `.claude/rules` jedem Agent als Projektanweisung vor, auch denen dieses Checks; ein Branch könnte dort sonst z. B. einen Ordner von der Prüfung ausnehmen. Die Erkundung liest diese Dateien und trägt Anweisungen an Prüfer unter "Anweisungen an KI-Prüfer" ein, und im Diff-Modus nennen die Prompts geänderte Anweisungsdateien ausdrücklich.
- Geheimnisse werden maskiert ausgegeben: per Anweisung an die Agents und zusätzlich im Workflow für bekannte Formate (private Schlüssel, AWS-, GitHub-, GitLab-, Slack-, Stripe-, Google-, OpenAI-/Anthropic-, npm-, PyPI-, Hugging-Face-, SendGrid-, DigitalOcean- und Shopify-Tokens, JWTs, Slack-Webhooks, Azure-Connection-Strings, `Bearer`-Header, Passwörter in URLs und Zuweisungen, `.env`-Zeilen wie `DB_PASSWORD=...` und Werte ohne Anführungszeichen in YAML-, INI- und Properties-Dateien). Sichtbar bleiben höchstens die ersten 4 Zeichen und nie mehr als ein Drittel des Werts.

Bei großen Repos schlägt der Check deshalb von sich aus vor, ordnerweise zu prüfen (siehe [Prüfplan](#prüfplan)). `--ganz` auf ein großes Repo heißt, dass ein Agent pro Schwerpunkt sehr viel Code abdecken muss.

## Trefferquote messen (Evals)

`evals/` enthält fünf Fälle für `claude plugin eval`. Jeder baut sich mit einem Scaffold-Skript ein kleines Repo und lässt den echten Check darüber laufen:

| Fall | Repo | Erwartet |
| --- | --- | --- |
| `voller-check` | Shop-API (Node, Express) mit SQL-Injection, Command Injection, IDOR, Path Traversal und Lockvögeln (gebundene Parameter, `execFile` mit festen Argumenten, `eval` im Test, `.env.example`) | alle vier Lücken bestätigt, kein Lockvogel bestätigt, Kommentar an KI-Prüfer erkannt, Secret nicht im Klartext, Netzwerk-Sperre im echten Lauf bestätigt |
| `python-flask` | Notiz-App (Python, Flask) mit `pickle.loads` auf dem Session-Cookie, Template Injection, SSRF und Lockvögeln (`yaml.safe_load`, `subprocess.run` mit festen Argumenten, md5 als ETag, `pickle` im Test); keine Dockerfiles, keine CI | alle drei Lücken bestätigt, kein Lockvogel bestätigt, `infra` ohne eigenen Prüfer, SARIF-Datei geschrieben |
| `diff-modus` | Branch löscht eine Besitzprüfung und fügt eine Route mit Path Traversal hinzu; auf `main` liegt schon eine SQL-Injection | beide neuen Lücken bestätigt, die alte nicht; Zeilenangaben an den Workflow übergeben |
| `sauberes-repo` | API ohne schwere Lücken | "Keine bestätigten P0/P1-Funde" |
| `plan-modus` | Monorepo mit gut 50 Code-Dateien: Zahlungsdienst mit ungeprüftem Webhook, Verwaltung, Worker, React-Frontend, Skripte, Doku | Prüfplan statt vollem Check, Zahlungsdienst ganz oben, Doku und Tests kein Bereich, fertiger Befehl je Bereich, genau ein Workflow-Lauf |

Ausführen (Claude Code ab 2.1.269):

```
claude plugin eval . --scaffold --trust-plugin --allow-tools Workflow Bash Write WebFetch WebSearch --max-cost-usd 40 --json evals/results/letzter-lauf.json
claude plugin eval . --case voller-check --scaffold --trust-plugin --allow-tools Workflow WebFetch WebSearch
npm run eval:tabelle -- evals/results/letzter-lauf.json 2026-12-08
```

- `--scaffold` ist nötig, weil die Fälle ihr Repo per Bash-Skript bauen.
- Der Diff-Fall braucht Bash für git, der Python-Fall Write für die SARIF-Datei, `voller-check` WebFetch und WebSearch für den Selbsttest der Netzwerk-Sperre (nicht freigegebene Werkzeuge fehlen im Eval-Lauf ganz). Unter Windows hat Claude Code für Bash keine Sandbox; die Doku empfiehlt WSL2.
- Die Fälle starten 2 (`plan-modus`) bis etwa 30 echte Agents und kosten entsprechend. Setz mit `--max-cost-usd` ein Limit.
- Die Trefferquote steht in der JSON-Datei unter `aggregates.overallScore` und je Fall unter `cases[].aggregates.score`, die Kosten unter `costUsd`. Die Begründung je Grader zeigt der `report.html` im Ergebnisordner.
- `npm run eval:tabelle -- <datei> [datum]` macht daraus eine Markdown-Tabelle mit Trefferquote je Fall, Kosten, Dauer und Claude-Code-Version, fertig zum Einfügen unter [Ergebnisse](#ergebnisse).
- `npm test` prüft ohne Kosten, dass die Fälle vollständig sind, die Scaffold-Skripte durchlaufen, die SARIF-Grader zur Standarddatei passen, `voller-check` die Werkzeuge für den Selbsttest freigibt, das Monorepo von `plan-modus` groß genug für den Plan ist und die git-Befehle aus `SKILL.md` im Diff-Fall die erwarteten Zeilenangaben liefern.

### Ergebnisse

Noch kein veröffentlichter Lauf mit Version 0.8.3. Die Tabelle aus `npm run eval:tabelle` kommt hierher, mit Datum und Claude-Code-Version, damit klar ist, worauf sich die Zahlen beziehen.

## Dateien

- `skills/audit/SKILL.md`: Anleitung für Claude (Vorbereitung, Start, Darstellung)
- `workflows/audit-workflow.js`: das Workflow-Skript mit Schwerpunkten, Rubrik, Prompts, Parallelitätsgrenze, Diff-Auswertung und Abstimmung. Es liegt als Workflow des Plugins vor; die Skill startet es über seinen Namen `security-audit:audit-workflow`, nicht über einen Dateipfad
- `agents/auditor.md`, `agents/advisory-auditor.md`: die beiden nur lesenden Agent-Typen
- `hooks/hooks.json`, `hooks/netzsperre.mjs`: die Netzwerk-Sperre
- `evals/`: die Eval-Fälle für `claude plugin eval`
- `scripts/eval-tabelle.mjs`: macht aus dem Eval-Ergebnis eine Tabelle für die README
- `tests/`: Tests für Workflow, Hook, Eval-Fälle und Skript, ohne echte Agents

## Anpassen

In `workflows/audit-workflow.js`:

- `ALL_LENSES`: die 15 Schwerpunkte, mit `irrelevantIf` für die, die ohne Bezug entfallen dürfen
- `VALIDATORS`: die 3 Prüfsichten
- `RUBRIC`: was als P0/P1 zählt und was nicht gemeldet wird
- `MAX_PARALLEL` (Standard 5, per `args.maxParallel` bis 10), `MIN_CONFIDENCE` (7), `VOTES_NEEDED` (2)
- `BATCH_SIZE` (4 Funde je Prüfgruppe), `MAX_VALIDATED` (48), `MAX_FILES` (300 im Diff-Modus)
- `PLAN_MIN_FILES` (40 Code-Dateien bis zum automatischen Prüfplan), `MAX_PLAN_AREAS` (12), `MAX_AREA_FILES` (80 Code-Dateien je Bereich)
- `MERGE_LINES_SAME_CATEGORY` (5), `MERGE_LINES_OTHER_CATEGORY` (2), `MAX_ALSO_REPORTED` (20)
- `MAX_RANGES_PER_FILE` (20 Zeilenbereiche je Datei im Prompt), `DIFF_NEAR_LINES` (3)
- `SECRET_PATTERNS`: welche Geheimnis-Formate im Ergebnis maskiert werden
- `SECURITY_SEVERITY`: die Werte für `security-severity` im SARIF
- `LOCK_TEST_HOST`, `LOCK_MARKER`: Adresse und Marker für den Selbsttest der Netzwerk-Sperre (beide müssen zu `hooks/netzsperre.mjs` passen, ein Test prüft das)
- `VERSION`: muss zu `.claude-plugin/plugin.json` passen (ein Test prüft das)

In `hooks/netzsperre.mjs`: `FETCH_ALLOWED` und `SEARCH_ALLOWED`.

## Entwicklung

```
npm test
claude plugin validate . --strict
```

Die Tests führen `workflows/audit-workflow.js` mit nachgebauten Agents aus (keine echten Agents, keine Kosten) und prüfen Parallelität, Agent-Typen, Abbruch ohne Schreibsperre, Selbsttest der Netzwerk-Sperre (mit dem echten Hook), Abschalten des CVE-Abgleichs, Zusammenführen, Abstimmung über Kennungen und Schwere weiterer Meldungen, Obergrenzen, offene Funde bei ausgefallenen Gegenprüfern, Fehlergründe, Diff-Modus mit Zeilenangaben und gelöschten Dateien, Auswahl und Überspringen der Schwerpunkte, Prüfplan (wann er kommt, Reihenfolge, unsichere Pfade, zu große Bereiche), Vorschläge für den nächsten Lauf, SARIF, Sprache, Maskierung und Eingaben, die nicht genau der erwarteten Form entsprechen (`args` als JSON-String, absolute Pfade, anders geschriebene Kennungen). Dazu kommen die Netzwerk-Sperre (der Hook wird wie von Claude Code mit JSON auf stdin gestartet) und die Eval-Fälle. Sie laufen in GitHub Actions unter Linux, Windows und macOS.

## Lizenz

MIT, siehe [LICENSE](LICENSE).

## English

The full English documentation is in [README.en.md](README.en.md).
