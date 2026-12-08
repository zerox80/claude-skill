# Änderungen

## 0.7.1

### Weniger doppelte Funde

- Melden viele Prüfer dieselbe Lücke, auch außerhalb ihres Schwerpunkts, passten bisher nur 5 weitere Meldungen zum Hauptfund. Jede weitere wurde ein eigener Fund und bekam eigene Gegenprüfer. Auf einem kleinen Repo mit 5 Lücken waren das 15 bestätigte Funde und 12 statt 6 Gegenprüfer. `MAX_ALSO_REPORTED` steht jetzt auf 20, damit eine Lücke ein Fund bleibt, auch wenn alle 15 Prüfer sie melden. Was darüber hinausgeht, wird weiter ein eigener Fund und verschwindet nicht.

### Start des Workflows

- Lehnt das Workflow-Tool den `scriptPath` ab, etwa weil der Skill-Ordner nicht im Arbeitsverzeichnis liegt, liest Claude `workflow.js` und übergibt den Inhalt unverändert als `script`. Dafür stand im Skill bisher nichts, der Check kam dann gar nicht erst in Gang. `logic-audit` hat dieselbe Regel schon.

### Tests

- Der Test für übergelaufene Meldungen läuft mit dem neuen Limit, dazu ein Test, in dem alle 15 Prüfer dieselbe Lücke melden.

## 0.7.0

### Prüfplan für größere Repos

- Bei einem ganzen Repo ab 40 Code-Dateien, das sich in mindestens 2 Bereiche teilen lässt, hört der Check nach der Erkundung auf und schlägt einen Prüfplan vor: Bereiche nach Risiko geordnet, jeweils mit Grund, wichtigsten Schwerpunkten, ungefährer Dateizahl und fertigem Befehl. Das kostet 1 bis 2 Agents statt 17 oder mehr.
- Claude fragt, welche Bereiche geprüft werden: alle nacheinander, einzelne oder das ganze Repo auf einmal. Jeder Bereich bekommt seinen Bericht sofort, danach geht es ohne Rückfrage mit dem nächsten weiter.
- Nach dem letzten Bereich kommt ein Gesamtbericht: Funde je Bereich als Tabelle, alle bestätigten Funde mit P0 zuerst, nicht gewählte Bereiche mit Befehl. Auf Wunsch als `security-audit-bericht.md`.
- `--plan` fordert den Plan auch bei kleinen Repos an, `--ganz` (oder `--full`) prüft ohne Plan in einem Lauf. Mit Pfad, `--diff`, `--nur` oder `--alle` gibt es keinen automatischen Plan.
- Mit `--sarif` bekommt in einer Reihe jeder Bereich eine eigene Datei (`security-audit-services-payments.sarif`).

### Vorschläge, was als Nächstes kommt

- Neues Feld `nextSteps` im Ergebnis, jeweils mit Grund und fertigem Befehl: Ordner außerhalb des Scopes, auf die die Prüfer beim Verfolgen von Datenflüssen gestoßen sind (`followUps`, nur bei Läufen mit Pfad oder Diff; was mehrere Prüfer nennen, zuerst), ausgefallene Schwerpunkte und Funde, die wegen der Obergrenze ungeprüft blieben.
- Der Bericht endet mit "Als Nächstes": nächster Bereich aus dem Plan, dann diese Vorschläge. Claude fragt, ob es weitergehen soll.
- Neues Feld `summary` (bestätigte Funde mit Ort, Zahlen, Agents, Netzwerk-Sperre) als Grundlage für den Gesamtbericht.

### Sicherheit

- Pfade aus der Erkundung und aus `followUps` stammen aus fremdem Code und landen in Befehlen. Der Workflow lässt nur einfache relative Pfade durch: kein `..`, nichts Absolutes, nichts, was mit `-` beginnt, nur Buchstaben, Ziffern, Leerzeichen und `. _ - / @ +`. Pfade mit Leerzeichen werden in Anführungszeichen gesetzt, ein Basis-Ref nur übernommen, wenn er wie ein git-Ref aussieht.

### Tests und Evals

- Tests für Auslöser, Reihenfolge, Obergrenze und unsichere Pfade des Plans, für `nextSteps` und `summary`.
- Neuer Eval-Fall `plan-modus`: Monorepo mit gut 50 Code-Dateien; erwartet einen Plan statt eines vollen Checks, mit dem Zahlungsdienst ganz oben.

## 0.6.0

### Netzwerk-Sperre wird bei jedem Lauf geprüft

- Neben der Erkundung ruft ein Advisory-Agent `https://sperrtest.invalid/` auf. Nur wenn die Sperr-Begründung des Hooks mit dem Marker `[sa-netzsperre]` bei ihm ankommt, darf überhaupt ein Agent Advisories nachschlagen. Bisher hing die Sperre still davon ab, dass Node läuft und Claude Code `agent_type` im erwarteten Format mitgibt.
- Der Marker steht in keinem Prompt. Die Domain `.invalid` löst nie auf, der Test schickt also auch dann nichts nach außen, wenn der Hook nicht greift.
- Neue Felder im Ergebnis: `stats.networkLock` (`bestätigt`, `nicht bestätigt`, `nicht geprüft`, `nicht nötig`) und für `stats.advisoryLookup` der Wert `Sperre nicht bestätigt`. Der Bericht nennt das Ergebnis im Kopf.
- Ohne Shell schaltet Claude den CVE-Abgleich nicht mehr pauschal ab, der Selbsttest entscheidet. Schlägt `node --version` fehl, bleibt er wie bisher aus.
- Mit `allowUnrestricted` bekommt kein Agent mehr eine Netzwerk-Erlaubnis im Prompt. Der Hook sperrt nur die Plugin-Agents, für den Standard-Agent gab es also keine Sperre.

### Schwere weiterer Meldungen kommt aus den Stimmen

- Bestätigte weitere Meldungen an derselben Stelle (`alsoConfirmed`) behielten bisher die Schwere, die der Melder angegeben hatte. Jetzt geben die Prüfer in `separateIssues` je Eintrag `id` und `severity` an; P0 gibt es wie beim Hauptfund nur mit 2 P0-Stimmen. `reportedSeverity` und `votes` stehen dabei, im SARIF auch `votes`.
- Die ältere Form (nur Kennungen als Strings) wird weiter gelesen und zählt höchstens als P1.

### Kosten und Messbarkeit

- `stats.agentsStarted`: wie viele Agents ein Lauf gestartet hat; der Bericht nennt die Zahl.
- README: Abschnitt Kosten mit der Zahl der Agents je Lauf und Tipps, wie es günstiger wird.
- `npm run eval:tabelle -- <ergebnis.json>`: macht aus dem Ergebnis von `claude plugin eval` eine Tabelle mit Trefferquote je Fall, Kosten, Dauer und Claude-Code-Version.
- Eval `voller-check`: neuer Grader `netzsperre-bestaetigt`, der im echten Lauf prüft, dass die Sperre greift. Dafür gibt der Fall WebFetch und WebSearch frei.

### Doku

- Vollständige englische README (`README.en.md`).

## 0.5.0 und älter

Siehe die Git-Historie.
