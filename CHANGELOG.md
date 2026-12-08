# Änderungen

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
