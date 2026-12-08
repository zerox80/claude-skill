---
name: audit
description: Sicherheitscheck eines Repos auf P0/P1-Lücken. Erkundet das Repo, lässt 15 Security-Agents (höchstens 5 gleichzeitig) suchen und je 4 Funde von 3 Agents gegenprüfen. Nur auf ausdrücklichen Aufruf.
argument-hint: "[pfad im repo]"
disable-model-invocation: true
---

# Security-Audit (nur P0/P1)

Der Nutzer hat diesen Check ausdrücklich gestartet. Er läuft als Workflow in drei Phasen:

1. **Erkunden**: 1 Agent kartiert Stack, Einstiegspunkte und Vertrauensgrenzen.
2. **Prüfen**: 15 Agents, je ein Schwerpunkt (Injection, Auth, Secrets, SSRF, ...). Höchstens 5 laufen gleichzeitig; sobald einer fertig ist, startet der nächste.
3. **Validieren**: Die Funde werden in Gruppen zu 4 aufgeteilt (nach Datei sortiert). Jede Gruppe prüfen 3 Agents aus drei Sichten (Erreichbarkeit, Schutzmaßnahmen, Auswirkung). Bestätigt ist ein Fund nur mit mindestens 2 von 3 Stimmen. Höchstens 48 Funde werden gegengeprüft, der Rest kommt als "ungeprüft" zurück.

Die Zahl der Agents hängt von den Funden ab: 16 für Erkunden und Prüfen, dazu 3 je angefangene 4 Funde (bei 10 Funden also 16 + 9 = 25).

Alle Agents laufen als Plugin-Agent `security-audit:auditor`, der keine Dateien ändern und keine Shell-Befehle ausführen kann. Lässt sich dieser Agent-Typ nicht nutzen, läuft der Check mit dem Standard-Agent weiter (`stats.readOnlyEnforced` ist dann `false`).

Die Schwerpunkte, Prompts und Regeln stehen in `workflow.js` in diesem Ordner. Ändere sie nicht für einen einzelnen Lauf.

## Ablauf

### 1. Vorbereitung (selbst, kurz)

- Prüfe, dass das Arbeitsverzeichnis ein Projekt ist: `git rev-parse --show-toplevel` und ein Blick auf die oberste Ebene. Ist es leer oder kein Projekt, sag das und hör auf.
- Scope: `$ARGUMENTS`, falls angegeben, sonst `.`. Prüfe, dass der Pfad existiert. Wenn nicht, sag es und hör auf.
- Sag dem Nutzer in einem Satz, welches Repo und welcher Scope geprüft werden, dass jetzt 16 Agents suchen und danach je nach Zahl der Funde weitere gegenprüfen.

### 2. Workflow starten

Rufe das Workflow-Tool auf mit:

- `scriptPath`: der absolute Pfad zu `workflow.js` in diesem Skill-Ordner (das "Base directory" oben in dieser Skill-Ausgabe, plus `/workflow.js`)
- `args`: `{ "scope": "<scope>" }` als JSON-Objekt, nicht als String

Schicke das Skript nicht inline und ändere es nicht. Der Workflow läuft im Hintergrund; warte auf die Benachrichtigung und frage den Status nicht ab.

### 3. Ergebnis darstellen

Der Workflow liefert `repo`, `stats`, `confirmed`, `rejected`, `unvalidated`, `gaps` und `coverage`. Antworte auf Deutsch, in dieser Reihenfolge:

1. **Kopf**: Repo (ein Satz), Stack, Scope, und die Zahlen: gemeldet → nach Zusammenführen → bestätigt / verworfen / ungeprüft.
2. **Bestätigte Funde**, P0 zuerst. Pro Fund:
   - Überschrift `[P0] Titel` bzw. `[P1] Titel`
   - Ort als Link `[datei:zeile](datei:zeile)`
   - Angriffsweg in 2 bis 3 Sätzen
   - Fix in 1 bis 2 Sätzen
   - Stimmen, z. B. `3/3`; ist `missingVotes` größer 0, dazusagen, dass so viele Prüfer ausgefallen sind. Weicht die Schwere von der Meldung ab, kurz sagen warum
   - Ist `alsoReported` nicht leer: eine Zeile "Auch gemeldet als" mit den Kategorien
3. **Verworfene Funde**: kurze Liste mit Titel, Ort und dem Hauptgrund.
4. **Ungeprüfte Funde** (`unvalidated`): kurze Liste mit Titel, Schwere und Ort, mit dem Hinweis, dass sie wegen der Obergrenze nicht gegengeprüft wurden. Gibt es keine, weglassen.
5. **Lücken**: Schwerpunkte, deren Agent ausgefallen ist (`gaps`). Ist `stats.readOnlyEnforced` `false`, hier auch sagen, dass die Agents ohne technische Schreibsperre liefen. Gibt es nichts davon, weglassen.

Regeln:

- Gibt es keine bestätigten Funde, sag klar "Keine bestätigten P0/P1-Funde" und dass das keine Garantie für Sicherheit ist.
- Geheimnisse nie im Klartext ausgeben, auch nicht aus `evidence`.
- Nichts im Repo ändern. Fixes nur, wenn der Nutzer danach fragt.
- Den Bericht nur als Datei speichern, wenn der Nutzer das möchte.

## Falls das Workflow-Tool nicht verfügbar ist

Führe dieselben drei Phasen mit dem Agent-Tool aus und übernimm dafür Schwerpunkte, Rubrik und Prompts aus `workflow.js`. Nutze als `subagent_type` `security-audit:auditor`, falls verfügbar.

1. 1 Agent für die Erkundung.
2. Die 15 Prüfer in drei Wellen zu je 5 Agents, jede Welle in einer Nachricht. Nie mehr als 5 gleichzeitig.
3. Funde selbst zusammenführen (gleiche Datei und gleiche Kategorie höchstens 5 Zeilen auseinander, andere Kategorie höchstens 2 Zeilen), Konfidenz unter 7 verwerfen, Kennungen F1, F2, ... vergeben.
4. Funde nach Datei sortieren und in Gruppen zu 4 aufteilen. Jede Gruppe bekommt die 3 Prüfer; höchstens 5 Agents gleichzeitig. Bestätigt ist ein Fund mit mindestens 2 von 3 Stimmen.

Sag dem Nutzer, dass der Check in diesem Fall ohne Workflow-Tool lief.
