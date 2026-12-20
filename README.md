# HIT Threat Intelligence – Blockliste

Eine Liste von IP-Adressen, die bei Angriffen auf Websites beobachtet wurden.
Stündlich erneuert, maschinenlesbar, mit nachvollziehbarem Verlauf.

Die Daten stammen aus **eigener Beobachtung**: aus einem Netz von Websites, die
mit der Sicherheits-Suite von Heinsen-IT betrieben werden und auffälligen Verkehr
zurückmelden. Diese Liste ist keine Kopie einer fremden Liste.

---

## Hintergrund

Heinsen-IT betreibt für seine Kunden eine Sicherheits-Suite für WordPress:
Update-Server, Regel-Server, Kundenportal. Auf jeder angeschlossenen Website läuft
ein Wächter, der ungewöhnlichen Verkehr erkennt – fehlgeschlagene Anmeldeversuche
in Serie, Abtasten nach bekannten Lücken, Ausnutzungsversuche, Spam, Bot-Verkehr.

Was dort auffällt, wird an diese Plattform gemeldet: die Adresse, was beobachtet
wurde, wie oft, und wie der Melder es selbst einschätzt. Aus vielen solchen
Meldungen entsteht ein Bild, das eine einzelne Website nie hätte: Eine Adresse,
die auf einem Dutzend unabhängiger Standorte innerhalb einer Stunde dasselbe
versucht, ist etwas anderes als ein einzelner verirrter Zugriff.

Die Idee dahinter ist einfach: Wer angegriffen wird, soll nicht allein dastehen.
Was auf einer Website auffällt, schützt die nächste.

---

## Die Dateien

| Datei | Inhalt |
|---|---|
| `blocklist.txt` | Die Liste selbst – eine Adresse je Zeile, Kopfzeilen mit `#` |
| `changes/JJJJ/MM/*.md` | Je Lauf eine Datei: was dazukam, was wegfiel |

Die Kopfzeilen von `blocklist.txt` sagen, womit man es zu tun hat:

```
# Author:           Heinsen-IT Threat Intelligence
# Generated:        2026-12-20 16:52:25 CET
# Minimum Threat:   75%
# Maximum Threat:   99%
# Total IPs:        10509
# Critical IPs:     3791
# High IPs:         8983
```

Die Änderungsdateien sind nach Jahr und Monat sortiert, weil stündlich
24 Dateien am Tag entstehen. Jede bleibt für sich stehen und wird nie wieder
angefasst – der Verlauf ist damit lückenlos nachlesbar.

---

## Woher die Daten kommen

**Eigene Beobachtung ist die Grundlage.** Jede Adresse in dieser Liste ist auf
einem der angeschlossenen Systeme tatsächlich aufgefallen. Zu jeder gibt es
Ereignisse mit Zeitpunkt, Art und Zahl der Sichtungen.

Gemeldet wird mit Angabe der Art: `brute_force`, `scan`, `exploit`, `spam`,
`bot`, `dos`. Dazu die Zahl der Sichtungen – wie oft dieselbe Adresse in diesem
Zeitraum auffiel – und wie viele **voneinander unabhängige** Melder sie gesehen
haben. Letzteres wiegt schwer: Eine Adresse, die von acht Standorten gemeldet
wird, ist belastbarer als eine, die einmal irgendwo auftauchte.

**AbuseIPDB dient der Bestätigung, nicht der Beschaffung.** Zu Adressen, die
bereits im eigenen Bestand sind, wird abgeglichen, wie andere sie einschätzen,
und es werden Herkunftsdaten ergänzt – Land, Anbieter, Art der Nutzung. Was die
dortige Sperrliste sonst noch enthält, wandert nicht hierher. Umgekehrt werden
bestätigte Fälle dorthin zurückgemeldet; was man von der Allgemeinheit an
Erkenntnis bekommt, soll sie auch zurückbekommen.

**Jede Adresse wird vor der Veröffentlichung geprüft.** Was gemeldet wird, landet
zunächst in einer Warteschlange und erscheint erst öffentlich, wenn es freigegeben
wurde. Deshalb steht hier auch nur ein Teil des Bestands: Von rund 21.800 bekannten
Adressen sind etwa 10.500 veröffentlicht.

---

## Was das Threat-Level bedeutet

Ein Wert von 1 bis 99, aus den vorliegenden Ereignissen gerechnet – nicht einfach
das, was ein Melder behauptet. Es fließen ein:

* die **Art** der Ereignisse – ein `scan` wiegt weniger als ein `exploit`,
* die **Zahl der Sichtungen** – 500-mal gesehen ist etwas anderes als einmal,
* die **Zahl unabhängiger Melder**,
* wie **frisch** die letzte Sichtung ist – Altes verliert an Gewicht,
* der Missbrauchswert von AbuseIPDB, soweit vorhanden.

Veröffentlicht wird erst ab einer Untergrenze, die in den Kopfzeilen steht
(derzeit 75 %). Der Betreiber kann das Level einer einzelnen Adresse
überschreiben, wenn die Rechnung der Lage nicht gerecht wird.

---

## Benutzung

```bash
curl -fsSL https://raw.githubusercontent.com/heinsen-it/blocklist/main/blocklist.txt \
  -o blocklist.txt
```

Die Datei beginnt mit Kommentarzeilen. Werkzeuge, die damit nichts anfangen
können, bekommen die nackten Adressen so:

```bash
grep -v '^#' blocklist.txt | grep -v '^$' > nur-adressen.txt
```

Mit **ipset** und iptables:

```bash
ipset create hit-blocklist hash:ip -exist
grep -v '^#' blocklist.txt | grep -v '^$' | \
  while read -r ip; do ipset add hit-blocklist "$ip" -exist; done
iptables -I INPUT -m set --match-set hit-blocklist src -j DROP
```

Mit **nftables**:

```bash
nft add set inet filter hit_blocklist '{ type ipv4_addr; flags interval; }'
nft add element inet filter hit_blocklist \
  "{ $(grep -v '^#' blocklist.txt | grep -v '^$' | paste -sd, -) }"
```

Es sind **einzelne Adressen**, keine Netzbereiche – kein CIDR-Suffix, eine je Zeile,
IPv4 und IPv6 gemischt.

---

## Was nicht drinsteht

* Private und reservierte Bereiche (10.x, 192.168.x, 127.0.0.1, `fe80::…`) werden
  gar nicht erst aufgenommen.
* Adressen auf der Ausnahmeliste – etwa Adressbereiche großer Anbieter, bekannter
  Suchmaschinen-Bots und Prüfdienste – erscheinen nie, auch wenn sie gemeldet werden.
* Adressen, die auf Freigabe warten oder abgelehnt wurden.
* Alles unterhalb der Untergrenze aus den Kopfzeilen.

---

## Aktualisierung

Stündlich, auch wenn sich nichts geändert hat – so zeigt der Verlauf lückenlos,
dass der Lauf durchgelaufen ist. Die Commit-Nachricht sagt in einer Zeile, worum
es ging:

```
Blockliste +11 / -3 (10.507 Adressen)
Blockliste unverändert: 10.507 Adressen
```

Adressen fallen wieder heraus, wenn ihr Level unter die Untergrenze sinkt, sie
zurückgezogen werden oder nichts mehr nachkommt.

---

## Eine Adresse streichen lassen

Fehler sind möglich – eine geteilte Adresse, ein gekaperter Server, der längst
bereinigt ist, ein Fehlalarm. Dafür gibt es ein Formular:

**<https://blocklist.heinsen-it.de/removal>**

Anzugeben sind die Adresse, eine erreichbare E-Mail-Adresse und eine kurze
Begründung. Jeder Antrag wird von Hand angesehen und beantwortet.
Bitte **keine Issues** dafür anlegen – im Formular bleibt der Vorgang nachvollziehbar
und die Antwort erreicht Sie direkt.

---

## Mehr dazu

| | |
|---|---|
| Liste im Browser, mit Suche | <https://blocklist.heinsen-it.de/> |
| Eine einzelne Adresse nachschlagen | `https://blocklist.heinsen-it.de/ip/<adresse>` |
| Schnittstelle (JSON) | <https://blocklist.heinsen-it.de/api> |
| CSV-Ausgabe | <https://blocklist.heinsen-it.de/export?format=csv> |

---

## Keine Gewähr

Die Liste wird nach bestem Wissen gepflegt, aber ohne Gewähr auf Richtigkeit oder
Vollständigkeit. IP-Adressen wechseln den Besitzer, werden geteilt, hinter NAT
gebündelt oder dynamisch vergeben – wer sperrt, sperrt womöglich auch Unbeteiligte.

**Bitte vor dem Einsatz in Sperrregeln selbst prüfen**, besonders vor dem Blockieren
in produktiven Umgebungen. Eine Haftung für Schäden aus der Verwendung dieser Daten
wird nicht übernommen.

---

## Lizenz

Siehe [LICENSE.md](LICENSE.md).