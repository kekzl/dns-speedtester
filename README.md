# dns-speedtester

Misst, welcher DNS-Resolver vom aktuellen Standort aus der schnellste ist.
Pure stdlib-Python, DNS-Pakete werden selbst gebaut. Laeuft im Container mit
`network_mode: host`, damit kein Docker-NAT in die Messung geht.

## Benutzung

```bash
./run.sh                       # 10 Runden, alle Resolver
./run.sh -n 20                 # mehr Runden = stabilerer Median
./run.sh --only cloudflare,quad9,resolv
./run.sh --add "Fritzbox=192.168.178.1"
./run.sh --json > ergebnis.json
```

| Flag | Wirkung |
|---|---|
| `-n, --rounds` | Messrunden pro Resolver, default 10 |
| `-t, --timeout` | Timeout je Query in s, default 1.5 |
| `--only` | Kommaliste, matcht auf Name oder IP |
| `--add name=IP` | zusaetzlicher Resolver, mehrfach erlaubt |
| `--no-local` | `/etc/resolv.conf` nicht mitmessen |
| `--json` | Rohwerte statt Tabelle |

## Messmethode

| Spalte | Bedeutung |
|---|---|
| `cached` | Median RTT auf `google.com`, bei jedem Resolver im Cache. Reine Netzlaufzeit zum Resolver. |
| `uncach` | Median RTT auf `<zufall>.<domain>`. Erzwingt Rekursion zum Autoritativen, misst die Resolver-Leistung. |
| `min` / `p95` | bestes und 95.-Perzentil der cached-Werte |
| `loss` | Anteil Timeouts an allen Queries |
| `DNSSEC` | `ja` = `dnssec-failed.org` liefert SERVFAIL, der Resolver validiert |
| `Ads` | `block` = `doubleclick.net` liefert NXDOMAIN oder 0.0.0.0 |

- Erste Runde ist Warmup und zaehlt nicht.
- Serverreihenfolge wird je Runde neu gemischt, damit kein Resolver systematisch
  von einem Netz-Ausreisser profitiert oder leidet.
- Sortiert wird nach `uncach`. Der lokale Router gewinnt fast immer bei `cached`
  (2-4 ms), ist bei `uncach` aber meist langsamer, weil er selbst weiterfragt.

## Auswahl

`cached` zaehlt fuer Domains, die schon im Cache liegen, `uncach` fuer alles Neue.
100 % loss heisst in der Regel: der Provider oder Router blockt UDP/53 dorthin,
nicht dass der Dienst tot ist.
