# Scudo Digitale – dati pubblici

Dati pubblici usati dall'app Android **Scudo Digitale** (protezione anti-truffa).

- `official_phones.json`: numeri ufficiali di assistenza e blocco carte di banche ed enti italiani, presi dai
  loro siti. L'app lo scarica una volta al giorno per riconoscere le truffe telefoniche ("finto operatore"):
  per ogni ente c'è anche `official_display_number`, il numero ufficiale
  suggerito alla persona, e `phone_support: false` per chi non ha assistenza telefonica. Il controllo avviene sul telefono e l'app non invia mai il testo dei messaggi né i numeri ricevuti.
- `scam_rules.json`: regole anti-truffa testuali (nuove campagne via SMS, email e chat). Ogni regola scatta solo
  se il messaggio contiene una parola di ogni gruppo `required_any`, nessuna di `exclude_if` e abbastanza segnali di
  `optional_boost` (`link`, `phone`, `urgency`, `payment`, `data_request`). Le regole si scrivono a mano; prima di
  pubblicarle: `python scripts/collect_alerts.py --check`. L'app scarta le regole malformate o troppo generiche e,
  se il file non è valido, usa l'ultima copia valida e poi quella inclusa nell'app.
- `malicious_domains.txt`: domini malevoli citati in forma "disinnescata" (`esempio[.]com`) negli avvisi pubblici di
  Polizia di Stato, CERT-AgID, FTC e NCSC, tenuti 180 giorni. La VPN dell'app lo scarica ogni giorno.
- `new_scams_digest.md`: ultimi avvisi su truffe testuali, da valutare per nuove regole.
- `scripts/collect_alerts.py` e `.github/workflows/daily-alerts.yml`: raccolta automatica ogni giorno (solo feed RSS
  pubblici; se una fonte non risponde si va avanti con le altre e i file restano validi).
- `privacy-policy.html`: informativa sulla privacy dell'app (pubblicata con GitHub Pages).
- `legal-disclaimer.html`: note legali e limitazione di responsabilità (le stesse mostrate nell'app).

Il file viene validato dall'app: se lo schema non è quello atteso si continua a usare l'ultima copia valida.
