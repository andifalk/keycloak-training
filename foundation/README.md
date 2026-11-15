# Keycloak Foundation Training

Ressources for the Keycloak foundation trainings

## Umgebung

* Sales Portal: http://localhost:3000
* Service Portal: http://localhost:3001
* Keycloak Admin Console: http://localhost:8080
  * Administrator: admin
  * Administratorpasswort: admin
* Grafana: http://localhost:4000
* Pdadmin: http://localhost:5050
  * User: admin@example.com
  * Passwort: admin


## Test-Mails mit MailHog

MailHog fängt die von Keycloak versendeten Mails ab. Nach `docker compose up -d`
ist die [MailHog-Weboberfläche](http://localhost:8025) erreichbar. Dort lassen sich
Mails für alle Empfänger lesen und herunterladen. Über die
[HTTP-API](http://localhost:8025/api/v2/messages) lassen sie sich auch abrufen.
Die Nachrichten werden im Arbeitsspeicher gehalten und gehen beim Neustart von
MailHog verloren. Das Image läuft für Kompatibilität mit ARM-Rechnern explizit
als `linux/amd64` (gegebenenfalls per Emulation).

Der Realm-Import für `foundation-training` enthält folgende Einstellungen unter
**Realm settings → Email**:

| Feld | Wert |
| --- | --- |
| From | `keycloak@example.org` |
| From display name | `Foundation Training` |
| Host | `mailhog` |
| Port | `1025` |
| Authentication | Aus |
| SSL / StartTLS | Aus |

Innerhalb von Compose verwendet Keycloak `mailhog:1025`; vom Host aus ist der
SMTP-Server unter `localhost:1025` erreichbar.

**Bereits vorhandener Realm:** `--import-realm` überspringt bestehende Realms.
Die neuen Mail-Einstellungen daher einmalig in der Admin-Konsole im Realm
`foundation-training` unter **Realm settings → Email** wie oben eintragen und
speichern. Ein Neustart allein aktualisiert diese Einstellungen nicht.

Zum Testen:

1. MailHog mit `docker compose up -d mailhog` starten.
2. In der [Account-Konsole](http://localhost:8080/realms/foundation-training/account/)
   beim Login **Forgot password?** wählen und beispielsweise `alex.meyer` angeben.
3. In der MailHog-Weboberfläche die Mail an `alex.meyer@acme.local` öffnen und
   den Link zum Zurücksetzen des Passworts verwenden.

Alternativ unter **Realm settings → Email** die Funktion **Test connection**
verwenden. Hierfür benötigt der angemeldete Keycloak-Admin eine E-Mail-Adresse
in seinem Benutzerprofil im `master`-Realm.

Siehe auch die [MailHog-Dokumentation](https://github.com/mailhog/MailHog#readme)
und die [Keycloak-Mail-Einstellungen](https://www.keycloak.org/docs/latest/server_admin/#_email).


## Samba Active Directory Domain Controller

Dieses Modul stellt einen containerisierten **Samba Active Directory Domain Controller (AD DC)** für die lokale Keycloak-Trainingsumgebung bereit. 

### Funktionen

- Samba 4 als AD-kompatibler Domain Controller mit LDAP, LDAPS und Kerberos
- Automatische Bereitstellung der Testdomäne beim ersten Start
- Testbenutzer und Gruppen für IAM-Übungen
- AD-Passwortrichtlinie und initiale Passwortänderung (`pwdLastSet=0`)
- Deaktiviertes Testkonto für Lifecycle-Szenarien
- Persistente AD-Daten in Docker-Volumes
- Integration mit Keycloak 26.8.2 und dem MSAD User Account Mapper


### Verzeichnisstruktur

```text
keycloak-training/
├── docker-compose.yml
├── ...
└── samba-ad/
    ├── config.json
    └── seed.sh
```

### Active-Directory-Konfiguration

Verwendetes Container-Image: `quay.io/samba.org/samba-ad-server:v0.9`.

| Einstellung | Wert |
|---|---|
| AD-Realm | `CORP.TEST` |
| NetBIOS-Domäne | `CORP` |
| Domain Controller | `dc1` |
| Administrator | `Administrator` |
| Demo-Administratorpasswort | `TrainingAdmin2026!` |
| LDAP | TCP 389, intern |
| LDAPS | TCP 636, intern |

Die Domänenkonfiguration ist in `samba-ad/config.json` vorgesehen. Die Provisionierung erfolgt über die Konfigurationsmechanismen des Samba-Container-Projekts (`sambacc`). Die genaue Unterstützung der verwendeten JSON-Felder durch `v0.9` muss beim ersten Start überprüft werden.

#### Initialisierung

Beim ersten Start soll die Domäne provisioniert und mit den Testgruppen und Testbenutzern gefüllt werden. Der separate Service `samba-seed` soll anschließend:

1. Die Domänen-Passwortrichtlinie konfigurieren.
2. Für `alice` die Änderung des Initialpassworts erzwingen.
3. Das Konto `eve` deaktivieren.
4. Die erfolgreiche Initialisierung in einer Markerdatei festhalten.

Die Markerdatei verhindert, dass ein Neustart Alices zwischenzeitlich geändertes Passwort wieder auf das Initialpasswort zurücksetzt.

### Testbenutzer

| Benutzer | Initialpasswort | Übungszweck |
|---|---|---|
| `alice` | `Welcome2026!Alice` | Erzwungene initiale Passwortänderung |
| `bob` | `Welcome2026!Bob` | Gruppen- und Rollenzuordnung |
| `charlie` | `Welcome2026!Charlie` | Mehrere Gruppenmitgliedschaften |
| `diana` | `Welcome2026!Diana` | Reguläre Anmeldung |
| `eve` | `Welcome2026!Eve` | Deaktiviertes Benutzerkonto |

Für Alice soll das AD-Attribut `pwdLastSet` auf `0` gesetzt werden. Das signalisiert, dass bei der nächsten Anmeldung eine Passwortänderung erforderlich ist.

#### Testgruppen

| Gruppe | Mitglieder |
|---|---|
| `Travel-Users` | alice, bob, charlie, diana |
| `Travel-Managers` | bob |
| `Finance-Users` | charlie, diana |
| `IAM-Admins` | eve |

Die Gruppen eignen sich für LDAP-Gruppenföderation, Keycloak-Rollenmapping und Autorisierungsübungen.

### Passwortrichtlinie

| Einstellung | Wert |
|---|---|
| Komplexitätsprüfung | Aktiviert |
| Mindestlänge | 12 Zeichen |
| Passworthistorie | 5 Passwörter |
| Mindestalter | 0 Tage |
| Maximales Alter | 90 Tage |

Die Prüfung erfolgt durch Samba AD. Ob und wie Keycloak einen abgelehnten Passwortwechsel im Browser meldet, muss im Zusammenspiel der konkreten Versionen getestet werden.


### Active Directory überprüfen

#### Domäneninformationen

```bash
docker compose exec samba-ad samba-tool domain level show
```

#### Benutzer und Gruppen

```bash
docker compose exec samba-ad samba-tool user list
docker compose exec samba-ad samba-tool group list
docker compose exec samba-ad samba-tool group listmembers Travel-Users
```

#### Alice und ihren Passwortstatus prüfen

```bash
docker compose exec samba-ad samba-tool user show alice
```

Erwartetes Attribut: `pwdLastSet: 0`.

#### Passwortrichtlinie prüfen

```bash
docker compose exec samba-ad samba-tool domain passwordsettings show
```

### Keycloak: LDAP-Benutzerföderation

Im Keycloak-Administrationsbereich unter **User Federation → Add LDAP providers** einen LDAP-Provider anlegen.

| Einstellung | Wert |
|---|---|
| Vendor | `Active Directory` |
| Connection URL | `ldaps://samba-ad:636` |
| Users DN | `CN=Users,DC=corp,DC=test` |
| Bind DN | `CN=Administrator,CN=Users,DC=corp,DC=test` |
| Bind Credentials | `TrainingAdmin2026!` |
| Username LDAP Attribute | `sAMAccountName` |
| RDN LDAP Attribute | `cn` |
| UUID LDAP Attribute | `objectGUID` |
| Edit Mode | `WRITABLE` |
| Import Users | `ON` |
| Enable LDAP Password Policy | Zunächst `OFF` |
| LDAPv3 Password Modify Extended Operation | Zunächst `OFF` |
| MSAD User Account Mapper | Aktivieren bzw. Vorhandensein prüfen |

**LDAPS-Voraussetzung:** Das Zertifikat des Samba-Servers muss zum verwendeten Hostnamen passen und Keycloak muss der ausstellenden Zertifizierungsstelle vertrauen. Die TLS-Konfiguration ist ein eigener, noch ausstehender Integrationsschritt. Ein erfolgreicher LDAP-Verbindungstest allein beweist noch nicht, dass Passwortänderungen funktionieren.

#### Initiale Passwortänderung: Alice

Der angestrebte Ablauf lautet:

1. Alice wird mit einem temporären Passwort und `pwdLastSet=0` angelegt.
2. Alice versucht, sich über Keycloak anzumelden.
3. Keycloak erkennt den AD-Passwortstatus und fordert zur Änderung auf.
4. Alice gibt ein neues Passwort ein.
5. Keycloak schreibt die Änderung über die AD-kompatible LDAP-Schnittstelle zurück.
6. Samba prüft die Passwortrichtlinie und speichert das neue Passwort.
7. Alice kann sich mit dem neuen Passwort erneut anmelden.

**Noch nicht bestätigt:** Bei `pwdLastSet=0` kann der AD-Server bereits die ursprüngliche LDAP-Authentifizierung ablehnen. Der komplette Ablauf hängt deshalb von der konkreten Fehlerbehandlung in Keycloak und Samba ab. Der MSAD User Account Mapper und die Schreiboperation müssen zusammen getestet werden.

### Trainingsübungen

| Übung | Ziel |
|---|---|
| LDAP-Föderation | AD-Benutzer nach Keycloak importieren |
| MSAD Mapper | AD-spezifische Attribute verarbeiten |
| Initialpasswort | `pwdLastSet=0` und Passwortwechsel prüfen |
| Passwort-Policy | Schwache oder unzulässige Passwörter ablehnen |
| Passwort-Synchronisierung | Änderungen aus Keycloak in Samba prüfen |
| Account Lifecycle | Deaktiviertes AD-Konto testen |
| Gruppenföderation | AD-Gruppen nach Keycloak übernehmen |
| Rollenmapping | Gruppen Keycloak-Rollen zuordnen |

### Persistenz und Zurücksetzen

Die Samba-Daten werden in den Volumes `samba_config` und `samba_data` gespeichert. Ein normaler Neustart erhält die Domäne:

```bash
docker compose down
docker compose up -d
```

Für eine vollständige Neu-Provisionierung müssen **nur die Samba-spezifischen Volumes** gezielt entfernt werden. Zuvor den Stack stoppen und die tatsächlichen Volume-Namen mit `docker volume ls` ermitteln.

**Achtung:** `docker compose down -v` löscht auch die PostgreSQL- und Grafana-Volumes der Trainingsumgebung und sollte nicht zum gezielten AD-Reset verwendet werden.

### Sicherheitshinweise

- Ausschließlich für lokale Schulung und Entwicklung verwenden.
- Die Beispielpasswörter sind öffentlich dokumentierte Test-Zugangsdaten.
- Der Samba-Container wird in der vorgeschlagenen Konfiguration privilegiert betrieben; nur in einer vertrauenswürdigen lokalen Docker-Umgebung verwenden.
- Keine AD-Ports auf dem Host oder im Internet veröffentlichen.
- Für Passwortänderungen LDAPS mit korrekter Zertifikatsprüfung verwenden.
- Keine produktiven Konten oder vertraulichen Kundendaten übernehmen.
- Vor dem Workshop Provisionierung, Persistenz und alle Passwortszenarien Ende-zu-Ende prüfen.

### Weiterführende Dokumentation

- [Samba Container Project](https://github.com/samba-in-kubernetes/samba-container)
- [Samba-Dokumentation](https://www.samba.org/samba/docs/)
- [Keycloak Server Administration Guide](https://www.keycloak.org/docs/latest/server_admin/)
- [Keycloak LDAP User Federation](https://www.keycloak.org/docs/latest/server_admin/#_ldap)

### Anmeldung testen

In einem privaten Browserfenster die
[Account-Konsole des Trainings-Realms](http://localhost:8080/realms/foundation-training/account/)
öffnen (bei anderem Realm-Namen die URL anpassen). 
Mit `bob` / `Welcome2026!Bob` anmelden.

Weitere Informationen: [Keycloak Server Administration Guide – LDAP](https://www.keycloak.org/docs/latest/server_admin/index.html#_ldap).
