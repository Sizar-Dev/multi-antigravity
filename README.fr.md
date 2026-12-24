# Multi-Antigravity

[English](README.md) · **Français** · [العربية](README.ar.md)

Utilisez plusieurs comptes Google Antigravity isolés côte à côte sous Windows 10/11 sans déconnexions croisées, surveillez la compatibilité au fil des mises à jour d’Antigravity, et sauvegardez, vérifiez, restaurez ou transférez vos conversations en toute sécurité — 100 % hors ligne, sans aucune dépendance Python externe et sans jamais copier vos identifiants.

> **Version :** `v1.0.0` · **Plateforme :** Windows 10 / 11 · **Base vérifiée :** Google Antigravity `v2.43.1` (décembre 2026)  
> **Manuel hors ligne :** Ouvrez [guide.html](guide.html) à tout moment (fonctionne même sans Python).  
> **Licence :** Source disponible, non commerciale ([PolyForm Noncommercial License 1.0.0](LICENSE) — ce n’est pas une licence approuvée par l’OSI).

---

## Fonctionnalités clés

### Multi-profils et isolation des comptes
- **Comptes isolés simultanés :** Ouvrez vos comptes Antigravity personnel, professionnel et client en même temps dans des dossiers distincts.
- **Identifiants immuables et raccourcis résistants au renommage :** Chaque dossier de profil porte un identifiant permanent (`p-<8 hex minuscules>`). Les noms affichés acceptent librement l’arabe, les accents français et les espaces. La création d’un profil génère `AG - <name>.lnk` dans `Desktop\Antigravity Profiles\` (compatible OneDrive, plus raccourcis menu Démarrer facultatifs) avec `--launch-id` : renommer un profil ou son fichier `.lnk` ne casse jamais le lancement.
- **Identité visuelle sobre :** 8 couleurs accessibles, 14 icônes SVG intégrées, étiquette courte et notes facultatives par profil.
- **Création simple ou par lot :** Créez un profil unique ou utilisez **Création par lot** pour préparer **1 à 50** profils d’un coup.
- **Duplication propre et suppression sûre :** **Dupliquer** retire les jetons d’authentification, cookies et caches temporaires par nom de fichier. **Supprimer** bloque tant que le profil est actif, parcourt les dossiers du haut vers le bas, détache chaque jonction NTFS (`mklink /J`) avant d’y entrer afin de protéger vos extensions principales, puis supprime en toute sécurité son raccourci géré ainsi que tout ancien `.lnk` pointant directement vers ce dossier de profil (correspondance exacte : supprimer `profile1` laisse `profile10` intact).
- **Contrôle de compatibilité en direct :** Lit la version installée d’`Antigravity.exe` / `Antigravity IDE.exe` via les métadonnées PE Windows (`GetFileVersionInfoW`) et analyse en lecture seule (avec mise en cache) les marqueurs d’isolation de `resources/bin/language_server.exe` par rapport à la base `v2.43.1`. Avertit avant le lancement si un marqueur manque ou si `antigravity-updater` est actif.
- **Importation et réparation des raccourcis :** Détecte et importe sans destruction un dossier de profils existants (sans créer de raccourcis par défaut pour éviter les doublons ; option activable), et met à jour les chemins via **Réparer les raccourcis** après le déplacement d’un dossier portable.

### Sauvegardes, vérification, restauration et transfert de chats
- **Sauvegardes (`Antigravity principal`, un `Profil` ou `Tout`) :** Enregistre par défaut dans `<app_dir>\Backups\` juste à côté de l’outil (modifiable dans **Paramètres**), avec des dossiers datés lisibles (`backup-YYYY-MM-DD_HH-MM-SS-<4hex>`) et un journal détaillé `Backups\backup.log` (`START`, étapes, `DEGRADED`, `CANCELLED`, `FAILED` et `OK` avec nombre de fichiers, taille et durée). Utilise l’API de sauvegarde en ligne SQLite (`?mode=ro`, `pages=256`, `PRAGMA quick_check`), un calcul SHA-256 en une seule passe pendant la copie vers un dossier atomique `.partial` (`fsync` sur `manifest.json` + renommage atomique final, `schema_version: 3`), une progression temps réel par octets/fichiers, la vérification de l’espace libre, la rotation (7 sauvegardes saines par défaut) et un badge de rappel ambre facultatif (`7 / 14 / 30 / Désactivé`). Si une base est verrouillée, les fichiers `.db`, `-wal`, `-shm` et `-journal` sont copiés ensemble et marqués `degraded` — jamais de copie incomplète silencieuse.
- **Vérification complète en lecture seule :** Contrôle SHA-256 par blocs de 1 MiB sur chaque fichier, exécute `PRAGMA quick_check` sur chaque `.db`, lance `integrity-check` FTS5 en lecture seule, analyse `agyhub_summaries_proto.pb`, repère tout `-journal` résiduel et vérifie la présence des bases racines.
- **Restauration sécurisée (remplacement) :** Exige la fermeture complète de la cible (aucun contournement forcé). Crée d’abord une copie de secours automatique `pre-restore-safety-*` tout en préservant votre connexion récente, `installation_id` et les fichiers `config.json` / `mcp_config.json` exclus.
- **Transfert sélectif (`Principal ↔ Profil` et `Profil ↔ Profil`) :** Sélecteur paginé (**50** conversations par page) avec recherche et libellés clairs (**Conversation complète**, **Titre seul**, **Déjà présent — ignoré**). Regroupe automatiquement les sous-tâches liées (**Inclure les sous-tâches**, activé par défaut) via `parent_conversation_id`, `conversation_parents` et `battle_id`.
- **Copie par défaut ou déplacement avec double confirmation :** **Copier (Sûr)** conserve les originaux et ignore les doublons. **Déplacer** vérifie l’espace libre des deux côtés, affiche un avertissement clair, demande une double confirmation, crée une sauvegarde de secours sur la **source et la destination**, puis valide en 4 phases atomiques (`.move-quarantine/<tx_id>/`).
- **Annulation sécurisée :** Les tâches longues (sauvegarde, vérification, restauration, transfert) peuvent être annulées proprement entre les éléments avec retour arrière SQLite et nettoyage des dossiers temporaires. L’annulation d’une **sauvegarde** supprime immédiatement son dossier `.partial` (aucun `FAILED-backup-*` résiduel) et écrit `CANCELLED` dans `backup.log`, tandis qu’une vraie erreur conserve `FAILED-backup-*` avec `FAILURE_REASON.txt` (limité à `5`) et écrit `FAILED` sans faire tourner les sauvegardes saines. **Annuler** se verrouille brièvement pendant la phase 3 d’un déplacement (validation finale de la source) afin d’éviter toute suppression partielle.

### Stockage flexible, trois langues et guide hors ligne
- **3 emplacements égaux** (choisis lors de l’accueil initial et modifiables dans **Paramètres** avec les options Déplacer, Copier, Connecter ou Repartir à neuf) :
  - **Près de l'application :** `<app_dir>\data\profiles\`
  - **Dossier du Bureau :** `<Desktop>\Multi-Antigravity-Data\profiles\`
  - **Dossier personnalisé :** N’importe quel dossier local (les racines de disque, `.gemini`, dossiers système et chemins UNC sont bloqués par sécurité)
- **Interface trilingue (`EN` / `FR` / `AR`) :** Parité complète entre **Profils**, **Sauvegardes**, **Inspecteur**, **Paramètres** et **Diagnostic**, avec vraie mise en page de droite à gauche pour l’arabe, chiffres occidentaux (`0-9`) et thèmes Sombre / Clair / Système.
- **Guide hors ligne autonome :** [guide.html](guide.html) fonctionne dans l’application (avec nonce CSP unique par requête) comme en double-clic direct sans Python.

---

## Démarrage rapide

### Prérequis
- **Windows 10 ou Windows 11** (64 bits recommandé)
- **Python 3.10+** réel depuis `python.org` (cochez **Add python.exe to PATH**). Les faux raccourcis de 0 octet du Microsoft Store (`WindowsApps`) sont ignorés automatiquement.
- **Aucun `pip install` :** bibliothèque standard uniquement.
- **Microsoft Edge ou Google Chrome** (déjà présent sous Windows) pour la fenêtre dédiée `--app=` — bascule automatiquement vers un onglet classique (réglable dans **Paramètres**).

### Lancer le centre de contrôle
1. Téléchargez ou clonez ce dépôt dans un dossier que vous contrôlez (hors `.gemini` et hors dossier système protégé).
2. Double-cliquez sur [Run-Multi-Antigravity.bat](Run-Multi-Antigravity.bat).  
   Le lanceur s’exécute strictement avec votre **compte Windows standard** (aucune demande Administrateur), détecte un vrai interpréteur Python 3.10+ et ouvre l’interface dans une fenêtre Edge/Chrome `--app=` isolée.
3. Suivez l’accueil en 3 étapes pour choisir votre **langue**, votre **thème** et votre **emplacement de stockage**.
4. Cliquez sur **Nouveau profil**, choisissez un nom, une couleur et une icône, puis cliquez sur **Lancer** pour connecter un autre compte Google.

### Utilitaire optionnel de réparation des droits
L’usage quotidien, les jonctions NTFS (`mklink /J`), les raccourcis, les sauvegardes et les transferts ne nécessitent **aucun droit Administrateur**. Uniquement si des permissions verrouillées empêchent l’écriture dans `data\`, lancez [Run-As-Admin.bat](Run-As-Admin.bat) (ou via **Paramètres**). Il capture votre SID utilisateur standard avant l’élévation UAC, exécute `ag_cli.py --admin-repair` uniquement sur les droits DACL de `data\`, puis se ferme aussitôt. Il n’exécute **jamais** l’interface, Edge/Chrome ni Antigravity en administrateur.

### Interface en ligne de commande (`ag_cli.py`)
Exécutez `python ag_cli.py --help` pour voir toutes les options disponibles :

```text
python ag_cli.py --list [--folder <storage_root>] [--json]
pythonw ag_cli.py --launch-id <p-xxxxxxxx> [--folder <storage_root>]
python ag_cli.py --doctor [--folder <storage_root>] [--json]
python ag_cli.py --check-compat [--json]
python ag_cli.py --repair-shortcuts [--folder <storage_root>]
python ag_cli.py --admin-repair --app-dir <dir> --target-user-sid <S-1-5-...>
```

Le serveur local ([ag_server.py](ag_server.py)) accepte aussi `--no-browser`, `--window-mode {app,tab}`, `--app-dir`, `--data-dir` et `--port` (toujours lié à `127.0.0.1`).

---

## Isolation, sécurité et confidentialité

- **Aucune lecture ni copie d’identifiants :** Multi-Antigravity ne lit, ne journalise, n’exporte et ne copie jamais vos jetons OAuth, cookies ou secrets du Gestionnaire d’informations d’identification Windows. **Dupliquer** et **Sauvegarder** excluent ces fichiers uniquement par leur nom. **Inspecteur** et le **Contrôle de compatibilité** ne lisent que les métadonnées et noms de cibles. L’inclusion de `config.json` et `mcp_config.json` dans une sauvegarde est **désactivée par défaut**.
- **Isolation par processus et vrai `LOCALAPPDATA` :** Chaque lancement clone `os.environ` uniquement pour le processus enfant d’Antigravity, redirige `USERPROFILE`, `HOME`, `HOMEDRIVE`, `HOMEPATH`, `APPDATA`, `--user-data-dir` et `--extensions-dir`, retire `SSH_AUTH_SOCK`, `DISPLAY` et `XAUTHORITY`, puis applique **Isolation standard (Recommandé)** (`SSH_CONNECTION` + `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1`), **Mode compatibilité A (SSH)** ou **Mode compatibilité B (Fichier)**. Le vrai `LOCALAPPDATA` est conservé afin que la connexion Chrome/Edge affiche vos vrais comptes Google.
- **Serveur local durci (`127.0.0.1` uniquement) :** Écoute sur un port éphémère de `127.0.0.1` avec `SO_EXCLUSIVEADDRUSE` (jamais `0.0.0.0` ni réseau local). L’instance unique repose sur un mutex nommé Windows et un tube nommé restreint au SID utilisateur. Chaque session démarre avec un code à usage unique de 30 secondes (`/#boot=...`), immédiatement effacé de l’URL et échangé via `POST /api/auth/exchange` contre un cookie `HttpOnly; SameSite=Strict` et un jeton CSRF en mémoire uniquement (`X-MA-Token`). Toutes les routes vérifient `Host`, `Origin` et `Sec-Fetch-Site`, appliquent une CSP stricte (nonce par requête sur `/guide.html`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, limite de `4 MiB` et délai de `10s`.
- **Profil navigateur isolé pour l’interface :** En mode fenêtre dédiée, Edge/Chrome utilise `%LOCALAPPDATA%\Multi-Antigravity\ui-profile` sans extensions.
- **Zéro télémétrie :** Aucune analyse, aucun CDN externe, aucune police distante et aucune requête réseau automatique.
- **Mises à jour d’Antigravity :** De futures versions d’Antigravity peuvent modifier les binaires internes ou le comportement d’`AntigravityHubAuthProvider`. Le **Contrôle de compatibilité** vérifie les marqueurs de `language_server.exe` avant le lancement et vous prévient en cas de changement : testez d’abord la connexion sur un profil secondaire après une mise à jour majeure.

---

## Structure du dépôt

```text
Multi-Antigravity/
├── Run-Multi-Antigravity.bat   # Lanceur utilisateur standard (détection Python 3.10+)
├── Run-As-Admin.bat            # Utilitaire optionnel de réparation DACL (data\)
├── ag_platform_win.py          # Adaptateur Windows (Shell, Win32, jonctions, UAC)
├── ag_core.py                  # Registre v2, ID, isolation, raccourcis, compatibilité
├── ag_backup.py                # Sauvegarde, vérification, restauration et transfert
├── ag_server.py                # Serveur local durci 127.0.0.1 HTTP/JSON/SSE
├── ag_cli.py                   # CLI et lanceur de raccourci --launch-id
├── ui/
│   ├── index.html              # Interface principale
│   ├── styles/                 # Jetons Liquid Glass, surfaces et CSS logique RTL/LTR
│   ├── js/                     # api.js, i18n.js, components.js, app.js
│   └── locales/                # en.json, fr.json, ar.json
├── guide.html                  # Guide trilingue autonome hors ligne (fichier unique)
├── README.md                   # Documentation anglaise
├── README.fr.md                # Documentation française
├── README.ar.md                # Documentation arabe
├── LICENSE                     # PolyForm Noncommercial License 1.0.0
└── .gitignore                  # Exclusions des données locales, bases, raccourcis et secrets
```

---

## Réinitialiser le premier lancement et vider le cache

Multi-Antigravity enregistre son **indicateur de premier lancement** et ses données locales uniquement dans les emplacements suivants :

- `data\settings.json` — contient `"onboarding_done"` (`true` / `false`), la langue, le thème, l’emplacement de stockage choisi, le rappel de sauvegarde et les préférences.
- `data\registry.json` *(et `.bak`, `.lock`)* — contient la liste des profils en mode **Près de l’application** *(sinon dans `<Desktop>\Multi-Antigravity-Data\` ou votre dossier personnalisé)*.
- `data\logs\` — journal du gestionnaire (`manager.log`).
- `%LOCALAPPDATA%\Multi-Antigravity\ui-profile\` — cache et préférences de la fenêtre isolée Edge/Chrome `--app=`.
- `%LOCALAPPDATA%\Multi-Antigravity\logs\` — journal de secours du serveur sous `pythonw.exe`.

### Réinitialisation dans l’application (recommandé)

Ouvrez **Paramètres → Réinitialiser et vider le cache** pour choisir l’une des 3 options :

1. **Revoir l’assistant de premier lancement :** remet `"onboarding_done"` à `false` tout en conservant vos réglages, vos profils et le cache de l’interface.
2. **Réinitialiser les réglages et vider le cache de l’interface :** supprime `data\settings.json` et `%LOCALAPPDATA%\Multi-Antigravity\ui-profile\`.
3. **Réinitialisation complète de l’état (journaux inclus) :** vide également `data\logs\` et `%LOCALAPPDATA%\Multi-Antigravity\logs\`.

- **Mode fenêtre dédiée ou onglet :** en mode `--app=`, Multi-Antigravity ferme automatiquement sa fenêtre isolée afin de nettoyer les fichiers de cache verrouillés. En mode **Onglet**, il ne ferme **jamais** votre navigateur Chrome/Edge habituel : il vous demande de fermer l’onglet puis de relancer [Run-Multi-Antigravity.bat](Run-Multi-Antigravity.bat).
- **Éléments jamais touchés :** `profiles\`, `registry.json`, vos sauvegardes, vos raccourcis et vos comptes Antigravity ne sont jamais modifiés ni supprimés.

### Méthode manuelle (fermer d’abord)

Si l’application ne s’ouvre pas, fermez d’abord Multi-Antigravity, puis choisissez le niveau souhaité :

1. **Revoir l’assistant de premier lancement (conserver réglages et profils) :** ouvrez `data\settings.json` et remplacez `"onboarding_done": true` par `"onboarding_done": false`.
2. **Réinitialiser les réglages et vider le cache de l’interface (conserver vos profils) :** supprimez `data\settings.json` et le dossier `%LOCALAPPDATA%\Multi-Antigravity\ui-profile\`. Au prochain lancement, l’assistant s’ouvrira comme la première fois. Conservez `data\registry.json` et votre dossier `profiles\` (ou reconnectez votre dossier existant dans l’assistant / **Paramètres**).
3. **Nettoyer aussi les journaux :** videz `data\logs\` et `%LOCALAPPDATA%\Multi-Antigravity\logs\`. **Attention :** ne supprimez jamais `data\profiles\` (ni votre dossier Bureau/Personnalisé) sauf si vous souhaitez réellement effacer vos profils.

---

## Si vous supprimez puis retéléchargez l’application (récupération)

| Emplacement / fichier | Effet si vous supprimez le dossier de l’application | Comment récupérer |
|---|---|---|
| **Ancien dossier** (`%USERPROFILE%\AntigravityProfiles\`) | Intact | Détecté automatiquement au lancement pour un import sans destruction (raccourcis ignorés par défaut). |
| **Dossier Bureau / Personnalisé** (`<Desktop>\Multi-Antigravity-Data\` ou chemin personnalisé) | Intact | Ouvrez **Paramètres → Changer de dossier** puis choisissez **Connecter un dossier existant** (ou reconnectez-le depuis l’assistant). |
| **Dossier portable `data\` / `Backups\` par défaut** (`<app_dir>\data\`, `<app_dir>\Backups\`) | **Perdu** s’il est supprimé avec le dossier de l’application | Sauvegardez ou copiez `data\` et `Backups\` ailleurs (ou définissez un dossier de sauvegarde externe) avant de supprimer ou remplacer le dossier de l’application. |
| **Suppression de `data\settings.json` uniquement** | Vos profils et `registry.json` ne sont pas supprimés | L’outil revient simplement en mode **Près de l'application** jusqu’à reconnexion de votre dossier Bureau ou Personnalisé. |

---

## Limites connues et périmètre

- **Windows 10 / 11 uniquement pour `v1.0.0` :** Les appels OS sont isolés dans `ag_platform_win.py` afin de faciliter de futurs adaptateurs macOS/Linux, mais `v1.0.0` cible uniquement Windows.
- **Cible fermée obligatoire :** **Sauvegarder**, **Restaurer** et **Transférer** exigent la fermeture complète du profil concerné (ou d’Antigravity principal), sans contournement forcé sur **Restaurer** et **Déplacer**.
- **NTFS requis pour les extensions partagées :** **Partager les extensions** repose sur les jonctions NTFS (`mklink /J`). Sur `exFAT` ou `FAT32`, l’option est désactivée automatiquement au profit d’**Extensions séparées**.
- **Évolution de l’authentification bureau :** `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` cible le chemin CLI/`language_server` ; le composant bureau `AntigravityHubAuthProvider` peut évoluer lors de futures mises à jour. Consultez **Diagnostic** après chaque mise à jour importante.
- **Réécriture d’URI inter-machines :** Les transferts sur le même PC ne réécrivent jamais les chemins de projet. La réécriture de `config/projects/*.json` et `workspace_uris` ne s’active que lorsque les répertoires source et cible diffèrent explicitement (restauration/CLI sur un autre poste).
- **Licence non commerciale :** Tout usage commercial nécessite une autorisation distincte de l’auteur.

---

## Licence et attribution

Multi-Antigravity est un logiciel **source disponible et non commercial**, distribué sous la **[PolyForm Noncommercial License 1.0.0](LICENSE)** (il ne s’agit **pas** d’une licence approuvée par l’OSI). L’usage personnel, la recherche, les projets amateurs, l’éducation, les associations et les organisations à but non lucratif sont autorisés selon ses termes.

```text
Required Notice: Copyright (c) 2026 Sizar-Dev (https://github.com/Sizar-Dev)
```

Texte officiel de la licence : <https://polyformproject.org/licenses/noncommercial/1.0.0>
