# ADR-0005 — Élargissement du périmètre : contacts Outlook et fichiers OneDrive en lecture seule

**Date** : 2026-12-12
**Statut** : Proposé (à accepter à l'intégration par la session principale du projet)
**Décideur** : Jimmy Blanquet (décision transmise par ixtria-strategy, message bus `msg-20261212T132801-from-ixtria-strategy-contacts-onedrive-lecture`)
**Reviewers** : relecture d'intégration à venir (D-013)

## Contexte

Le fork exposait Mail + Calendar uniquement (CLAUDE.md, principe 1 ; PLAN.md §8 : contacts, files et drive supprimés). Jimmy compare avec le connecteur Microsoft 365 de claude.ai, qui lui donne aussi fichiers et personnes, et a décidé le 2026-12-12 (session Ixtria-strategy, verbatim) :

> *« il me faudrais plus de fonctionnalités comme celle du connecteur anthropic »*
> *« 2 comme ta reco »* — la recommandation était : « OneDrive et contacts d'abord, en lecture seule ».

La décision lève la limite pour les contacts Outlook et OneDrive **en lecture seule, et pour rien d'autre** : ni Teams, ni Excel, ni SharePoint, ni écriture.

## Décision

### D1 — Sept outils GET, repris de l'amont

Définitions reprises de `softeria/ms-365-mcp-server@0b1a2fe` (base du fork), ajoutées à `src/endpoints.json` :

| Outil | Requête Graph | Droit |
|---|---|---|
| `list-outlook-contacts` | `GET /me/contacts` (lister, chercher via `$filter`/`$search`) | `Contacts.Read` |
| `get-outlook-contact` | `GET /me/contacts/{contact-id}` | `Contacts.Read` |
| `list-drives` | `GET /me/drives` | `Files.Read` |
| `get-drive-root-item` | `GET /drives/{drive-id}/root` | `Files.Read` |
| `list-folder-files` | `GET /drives/{drive-id}/items/{driveItem-id}/children` | `Files.Read` |
| `get-drive-item` | `GET /drives/{drive-id}/items/{driveItem-id}` (métadonnées) | `Files.Read` |
| `search-onedrive-files` | `GET /drives/{drive-id}/search(q='{q}')` | `Files.Read` |

Aucun endpoint d'écriture n'est ajouté, même désactivé. Droits Microsoft nouveaux : **`Contacts.Read`** et **`Files.Read`**, rien d'autre (vérifié par `test/contacts-onedrive-readonly.test.ts`).

### D2 — Pas de lecture du contenu des fichiers dans cet ADR

`GET /drives/{id}/items/{id}/content` répond `302 Found` vers une URL préauthentifiée hors de `graph.microsoft.com` (doc Microsoft `driveitem-get-content` : *« Returns a 302 Found response redirecting to a preauthenticated download URL for the file »*, exemple `*.files.1drv.com`). Le `fetch` natif suit la redirection **sans repasser par la garde egress** (mesuré le 2026-12-12 : un wrapper de `globalThis.fetch` voit un appel, le serveur en reçoit deux, sur deux hôtes). Ajouter cet outil contournerait donc le principe non négociable n°3 sans que la garde le voie. L'outil amont `download-onedrive-file-content` (`returnDownloadUrl: true`) ne lit pas le contenu non plus : il renvoie l'URL préauthentifiée.

La lecture du contenu attend un arbitrage séparé (voir « Alternatives »).

### D3 — Durcissements du fork appliqués aux nouveaux outils

- **Anti-injection** : les réponses contacts et OneDrive sont enveloppées dans `<untrusted_content>` (`returnsUntrustedContent` : `/mail|message|contact|drive|file/i`). Notes de contact et noms de fichiers partagés sont écrits par des tiers.
- **Politique d'écriture** : `isToolAllowedByPolicy` refuse tout non-GET dont le nom contient `contact|drive|file`, avant les branches mail et agenda. Sans cela, `create-onedrive-folder` passait la branche mail (`/folder/`) sous `--enable-send`.
- **Recherche** : `search-onedrive-files` n'hérite pas du `skipEncoding: ["q"]` amont ; `q` reste encodé, un `/` ou un `?` ne peut pas sortir du segment de chemin.
- **Presets** : `--preset contacts` et `--preset files` ; `--preset mail,calendar` ne demande pas les nouveaux droits.
- **`--login`** : sondes de vérification sur `Contacts.Read` (`/me/contacts?$top=1`) et `Files.Read` (`/me/drive`) quand aucun droit mail/agenda n'est demandé.

## Conséquences

### Positives

- Contacts et fichiers OneDrive accessibles à l'agent, en lecture, avec les mêmes garde-fous que le mail.

### Négatives

- **Nouveau consentement Microsoft, sur demande seulement** (amendé à l'intégration, contradictoire du 2026-12-12, P0) : sans `--preset` ni `--enabled-tools`, le serveur ne sert que mail et calendrier et ne demande aucun droit nouveau. Demander `Contacts.Read` et `Files.Read` par défaut aurait fait échouer l'acquisition silencieuse de jeton de toute installation existante, mail compris. Pour les activer : `--preset mail,calendar,contacts,files` (ou `all`), puis `--login` pour consentir.
- Le principe 1 de `CLAUDE.md` (« Mail + Calendar uniquement ») et `config/peers.json` d'agent-hub (`non-outlook-m365-surfaces`) ne sont plus exacts ; ils sont hors du périmètre de cette branche.

### Risques résiduels

- **R1 — URL préauthentifiée dans les métadonnées.** `get-drive-item` et `list-folder-files` peuvent renvoyer `@microsoft.graph.downloadUrl`, utilisable sans jeton pendant quelques minutes. Elle entre dans le contexte du LLM. Mitigation possible : `$select` sans ce champ, ou filtrage serveur (non fait ici).
- **R2 — Garde egress aveugle aux redirections (préexistant).** Toute réponse 3xx de Graph est suivie sans contrôle de l'hôte cible. Aucun outil actuel n'en déclenche à notre connaissance ; la lecture de contenu en déclencherait. Mitigation : `redirect: 'manual'` + validation de `Location` dans la garde.
- **R3 — Mode HTTP/OAuth (claude.ai).** `CLAUDE_AI_ALLOWED_SCOPES` (`src/oauth/registered-clients.ts`) ne contient pas `Contacts.Read` ni `Files.Read` (ni `MailboxSettings.*`). En mode HTTP, ces outils n'obtiendront pas de jeton adéquat tant que la politique de confiance OAuth (ADR-0002) n'est pas révisée.

## Alternatives envisagées et rejetées

### Op-A — Lire le contenu en élargissant l'allowlist egress

Ajouter les hôtes de stockage OneDrive (`*.files.1drv.com`, `*.sharepoint.com`…) et valider les redirections. Rejetée ici : modifie un principe non négociable et une garde, demande des jokers de sous-domaine que la garde refuse par conception. Arbitrage de Jimmy requis.

### Op-B — Reprendre `download-onedrive-file-content` tel quel (URL de téléchargement)

Rejetée : le nom promet le contenu et livre une URL porteuse de droit ; l'agent ne peut généralement pas la suivre, et l'URL fuit dans le contexte.

### Op-C — `People.Read` (`/me/people`)

Rejetée : droit non demandé, et l'amont le classe `workScopes` (comptes pro seulement).

## Plan d'application

Branche de délégation bus `worktree-bus-747cca82` : `src/endpoints.json`, `src/graph-tools.ts`, `src/security/write-policy.ts`, `src/tool-categories.ts`, `src/cli.ts`, `src/auth.ts`, `test/contacts-onedrive-readonly.test.ts`, `PLAN.md`, `README.md`. Commande de test : `npm run generate && npm test`.

## Threat Model Impact

- **TM courant** : `docs/threat-model/2026-08-02-oauth-proxy-niveau-b.md`
- **Statut** : **`TM: to-update`** — nouvelles données exposées (carnet d'adresses, arborescence et métadonnées OneDrive) et nouveaux droits Graph. Ticket de mise à jour : `TODO:TICKET` (à ouvrir par la session principale à l'intégration ; la délégation bus n'écrit pas sur GitHub).

## Références

- Doc Microsoft : https://learn.microsoft.com/en-us/graph/api/driveitem-get-content?view=graph-rest-1.0
- PLAN.md §8 (endpoints supprimés à la création du fork)
- ADR-0002 (politique de confiance OAuth)
