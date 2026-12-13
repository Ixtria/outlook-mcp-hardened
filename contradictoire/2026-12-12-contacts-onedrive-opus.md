Objet : outlook-mcp-hardened/worktree-bus-747cca82@54c9818

# Contradictoire Opus : contacts et OneDrive en lecture seule (ADR-0005)

Relecteur : Opus (vierge, lecture seule). Date : 2026-12-12. Je n'ai pas lu l'autre verdict présent dans `contradictoire/`.
Worktree : `.claude/worktrees/bus-747cca82`, HEAD `54c9818d5d67`.

## Verdict sur la direction : GO_WITH_CHANGES

La direction tient : sept GET, deux droits en lecture, `/content` exclu, refus d'écriture placé avant les branches mail et agenda, réponses enveloppées. Deux défauts du modèle sont à corriger avant la fusion. Ils ont la même cause : les nouvelles surfaces sont **actives par défaut**.
1. Une installation existante perd **tous** ses outils, mail compris, jusqu'à un nouveau login interactif (P0).
2. Une fois le login refait, l'URL de téléchargement préauthentifiée de n'importe quel fichier entre dans le contexte du LLM. Avec `--enable-send`, un mail hostile peut faire sortir le contenu complet d'un fichier OneDrive (P1).

Correctif minimal commun : contacts et fichiers activés seulement à la demande (`--preset …,contacts,files` ou un flag dédié). L'ensemble de droits par défaut reste alors celui d'avant. En plus, filtrer `@microsoft.graph.downloadUrl` côté serveur.

## Mesures faites dans ce tour

| Mesure | Résultat |
|---|---|
| `npx vitest run test/contacts-onedrive-readonly.test.ts` | 22/22 verts |
| `npx vitest run` (suite complète) | 565 verts, 1 rouge : `src/oauth/__tests__/property-based.test.ts`, timeout à 5523 ms sous charge. Vert relancé seul (24/24). Sans lien avec la branche, qui ne touche pas `src/oauth`. |
| `buildScopesFromEndpoints` sur main et sur la branche (script tsx, 3 politiques) | voir P0 |
| Encodage des paramètres de chemin, reproduit à l'identique (`graph-tools.ts:221-223`) + normalisation `new URL` | voir P2-1 et P2-2 |
| Tableau alias → enveloppe / refus d'écriture, pour les 62 endpoints | aucun outil existant ne change de traitement : aucun nom mail ou agenda ne contient `contact`, `drive` ou `file`. Les 7 nouveaux sont enveloppés. |
| `src/generated/client.ts` | 62 alias, 7 nouveaux, aucun `/content` |

## Défauts

### P0-1 [DANS (c)] : après la mise à jour, une installation sans preset perd tous ses outils, mail compris, jusqu'à un login interactif
[CORRIGÉ: 85cf4fb — contacts/OneDrive opt-in, défaut = mail + calendrier]

Preuve :
- Droits demandés pour la configuration du cron (`--enable-send`, sans preset), mesurés :
  - main : `Calendars.Read,Mail.ReadWrite,Mail.Send,MailboxSettings.Read,MailboxSettings.ReadWrite`
  - branche : les mêmes `+ Contacts.Read,Files.Read`
  - L'écart est le même en lecture seule et avec `--enable-write`.
- Chaque appel d'outil passe par `getTokenForAccount` (`src/graph-tools.ts:145`). Celui-ci appelle `acquireTokenSilent` avec **l'ensemble complet** `this.scopes` (`src/auth.ts:848-852`). Il n'y a pas de jeton par outil.
- MSAL ne sert un jeton du cache que s'il couvre **tous** les droits demandés : `node_modules/@azure/msal-common/dist/request/ScopeSet.mjs` `containsScopeSet` et `cache/CacheManager.mjs:1038`. Le jeton en cache (Mail + Calendrier) ne convient donc pas. MSAL tente alors un échange du refresh token pour des droits jamais consentis. Entra ID répond `AADSTS65001` / `interaction_required`. MSAL lève une erreur, et `src/auth.ts:856-858` la transforme en « Failed to acquire token… Please re-login with: --login ».
- Résultat : `list-mail-messages`, `send-mail`, etc. échouent aussi, pas seulement les nouveaux outils. Le cron de tri s'arrête jusqu'à ce qu'un humain refasse le device code.

Certitude :
- **Haute** sur l'ensemble de droits et le chemin MSAL : mesuré et lu.
- **Moyenne** sur le refus d'Entra ID : comportement documenté du consentement incrémental, non mesuré ici. Exception : si un administrateur du tenant a déjà donné un consentement global à l'application pour `Contacts.Read` et `Files.Read`, l'acquisition silencieuse réussit.

La mitigation de l'ADR (README : « run with `--preset mail,calendar` ») suppose que l'opérateur la lise avant la mise à jour. Le cron ne la lit pas. Le CHANGELOG et la version ne signalent aucun changement cassant.

Correctif proposé : surfaces nouvelles en opt-in. Par exemple, ne pas les inclure dans le jeu par défaut quand `enabledTools` est absent, et les activer par `--preset …,contacts,files`. Test de non-régression : `buildScopesFromEndpoints()` sans argument renvoie exactement l'ensemble de main pour les trois politiques. Variante plus lourde : à l'échec silencieux, demander le jeton avec les seuls droits de l'outil appelé.

### P1-1 [DANS (a), (d)] : `@microsoft.graph.downloadUrl` livre le contenu des fichiers malgré D2, et `--enable-send` le fait sortir
[CORRIGÉ: 0dd7882 — downloadUrl retiré des réponses]

Preuve :
- `formatJsonResponse` ne retire que les clés `@odata.*` (`src/graph-client.ts:271` et `:310`). `@microsoft.graph.downloadUrl` passe intact.
- Graph renvoie cette clé sur `GET /drives/{id}/items/{id}` et dans les listes `children` des fichiers. La doc de la ressource driveItem dit : « Authentication is not required with this URL ». L'ADR le reconnaît en R1 sans mitiger.
- Scénario dans le modèle :
  1. Un mail entrant hostile, lu par le cron (`--enable-send`, sans preset, login refait comme le README le demande), demande de chercher « passeport » ou « IBAN ». `search-onedrive-files` cherche aussi dans le contenu (llmTip).
  2. Il fait appeler `get-drive-item`, puis répondre à l'expéditeur avec `downloadUrl`.
  3. L'attaquant télécharge le fichier complet depuis l'hôte de stockage Microsoft, sans jeton.
- L'enveloppe `<untrusted_content>` est une consigne au LLM, pas une barrière.
- Sans `--enable-send`, un client qui a un accès web (Claude Code : WebFetch ou curl ; claude.ai) peut suivre lui-même l'URL. Le serveur ne lit pas le contenu, mais le contenu atteint le contexte hors de la garde egress. D2 (« pas de lecture du contenu ») n'est donc vrai que pour le processus serveur.

Certitude :
- **Haute** sur l'absence de filtre : code lu.
- **Moyenne** sur la présence de la clé dans chaque réponse (`children` et `search` en particulier) : documentation, non mesuré contre Graph réel.

Correctif proposé :
- Retirer `@microsoft.graph.downloadUrl` et `@content.downloadUrl` à toute profondeur, dans `removeODataProps` ou dans un filtre propre aux outils drive.
- Test : une réponse simulée qui contient la clé en sort sans elle, y compris dans `value[]`.
- L'opt-in du P0 réduit aussi l'exposition : un déploiement `--enable-send` ne gagne plus OneDrive sans le demander.

### P2-1 [DANS] : `q` est encodé mais pas échappé pour OData ; les apostrophes cassent la recherche et ferment le littéral
[CORRIGÉ: 0dd7882 — apostrophes OData doublées]

Preuve (encodage reproduit, `src/graph-tools.ts:221-223`) :
- `encodeURIComponent` ne code pas `'`, `(`, `)`.
- `q = "l'offre"` donne `/drives/d1/search(q='l'offre')` : un littéral OData invalide, probablement une 400 (non mesuré contre Graph).
- `q = "x')"` donne `search(q='x')')`.
- Les recherches francophones (« l'offre », « d'affaires ») échouent.

Pas d'échappement hors du segment : `/` et `?` sont bien codés, et le test de la branche le vérifie. Mais ce test (`x')/../../me/messages?a=b`) passe alors que le littéral est fermé : il prouve moins que ce que dit l'ADR (« `q` reste encodé »).

Correctif : doubler `'` en `''` avant l'encodage pour ce paramètre, et ajouter un test sur `l'offre`.

### P2-2 [DANS (b)] : un identifiant valant `..` supprime des segments du chemin
[CORRIGÉ: 0dd7882 — . et .. refusés comme paramètre de chemin]

Preuve : `encodeURIComponent('..') === '..'`, et le parseur WHATWG utilisé par `fetch` normalise les segments `..`. `%2e%2e` est aussi normalisé, donc encoder `.` n'aide pas.
- `list-folder-files {driveId:'..', driveItemId:'..'}` donne `/v1.0/children`.
- `get-drive-item {driveId:'d1', driveItemId:'..'}` donne `/v1.0/drives/d1/`.

Impact borné :
- méthode toujours GET ;
- même jeton ;
- chaque `..` consomme le segment fixe qui le précède, donc pas de sortie de `/v1.0` ni d'ajout de `/content`.

Le défaut existe déjà sur les outils mail (`/me/messages/{id}`). La branche ajoute trois emplacements. Correctif : refuser `.` et `..` comme valeur de paramètre de chemin.

### P2-3 [DANS (d), à mesurer] : adressage par chemin encodé dans `driveItem-id`
[CORRIGÉ: 4d3b062 — redirect: 'error' ; décodage Graph de %3A%2F non mesuré, suivi #51]

`driveItem-id = "root:/secret.docx:/content"` donne `/drives/d1/items/root%3A%2Fsecret.docx%3A%2Fcontent`. Si Graph décode `%3A%2F` avant le routage, ce qui n'est pas mesuré, la requête atteint `/content`. La réponse est alors une 302 vers `*.files.1drv.com` ou `*.sharepoint.com`, que `fetch` suit sans passer par la garde (R2, préexistant). Le contenu entrerait par le serveur, hors de l'allowlist.

Certitude **basse** sur le décodage par Graph : un seul appel réel tranche.

Mitigation indépendante de la mesure : `redirect: 'error'` dans `performRequest` (`src/graph-client.ts:168`). Une ligne, qui ferme aussi R2 pour tous les outils. Variante : refuser `:` dans les paramètres d'identifiant drive.

### P2-4 [DANS (c)] : en mode HTTP, les outils sont publiés mais échouent avec un message faux
[ASSUMÉ: avec l'opt-in, les outils ne sont pas servis par défaut en HTTP ; message à corriger, suivi #51]

`CLAUDE_AI_ALLOWED_SCOPES` (`src/oauth/registered-clients.ts:31-44`) ne contient pas les nouveaux droits. L'intersection les retire donc, et il n'y a pas de régression du flux OAuth. Mais les 7 outils restent visibles et Graph répond 403. `src/graph-client.ts:75` répond alors « This tool requires organization mode. Please restart with --org-mode flag », ce qui est faux ici. Correctif : ne pas enregistrer contacts et fichiers en mode HTTP tant que R3 est ouvert, ou corriger le message.

### P2-5 [DANS (c), certitude basse] : sonde `--login` sur `/me/drive`
[CORRIGÉ: 2de6096 — sonde sur /me/drives]

Avec `--preset files` seul, la sonde (`src/auth.ts:237`) vise `/me/drive`. Sur un compte pro sans OneDrive provisionné, Graph répond 404. `--login` annonce alors un échec alors que le jeton est valide. Correctif : sonder `/me/drives?$top=1&$select=id`, qui rend une liste vide plutôt qu'une 404.

### P2-6 [DANS, documentaire]
[ASSUMÉ: opt-in = plus de changement cassant ; CHANGELOG, TM et principe 1 suivis dans #51]

- `CHANGELOG.md` et la version ne signalent pas le changement de droits par défaut. Si l'opt-in du P0 est refusé, c'est un changement cassant à annoncer.
- Le principe 1 de `CLAUDE.md` et le ticket `TM: to-update` restent ouverts, comme l'ADR le dit lui-même.

## Noté hors branche (préexistant)

- R2 : la garde egress ne revalide pas les 3xx. Confirmé par lecture : `performRequest` n'impose pas `redirect` (`src/graph-client.ts:168`). La branche ne le rend pas atteignable, sauf si P2-3 est confirmé. Le correctif d'une ligne vaut d'être pris ici.
- Les réponses agenda ne sont pas enveloppées (`returnsUntrustedContent` ne vise pas `calendar|event`). Pourtant, le corps et l'objet d'une invitation sont écrits par un tiers. Hors branche, à ticketer.

## Rien de [HORS] retenu

Aucun défaut ci-dessus ne demande une étape volontaire de l'opérateur. P0 et P1 se produisent avec la configuration actuelle du cron, sans nouveau flag.
