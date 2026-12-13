Objet : outlook-mcp-hardened/worktree-bus-71292138@507108d

# Contradictoire : ChatGPT comme client OAuth admis (2026-12-12)

Relecteur : Opus 5.5, contexte vierge, lecture seule. Diff lu : `git diff main...worktree-bus-71292138`
(5 fichiers, +454/-7). Tests lancés dans le worktree :
`npx vitest run src/oauth test/e2e/chatgpt-client.test.ts test/e2e/oauth-routes.test.ts` donne 9 fichiers et 174 tests, tous verts.
J'ai aussi sondé le parseur et le validateur avec un script `tsx` (scratchpad, hors dépôt). Les sorties sont citées plus bas.

## Verdict sur la direction : GO_WITH_CHANGES

La direction tient. ChatGPT est désactivé par défaut. On l'admet par URI exactes que fournit l'opérateur, avec un contrôle de forme qui fait échouer le démarrage
(`src/index.ts:109-114` → `process.exit(1)`). Il n'y a pas de CIMD, donc pas d'egress vers chatgpt.com, et `iss` RFC 9207 n'est pas annoncé.
Le lot de scopes reste le même et `writePolicy` le restreint encore. Je n'ai trouvé aucun chemin qui ouvre l'allowlist à un hôte tiers, ni de contournement de PKCE
qui viendrait de ce changement. Une correction s'impose avant fusion (P1-1). Le reste est en P2.

## Défauts

### P1-1 [DANS] L'URI stable `connector_platform_oauth_redirect` est acceptée alors que la branche la dit inutilisable. Elle élargit l'admission à tous les connecteurs ChatGPT

[CORRIGÉ: 6e7858d — URI stable refusée au démarrage, test `refuses the stable callback`]

- Preuve : `src/oauth/registered-clients.ts:104` et `:123` l'acceptent. Le test `src/oauth/__tests__/chatgpt-client.test.ts:34-37` fige ce comportement.
  Sonde : `parseChatGptRedirectUris('https://chatgpt.com/connector_platform_oauth_redirect')` →
  `["https://chatgpt.com/connector_platform_oauth_redirect"]`.
- Contradiction interne : `registered-clients.ts:84-87` et `docs/CHATGPT.md:26-29` affirment que ChatGPT ne s'en sert
  que si le serveur d'autorisation renvoie `iss` (RFC 9207), ce qu'un proxy vers AAD ne peut pas faire. L'URI n'a donc aucun usage légitime ici.
- Ce qu'elle ouvre :
  1. Le callback par connecteur restreint l'admission au connecteur de l'opérateur. L'URI stable est partagée par
     tous les connecteurs de tous les comptes ChatGPT. Si un opérateur l'ajoute, par prudence ou parce que la doc la cite comme valide
     (cas « URI en trop » du modèle), n'importe quel utilisateur ChatGPT peut créer son propre connecteur vers ce serveur et passer
     `/register` puis `/authorize`. La phrase de la doc « ChatGPT n'est admis que si l'opérateur a déclaré ses URI exactes » devient fausse en pratique.
  2. C'est précisément la configuration que ChatGPT réserve aux serveurs conformes à RFC 9207 (défense contre le mix-up).
     Un tiers qui fait installer à la victime un connecteur ChatGPT malveillant annonçant `iss` peut renvoyer le navigateur de la victime vers notre
     `/authorize` avec `redirect_uri=<stable>`, le `state` et le `code_challenge` que ChatGPT lui a remis. Notre serveur accepte, puis Microsoft
     renvoie le code à l'URI stable. Le PKCE à deux jambes ne protège pas : l'attaquant rejoue le `code_verifier` reçu de ChatGPT sur notre `/token`
     (`src/oauth/http-app.ts:396-412`), et le serveur libère le `serverCodeVerifier`. Seul un contrôle strict de `iss` côté ChatGPT bloque la chaîne.
     Je ne l'ai pas observé. Certitude **basse** sur l'exploitabilité réelle, **haute** sur l'élargissement inutile.
- Correctif minimal : retirer `CHATGPT_STABLE_REDIRECT_URI` des formes acceptées, faire échouer le démarrage sur cette valeur,
  passer le test l.34-37 en `toThrow` et corriger `docs/CHATGPT.md` (§ « Ce qu'Infra doit fournir », phrase « ou l'URI stable ci-dessus »).

### P2-1 [DANS] L'identité du client tient au seul `redirect_uri`. Avec deux clients, l'union n'est plus restreinte par client (antérieur au changement, activé par lui)

[ASSUMÉ: antérieur au changement, aucun vol de code trouvé ; suivi #49]

- Preuve : `/register` ne stocke rien et renvoie `mcp-client-<ms>` (`src/oauth/http-routes.ts:92`). `/authorize` ignore le
  `client_id` reçu et le remplace par `secrets.clientId` (`http-routes.ts:479`). La validation porte sur l'union
  (`http-app.ts:268`, `http-routes.ts:342-345`). Le commentaire `registered-clients.ts:154-155` dit « Caller is responsible
  for any per-client narrowing », or aucun appelant ne restreint (`grep allRegisteredRedirectUris` : `http-app.ts:268`, `oauth-provider.ts:256`).
- Effet : une inscription « Claude » peut faire `/authorize` vers le callback ChatGPT, et l'inverse. Le code ne part que vers des callbacks
  admis, donc je n'ai pas trouvé de vol de code. En revanche « client enregistré » veut dire « URI enregistrée », pas « client lié ».
  À dire dans `docs/CHATGPT.md`, ou à corriger dans un ticket séparé.

### P2-2 [DANS] Un `redirect_uri` non canonique est validé après normalisation, puis transmis brut à AAD (antérieur, étendu à ChatGPT)

[ASSUMÉ: antérieur au changement ; suivi #49]

- Preuve : `http-routes.ts:415-419` copie `url.searchParams.get('redirect_uri')` tel quel. Sonde sur l'allowlist
  `https://chatgpt.com/connector/oauth/abc` : `https://CHATGPT.com/...`, `https://chatgpt.com:443/...`,
  `https://chatgpt.com/connector/oauth/zzz/../abc`, `https://chatgpt.com\connector\oauth\abc` et `https://ｃhatgpt.com/...`
  (c pleine chasse) sont tous `valid true`.
- La destination effective reste chatgpt.com (même parseur WHATWG), et AAD refait une comparaison exacte. Ce n'est donc pas exploitable seul.
  Transmettre la forme normalisée supprime l'écart de parseur entre nous et AAD.

### P2-3 [DANS, accident d'opérateur] Le numéro d'entrée dans l'erreur de démarrage est faux

[CORRIGÉ: 6e7858d — numéro d'entrée = index dans la variable]

- Preuve : `registered-clients.ts:126` utilise `uris.size + 1`, qui ne compte ni les doublons ni les entrées vides. Sonde :
  `"a,a,,https://evil.example/x"` → « entry #2 » alors que la mauvaise valeur est la 4ᵉ. Correctif : compter l'index de `split`.

### P2-4 [HORS : il faut modifier `process.env` après le démarrage] Deux sources de vérité, l'allowlist figée au démarrage et les scopes relus à chaque requête

[ASSUMÉ: hors modèle — modifier process.env après le démarrage]

- Preuve : `http-app.ts:268` calcule l'allowlist une fois. En revanche `computeEffectiveScope` appelle `allRegisteredScopes()`
  (donc `process.env`) à chaque `/authorize` (`http-routes.ts:162,164`), et le `getClient` du SDK relit l'env à chaque appel
  (`oauth-provider.ts:254-257`). Il n'y a pas d'écart aujourd'hui, puisque les scopes ChatGPT sont ceux de Claude. Le registre devrait
  toutefois être construit une fois et injecté, pour éviter qu'un futur client aux scopes différents diverge.

### P2-5 [HORS : l'admission dépend d'une variable posée par l'opérateur] Changement de gouvernance non tracé en ADR

[ASSUMÉ: ADR à écrire, suivi #49]

- Preuve : `registered-clients.ts:4-6` (« New entries require a PR + cross-review (ADR-0001) ») et ADR-0003 décrivent un registre
  statique. La branche introduit une admission configurable à l'exécution, bornée par une forme, sans amender ADR-0003 et sans
  nouvel ADR (`git diff --stat` : aucun fichier `docs/adr/`). Il faut une ligne d'ADR qui dise « ChatGPT : forme figée en code,
  identifiant fourni par l'opérateur ».

### P2-6 [DANS, accident d'opérateur] La doc n'indique pas que l'inscription Azure par défaut est partagée

[ASSUMÉ: doc à compléter, suivi #49]

- Preuve : `src/secrets.ts:35` prend l'app Ixtria par défaut (`getDefaultClientId`). `docs/CHATGPT.md` demande d'« ajouter la même URI
  aux URI de redirection de l'inscription Azure ». Un opérateur tiers du dépôt OSS ne peut pas modifier l'app Ixtria. Pour lui, ChatGPT
  suppose sa propre inscription Azure (`MS365_MCP_CLIENT_ID`). À écrire. La plateforme Azure (Web, SPA ou public client) reste « non vérifiée »
  dans la doc. Un mauvais choix bloque l'échange de code côté serveur (sans conséquence de sécurité).

## Vérifié sans défaut

| Point | Preuve |
|---|---|
| Hôte étranger, sous-domaine, sosie, http, port non standard, userinfo, query, fragment, `%2E`, `*`, >128 caractères | rejetés, `chatgpt-client.test.ts:46-72` |
| Guillemets (`--env-file` Docker), séparateur `;` ou retour à la ligne, `www.` | font échouer le démarrage (sonde) |
| `:443`, hôte en majuscules, `..` résolu, `\` | normalisés vers l'URI canonique : pas d'élargissement (sonde) |
| Défaut sans variable : chemin Claude.ai inchangé, ChatGPT refusé | `chatgpt-client.test.ts:92-97`, e2e l.57-63, `oauth-routes.test.ts` vert |
| Pas de CIMD ni de `iss` annoncés, `resource` non transmis à AAD | e2e l.81-82, 118-119 |
| Écriture : mêmes scopes que Claude, restreints par `writePolicy` | `registered-clients.ts:146`, `http-app.ts:338-341` |
| Démarrage : une exception dans `createHardenedOAuthApp` → exit 1 | `src/index.ts:109-114` |

## Tri attendu

| # | Gravité | Bloque la fusion |
|---|---|---|
| P1-1 | P1 | oui : retirer l'URI stable |
| P2-1 à P2-6 | P2 | non : doc, ADR, ticket |
