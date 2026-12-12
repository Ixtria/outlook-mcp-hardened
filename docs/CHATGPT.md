# Utiliser outlook-mcp-hardened depuis ChatGPT

> Rédigé le 2026-12-12. Sources OpenAI lues le même jour :
> [Auth](https://developers.openai.com/plugins/build/auth),
> [Add custom MCP server](https://developers.openai.com/api/docs/guides/developer-mode),
> [MCP](https://developers.openai.com/api/docs/mcp).
> Le déploiement lui-même suit [`HANDOFF_INFRA.md`](HANDOFF_INFRA.md) ; ce document ne
> décrit que ce que ChatGPT ajoute.

## Comment ChatGPT se connecte, et ce que le serveur admet

| Étape ChatGPT | Ce que fait le serveur |
|---|---|
| Lit `/.well-known/oauth-protected-resource` puis `/.well-known/oauth-authorization-server` | Sert les deux (issuer fixe = `OUTLOOK_MCP_PUBLIC_URL`, PKCE `S256`, `registration_endpoint`) |
| S'enregistre : CIMD s'il est annoncé, sinon DCR (`POST /register`) | **Pas de CIMD** (il faudrait aller lire `chatgpt.com`, ce que l'allowlist réseau interdit). DCR accepté **seulement** si l'URI de redirection fait partie des URI déclarées par l'opérateur |
| `GET /authorize` (PKCE S256, `resource=…`) | Vérifie l'URI de redirection (correspondance exacte), redirige vers Microsoft (`login.microsoftonline.com`). `resource` n'est pas transmis à Microsoft |
| Microsoft renvoie le code **directement** à ChatGPT | — |
| `POST /token` (code + `code_verifier`) | Échange le code chez Microsoft, rend le jeton Microsoft (proxy, ADR-0003) |
| `POST /mcp` avec `Authorization: Bearer …` | Jeton vérifié auprès de Graph `/me` à chaque requête |

La règle « clients enregistrés seulement » (ADR-0003) reste vraie : ChatGPT n'est admis que si
l'opérateur a déclaré ses URI exactes. Sans déclaration, ChatGPT est refusé comme n'importe quel
autre client.

**URI de redirection de ChatGPT.** Elle est propre à chaque connecteur :
`https://chatgpt.com/connector/oauth/<callback_id>`. L'URI stable
`https://chatgpt.com/connector_platform_oauth_redirect` n'est utilisée que si le serveur
d'autorisation renvoie un paramètre `iss` conforme à la RFC 9207, ce qu'un proxy vers Microsoft
ne peut pas faire (Microsoft répond au callback, pas nous). Elle est commune à tous les
connecteurs ChatGPT : le serveur la **refuse** au démarrage. Il faut donc **créer le connecteur
d'abord**, puis déclarer son URI.

## Ce qu'Infra doit fournir

| Élément | Valeur attendue |
|---|---|
| Nom de domaine | un sous-domaine dédié (ex. `outlook-mcp.<domaine>`), enregistrement DNS vers le reverse proxy |
| TLS | certificat public valide (Let's Encrypt via nginx/certbot ou Caddy, cf. `HANDOFF_INFRA.md` §2). ChatGPT exige HTTPS |
| Exposition | joignable depuis Internet (les serveurs d'OpenAI appellent `/.well-known/*`, `/register`, `/authorize`, `/token`, `/mcp`) |
| Port | le processus écoute sur `127.0.0.1:3000` ; seul le reverse proxy publie `443` |
| Transport | Streamable HTTP sur `/mcp` (pas de SSE). Le proxy ne doit pas bufferiser les réponses de `/mcp` |
| Unité systemd | `deploy/outlook-mcp.service` (`ExecStart=… --http 127.0.0.1:3000`, `EnvironmentFile=/etc/outlook-mcp.env`) |
| Flags | aucun `--no-dynamic-registration` : la DCR est active par défaut en `--http` et ChatGPT en a besoin |

Variables d'environnement (noms seulement, **aucune valeur ici** — les valeurs secrètes viennent
d'Infisical) :

| Variable | Rôle | Secret |
|---|---|---|
| `OUTLOOK_MCP_PUBLIC_URL` | origine publique `https://…`, sert d'issuer | non |
| `OUTLOOK_MCP_TRUSTED_PROXIES` | IP du reverse proxy | non |
| `OUTLOOK_MCP_CHATGPT_REDIRECT_URIS` | **nouveau** — URI(s) de redirection du connecteur ChatGPT, séparées par des virgules | non |
| `MS365_MCP_CLIENT_ID` | inscription Azure utilisée (défaut : l'app Ixtria) | non |
| `MS365_MCP_TENANT_ID` | tenant Microsoft | non |
| `MS365_MCP_CLIENT_SECRET` | seulement si l'inscription Azure est un client confidentiel | **oui** |
| `OUTLOOK_MCP_ENABLE_SEND`, `OUTLOOK_MCP_ENABLE_WRITE` | écriture mail / calendrier (désactivées par défaut) | non |

`OUTLOOK_MCP_CHATGPT_REDIRECT_URIS` n'accepte que des callbacks ChatGPT exacts
(`https://chatgpt.com/connector/oauth/<id>` uniquement ; l'URI stable ci-dessus est refusée) : toute autre valeur
**empêche le démarrage** au lieu d'ouvrir l'allowlist. Au démarrage, le journal indique
`OAuth registered clients admitted` avec `chatgpt_admitted: true|false`.

**Hors de ce dépôt, à faire par qui gère l'inscription Azure** : ajouter la même URI
`https://chatgpt.com/connector/oauth/<callback_id>` aux URI de redirection de l'inscription
Azure, sur la même plateforme que les callbacks Claude existants. Microsoft redirige
directement vers ChatGPT et refuse toute URI non inscrite. (Plateforme exacte de l'inscription
actuelle : non vérifiée dans ce document.)

## Pas-à-pas dans ChatGPT

1. Sur le web, ouvrir <https://chatgpt.com/plugins>, bouton **+**, puis **Add custom MCP server**.
   (Les offres ChatGPT qui y donnent accès ne sont pas précisées par la documentation lue ; les
   permissions d'espace de travail et le mode Lockdown s'appliquent.)
2. Nom (ex. « Outlook »), description facultative.
3. **Connection** → **Server URL** : `https://<domaine>/mcp`.
4. **Authentication** → **OAuth**. Ne pas saisir d'identifiants statiques : ChatGPT utilise alors
   la DCR.
5. Valider (**I understand and want to continue**, puis **Create as a plugin**).
6. Ouvrir la page de gestion du serveur créé et **copier l'URI de redirection de production**
   affichée (`https://chatgpt.com/connector/oauth/<callback_id>`).
7. Transmettre cette URI à Infra : ajout dans `OUTLOOK_MCP_CHATGPT_REDIRECT_URIS`
   (`/etc/outlook-mcp.env`), redémarrage de l'unité, et ajout dans l'inscription Azure.
8. Revenir dans ChatGPT, installer le plugin et se connecter : écran de connexion Microsoft,
   consentement, retour dans ChatGPT.
9. Si l'enregistrement a échoué à l'étape 5 (URI pas encore déclarée), relancer la connexion
   après l'étape 7 (ChatGPT enregistre un client par connexion ; comportement de reprise non observé).

L'ordre exact « création → affichage de l'URI → enregistrement » côté ChatGPT n'a pas été
observé : c'est le point à confirmer au premier essai.

## Vérifier sans ChatGPT

```bash
curl -s https://<domaine>/.well-known/oauth-authorization-server   # registration_endpoint, S256
curl -s https://<domaine>/.well-known/oauth-protected-resource     # resource = https://<domaine>/mcp
curl -s -o /dev/null -w '%{http_code}\n' -X POST https://<domaine>/register \
  -H 'Content-Type: application/json' \
  -d '{"redirect_uris":["https://chatgpt.com/connector/oauth/<callback_id>"]}'   # 201 attendu
```

## Limites connues

- **Pas de CIMD** : volontaire (allowlist réseau, principe 3 de `CLAUDE.md`).
- **Jeton à audience Graph** : ChatGPT reçoit un jeton Microsoft, pas un jeton émis pour notre
  serveur (limite acceptée par ADR-0003, RFC 8707 non stricte).
- **`WWW-Authenticate` sans `resource_metadata`** sur les 401 de `/mcp` : ChatGPT trouve les
  métadonnées par `/.well-known/oauth-protected-resource`, mais la documentation OpenAI recommande
  ce paramètre (`src/lib/microsoft-auth.ts`, hors du périmètre de cette livraison).
- Un connecteur ChatGPT supprimé puis recréé change de `callback_id` : mettre à jour la variable
  et l'inscription Azure.
