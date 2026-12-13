Objet : outlook-mcp-hardened/worktree-bus-747cca82@54c9818

# Contradictoire cross-vendor : contacts et OneDrive en lecture seule

- Juge : Codex, ligne `model:` affichée = `gpt-6.1-terra` (reasoning effort: none). Pas de `--model` (compte par défaut).
- Prompt envoyé : /tmp/contradictoire-contacts-onedrive.txt (9,3 Ko ; fichiers tests, ADR, README, PLAN et commentaires du wrapper tronqués ou résumés, signalé dans le prompt).
- Sortie Codex ci-dessous, verbatim. Aucun fichier du dépôt modifié.
- Mesure ajoutée par l orchestrateur, hors Codex : sur la branche, `src/endpoints.json` (62 entrées) ne contient aucun non-GET dont l alias matche `contact|drive|file` ; les 7 nouveaux alias matchent tous les trois regex (politique, wrapper, preset). Le P2 n°5 est donc sans collision actuelle prouvée avec un alias existant.

---

**GO_WITH_CHANGES** — La direction lecture seule est cohérente avec la décision du propriétaire, mais le changement ne devrait pas être intégré en l’état : il modifie les scopes de toutes les installations par défaut et expose potentiellement des URL donnant accès au contenu des fichiers.

### Défauts majeurs

P1-1 — 1. **[DANS] Les nouveaux scopes peuvent rendre le mail et le calendrier indisponibles sur une installation existante.**  
[CORRIGÉ: 85cf4fb — contacts/OneDrive opt-in, défaut = mail + calendrier]
   **Preuve :** `buildScopesFromEndpoints()` inclut par défaut tous les endpoints GET ; `getToken()` appelle `acquireTokenSilent` avec `this.scopes` au complet et, en cas d’échec, renvoie uniquement `Silent token acquisition failed`. L’ADR prévoit déjà un nouveau consentement et indique `--preset mail,calendar` comme contournement.  
   **Scénario :** une installation qui fonctionnait avec `Mail.Read` et `Calendars.Read` démarre après mise à jour avec `Contacts.Read` et `Files.Read` ajoutés. L’acquisition silencieuse échoue faute de consentement ; les appels mail échouent eux aussi. Dans un tenant où le consentement utilisateur est restreint, un nouveau `--login` peut également échouer tant qu’un administrateur n’a pas autorisé les scopes. Le message de `getToken()` ne donne pas le contournement. **A TESTER** avec un cache réellement consenti pour les seuls anciens scopes et avec une politique de consentement restrictive : le résultat exact dépend de MSAL et du tenant.  
   **Correctif minimal :** rendre les nouveaux outils/scopes opt-in par défaut, par exemple via les presets `contacts` et `files`, en conservant les anciens scopes par défaut. À défaut, documenter le changement et afficher un message d’erreur actionnable indiquant le consentement requis et `--preset mail,calendar`.

P1-2 — 2. **[DANS] L’exclusion de `/content` laisse potentiellement passer une capacité de téléchargement dans les réponses.**  
[CORRIGÉ: 0dd7882 — @microsoft.graph.downloadUrl retiré à toute profondeur, test ajouté]
   **Preuve :** l’ADR R1 indique que `@microsoft.graph.downloadUrl`, URL préauthentifiée utilisable sans jeton pendant quelques minutes, peut être renvoyée par `get-drive-item` et `list-folder-files` ; aucune mitigation n’est faite. Le wrapper transmet le texte au LLM après neutralisation des balises, sans suppression de ce champ.  
   **Scénario :** un document hostile amène l’agent à obtenir les métadonnées d’un fichier ; la réponse place une URL temporaire permettant de télécharger son contenu dans son contexte. Un autre outil disposant d’un accès réseau ou d’un canal de sortie pourrait ensuite utiliser ou divulguer cette URL. La garde egress de ce serveur ne protège pas un autre client. La présence du champ dans chaque réponse par défaut et l’existence d’un tel autre outil sont **A TESTER** ; une exfiltration effective ne découle pas du seul retour de l’URL.  
   **Correctif minimal :** supprimer récursivement `@microsoft.graph.downloadUrl` des réponses avant leur remise au modèle, y compris dans les collections et pages, puis tester les réponses réelles des sept outils.

P1-3 — 3. **[DANS] Le traitement de `q` ne démontre pas qu’une recherche reste une seule chaîne OData.**  
[CORRIGÉ: 0dd7882 — apostrophes doublées dans le littéral OData, test `l'année`]
   **Preuve :** `search(q='{q}')` est construit avec `encodeURIComponent`, qui laisse l’apostrophe intacte ; aucune étape ne double les apostrophes selon la syntaxe de chaîne OData. `graph-tools.ts:216-231`.  
   **Scénario :** une recherche légitime comme `l'année` peut casser l’expression. Une valeur contrôlée par du contenu hostile peut tenter de fermer le littéral et de modifier l’expression interprétée par Graph. L’interprétation exacte et l’impact acceptés par l’endpoint sont **A TESTER** ; le texte ne prouve ni injection exploitable ni accès supplémentaire. La recherche elle-même peut exploiter le contenu des fichiers selon son `llmTip`, malgré l’absence de `/content` : une suite de requêtes choisies peut donc révéler de l’information par les résultats, dans la limite des permissions et du comportement réel de Graph. **A TESTER** sur les résultats et leur pagination.  
   **Correctif minimal :** échapper d’abord les apostrophes pour le littéral OData, puis encoder correctement le composant d’URL ; tester apostrophes, parenthèses, caractères réservés et recherches sur le contenu. Si les résultats fondés sur le contenu dépassent l’exposition souhaitée, limiter ou retirer cette capacité de recherche.

P1-4 — 4. **[DANS] Les redirections automatiques contournent la règle d’egress annoncée.**  
[CORRIGÉ: 4d3b062 — performRequest impose redirect: 'error', test ajouté]
   **Preuve :** `installEgressGuard()` valide uniquement l’URL initiale, puis appelle `originalFetch` sans imposer `redirect: 'manual'`. La règle projet interdit pourtant tout hôte autre que les deux hôtes autorisés.  
   **Scénario :** si un des nouveaux endpoints Graph renvoie une redirection vers un hôte externe, `fetch` peut la suivre sans que la garde ne valide la destination. L’exclusion de `/content` retire un chemin connu, mais ne prouve pas que les sept endpoints ne redirigent jamais : **A TESTER**. Le texte ne démontre pas non plus que des identifiants seraient transmis à cet hôte.  
   **Correctif minimal :** gérer les redirections manuellement et valider chaque destination avant de la suivre, avec une limite de sauts ; ajouter un test où une URL Graph simulée redirige vers un hôte interdit.

### Défauts mineurs

P2-5 — 5. **[DANS] Les regex d’alias créent des angles morts et des collisions de politique.**  
[ASSUMÉ: aucune collision mesurée sur les 62 alias ; catégorie explicite suivie dans #51]
   **Preuve :** `write-policy.ts` autorise d’abord tout GET, puis bloque toute écriture dont l’alias contient `contact|drive|file`, avant les branches calendrier et mail. Le wrapper utilise `mail|message|contact|drive|file`; les presets utilisent chacun d’autres motifs.  
   **Scénario :** un futur outil de contact nommé sans `contact`, ou un outil de fichier nommé sans `drive` ni `file`, pourrait renvoyer du contenu hostile sans wrapper ; une future écriture portant un tel alias pourrait aussi tomber dans une branche mail/calendrier si son nom correspond à celle-ci. Inversement, un alias mail ou calendrier contenant une de ces sous-chaînes serait bloqué en écriture même si son flag l’autorise. Les collisions concrètes avec les alias *existants* sont **A TESTER**, leur liste n’étant pas fournie. Les sept nouveaux alias décrits correspondent bien aux motifs pertinents.  
   **Correctif minimal :** utiliser une catégorie ou des propriétés explicites par endpoint pour la politique, le wrapper et les presets ; à défaut, ajouter des tests sur l’inventaire complet des alias et les collisions entre catégories.

P2-6 — 6. **[DANS] Le wrapper ne couvre pas toutes les réponses susceptibles de contenir des données hostiles.**  
[ASSUMÉ: préexistant (erreurs, agenda) ; suivi #51]
   **Preuve :** `shouldWrap = !response.isError && returnsUntrustedContent(tool.alias)` ; seuls les `item.text` sont enveloppés. La regex ne mentionne pas le calendrier et le warning parle typiquement de mail et de sujet.  
   **Scénario :** une erreur Graph qui reflète une requête ou une valeur hostile serait transmise sans avertissement ; un événement calendrier contenant des instructions dans son titre ou sa description ne correspond pas nécessairement à la regex ; un éventuel item non textuel ne passe pas par ce traitement. **A TESTER** pour établir si ces formes sont effectivement renvoyées et exposées au modèle. Le warning formulé autour du mail peut aussi rendre moins clair le statut des métadonnées de contact et de fichier.  
   **Correctif minimal :** envelopper aussi les erreurs et les contenus externes de calendrier lorsqu’ils sont exposés, traiter explicitement chaque type de contenu retourné et employer un avertissement générique couvrant toutes les données externes.

P2-7 — 7. **[DANS] Une sonde de login réussie ne valide pas les nouveaux accès.**  
[ASSUMÉ: la sonde vérifie une famille, documenté ; suivi #51]
   **Preuve :** `getLoginProbePath(scopes)` choisit la première entrée correspondante ; Mail précède Contacts et Files. Avec le périmètre par défaut, les sondes ajoutées ne sont donc pas choisies si un scope Mail est présent.  
   **Scénario :** le login peut être présenté comme vérifié après un accès mail réussi alors qu’un accès contacts ou OneDrive échoue pour ce compte ou ce tenant. Les conditions exactes dans lesquelles l’acquisition réussit mais un endpoint échoue sont **A TESTER**.  
   **Correctif minimal :** sonder chaque famille de permissions demandée, ou indiquer explicitement que seule la famille sélectionnée a été vérifiée et rapporter séparément les échecs.

P2-8 — 8. **[DANS] L’encodage des identifiants Drive n’est pas vérifié par les extraits.**  
[CORRIGÉ partiellement: 0dd7882 refuse . et .. ; caractères réservés à mesurer contre Graph, suivi #51] [ASSUMÉ: reste suivi #51]
   **Preuve :** les paramètres de chemin passent par `encodeURIComponent`, puis `%3D` est reconverti en `=` ; `/` et `:` deviennent respectivement `%2F` et `%3A` avant insertion.  
   **Scénario :** un identifiant contenant ces caractères pourrait être interprété différemment par Graph ou par une couche intermédiaire, et faire échouer un accès ou viser une autre ressource. Aucune mauvaise interprétation n’est démontrée ici : **A TESTER** avec des identifiants et réponses Graph réels.  
   **Correctif minimal :** ajouter des tests de bout en bout sur les caractères réservés des identifiants, sans décoder les séparateurs de chemin par anticipation.

P2-9 — 9. **[DANS] Avec l’envoi activé, les nouveaux outils élargissent les données qu’une injection peut pousser l’agent à envoyer.**  
[ASSUMÉ: envoi désactivé par défaut, downloadUrl retiré (0dd7882) ; confirmation d'envoi suivie dans #51]
   **Preuve :** les outils ajoutent la lecture de contacts et de fichiers ; le modèle de menace inclut le contenu hostile et l’ouverture accidentelle d’une écriture. `--enable-send` autorise l’envoi de mail.  
   **Scénario :** après activation accidentelle ou non anticipée de `--enable-send`, un mail ou une métadonnée hostile incite l’agent à lire un contact et des résultats OneDrive, puis à les envoyer à une adresse choisie. Le wrapper avertit le modèle mais ne constitue pas une barrière d’autorisation. L’activation volontaire et consciente de l’envoi appartient au périmètre d’usage autorisé ; c’est ici son activation accidentelle ou l’usage détourné par contenu hostile qui est en cause.  
   **Correctif minimal :** maintenir l’envoi désactivé par défaut et imposer une confirmation explicite au moment d’envoyer, côté client ou serveur, avec destinataires et contenu visibles. Tester le parcours avec des instructions hostiles dans chaque nouvelle source.

Le périmètre par défaut élargi ne contredit pas à lui seul le *read-first* : les sept endpoints sont des GET et les écritures restent soumises à la politique décrite. Il élargit en revanche le minimalisme et les permissions demandées à toutes les installations ; le propriétaire a accepté l’ajout des outils, mais le choix de les activer et de demander leurs scopes par défaut reste le problème opérationnel décrit au premier point.
