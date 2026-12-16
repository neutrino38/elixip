# Algorithme : priorité dynamique pilotée par la SLA

- Entrées : pools de compétences strictement séparés → une file et un moteur de score indépendants par mode de com ; chaque appel porte son client c (connu dès l'arrivée), la SLA du client (p_c, T_c) et son heure d'arrivée
- État temps réel par client : niveau de service glissant SL_c = appels répondus en < T_c /   appels répondus (hors abandons, conformément au contrat), sur fenêtre glissante ??? ; déficit / surqualité par rapport à p_c
- Deux horizons pour un appel : 
- tant que l'attente < T_c, l'appel est « sauvable » : le décrocher améliore la SLA du client
  au-delà, il ne sauvera plus la SLA : l'objectif devient l'équité et l'anti-abandon (aging), avec forçage à W_max
- Décision : quand un opérateur se libère, l'ACD lui sert l'appel de score maximal de sa file ; scores recalculés sur événement et toutes les 1 s
- Famille d'algorithmes (état de l'art) : règle Gcμ (Mandelbaum & Stolyar, 2004) et Queue-Ratio routing (Gurvich & Whitt, 2010) : servir la classe dont le coût marginal d'attente × taux de service est le plus élevé. Ici le coût d'attente est façonné par la SLA de chaque client

# Score de priorité d'un appel

 = K_c · A(x_i)  +  λ · U_c · [x_i < 1]  +  B_i

x_i = attente_i / T_c      attente normalisée (x = 1 ⇔ échéance SLA atteinte)

A(x) : aging, convexe avant l'échéance puis linéaire
   A(x) = x²                si x < 1   (urgence croissante à l'approche de l'échéance)
   A(x) = 1 + α·(x − 1)     si x ≥ 1   (équité : continue de monter, plus lentement)

U_c = clamp( (p_c − SL_c) / (1 − p_c) , −1 , +1 )
   SL_c = répondus en < T_c / répondus (hors abandons) sur la fenêtre glissante
   déficit (> 0) ou surqualité (< 0) du client
[x_i < 1] = 1 si l'appel peut encore sauver la SLA, 0 sinon

K_c  poids contractuel (pénalités)     λ  poids de la composante SLA
B_i  bonus / malus : reconnecté ou multi-appelant non répondu → +∞ (tête de file)
     durée attendue courte → + β · (1 − AHT_c / AHT_réf)   joignabilité faible → − γ

Garde-fou : attente_i > W_max  ⇒  S_i = +∞ (appel imposé au prochain disponible)

# Comportement attendu et calibrage

-Client A en déficit (SL 72 % pour 80 % visé) : ses appels à 40 s passent devant ceux du client B en surqualité (SL 92 %) à 50 s
- Appel à 95 s, échéance 60 s dépassée : il ne sauve plus la SLA, donc passe après un appel à 55 s encore sauvable ; mais il rattrape par aging et est imposé à W_max (ex : 180 s ???)
- Appel reconnecté : tête de file immédiate, avec affinité vers l'opérateur précédent s'il est disponible
- Aucun client en déficit : la file se comporte comme un FIFO pondéré par K_c
- Explicabilité : le score est décomposable (aging, SLA, bonus) → affichable en supervision et journalisé à chaque décision
- Calibrage : λ, α, β, γ, W_max et la fenêtre de SL_c se règlent par rejeu (simulation) de l'historique d'appels avant mise en production, puis par tranche horaire

# Temps d'attente estimé sans position

La position disparaît avec la priorité variable ; le temps d'attente estimé, lui, reste calculable : 
- Méthode : toutes les 5 à 10 s, simulation à blanc du distributeur sur l'état courant
  opérateurs occupés : temps restant estimé = AHT du client − durée écoulée
- file courante et règle de score → instant de décroché prévu de chaque appel
  coût négligeable (dizaines d'appels × dizaines d'opérateurs, événements discrets)
- Affichage : fourchette (« moins de 2 min », « 2 à 5 min ») avec hystérésis, dans le mode    de   l'usager ou en chrono ; jamais une position
- Variante simple : EWT_i ≈ nombre d'appels de score ≥ S_i / débit de décroché observé (loi de Little)

---

# Conception retenue (session du jour — reprendre ici)

## 0. Où en est le code

Sur `release/1.10.1`, trois commits posent le socle :

- `32a3793` — correctifs de la revue du module queue (crash `attempt_ended`,
  réservations possédées `{clé_de_file, appel}`, wrap-up à source unique dans
  la ligne de la table des agents, sweep du service qui relance un serveur de
  file disparu) + isolation du test d'annonce ;
- `21db999` — seconde passe de lisibilité (`offer/5` est le point
  d'application unique, `find_server/2`, `diff_queues/2`, `member_rows/1`) ;
- `dac4f5f` — **les politiques sont des modules** : une politique = un module
  implémentant le behaviour (`name/0`, `pick/2`), enregistré dans le registre
  de `policy.ex` ; `find/1` est la factory (le nom → la fonction), `choose/4`
  le fold ; `Definition` délègue la validation des stratégies à
  `Policy.names/0`. Fichiers : `queue/policy.ex`, `queue/policy/round_robin.ex`,
  `queue/policy/longest_idle.ex`, test `queue_policy_test.exs`.

Le fold de `choose/4` reste **glouton en ordre d'arrivée** : `pick/2` ne voit
qu'un appel — c'est le premier manquement au plan ci-dessus, corrigé par le
contrat v2.

## 1. Le contrat de politique v2

Le behaviour passe de « un agent pour un appel » à « la décision globale ». Une
politique implémente :

```elixir
@callback name() :: String.t()
@callback params() :: [param_def()]                          # optionnel
@callback init(params :: map(), seeds :: map()) :: ctx()     # optionnel
@callback choose(calls(), agents(), ctx()) :: {pairs(), ctx()}          # global, pur
@callback observe(event(), ctx()) :: ctx()                   # optionnel
@callback estimate(waiting(), busy(), ctx()) :: %{call_id() => seconds()} # optionnel
@callback positions(calls(), ctx()) :: [call_id()]           # optionnel
```

- **`choose/3` global** : tous les appels en attente, tous les agents libres,
  l'appariement complet. Le fold glouton (ordre d'arrivée, `taken`, `tried`)
  devient un helper partagé que `RoundRobin` et `LongestIdle` appellent en
  interne — les deux politiques survivent inchangées, preuve de compatibilité.
- **`ctx` opaque, round-trippé entier** : le serveur stocke `state.policy_ctx`,
  le passe à `choose/3` et en stocke la valeur de retour sans en connaître les
  champs (aujourd'hui il ne garde que `last_offered`). C'est ainsi que la
  politique SLA porte ses fenêtres `SL_c` et ses EMA d'AHT.
- **`observe/2`** : les issues d'appels entre les décisions —
  `{:answered, client, waited, duration}`, `{:abandoned, client, waited}`.
  Le serveur a ces faits dans `do_attempt_ended`. C'est ce qui nourrit `SL_c`
  « hors abandons » et ce qui rend le rejeu de calibration trivial.
- **Une capacité = un callback optionnel.** `estimate/3` (l'EWT) et
  `positions/2` (ci-dessous) n'existent que si le module les implémente ;
  `Policy.implements?/2` (sur `function_exported?`) répond la question aux
  surfaces d'affichage. Pas de drapeau parallèle : l'absence du callback EST
  la réponse.

### La position comme capacité (décision du jour)

`positions/2` rend **la liste ordonnée des appels en attente, dans l'ordre où
la politique les servirait**. Une politique ne l'implémente que si elle
**maintient** une position : le rang affiché d'un appel ne change que par le
départ d'un appel devant lui — la propriété FIFO. La politique SLA ne
l'implémente **pas**, même en mode sans déficit (le vieillissement réordonne ;
annoncer une position mentirait). Cohérence exigée : l'ordre de `positions/2`
est une projection fidèle de ce que `choose/3` ferait — à pincer par un test
de propriété dans `queue_policy_test.exs`.

Consommateurs :

- `announcement/3` garde une forme stable : `position: integer | nil`
  (`nil` = la politique n'en maintient pas), `estimate` toujours présent ;
  le script (`acd-media.exs`, `announce_if_due`) branche sur `position` :
  « position X de Y » ou la fourchette hystérésis du plan, jamais une position
  inventée ;
- la ligne poussée (lot A7) : les entrées `waiting` portent `position` (ou
  `nil`), la liste est rendue **dans l'ordre de `positions/2`** (ordre d'arrivée
  en secours, ordre du score pour la SLA), et la ligne de la file porte
  `positions: true | false` pour que la supervision rende le bon widget.

## 2. Le paramétrage — deux étages

**Par politique (par file)** : nouveau champ `strategy_params` (map) dans
`Definition`. Chaque module déclare son schéma (`params/0` :
`[{name: "lambda", type: :float, default: 1.0, min: 0}, ...]`) ; la validation
**délègue au module** (`find(strategy)` → `module.validate/1`), comme
`validate_config` du module queue. `Store` : l'encodeur nommant les champs un
par un, `strategy_params` y entre explicitement, **bump de `@version`**. À
chaque `update`, `Server.update` ré-exécute `init/2` (l'ancien ctx en graine :
les fenêtres SLA survivent au changement de paramètres). λ, α, β, γ, W_max et
la fenêtre de `SL_c` sont là. **`W_max` n'est pas `max_wait`** : `max_wait`
termine l'appel (champ de définition), W_max force le service (paramètre de
politique) — les deux coexistent.

**Par client (par file)** : un annuaire, modèle `Member` :

```elixir
%Kelix.Mod.Queue.Client{aor: ..., p: 0.8, t: 60, k: 1.5, aht_ref: 180, gamma: 0.0}
```

Contrôle `kelictl queue client add/rm/show`, stocké dans `Definition` à côté
de `members` (version bumpée), résolu depuis le `from` (déjà capturé par
`SIP.Msg.Ops.address_of_record`) ; sans correspondance → **client neutre**
(composante SLA nulle, FIFO pondéré par K_c — le comportement « aucun client
en déficit » du plan). `SL_c` et AHT observé : runtime, dans le ctx opaque —
jamais dans le fichier (invariant 5).

## 3. L'application atomique des paires (invariant 4)

Le plan exige « quand un opérateur se libère, servir l'appel de score
maximal ». Aujourd'hui l'appel qui poll gagne. Dans `offer/5` :

1. la décision globale est demandée, et **toutes les paires rendues sont
   réservées** (`Agents.reserve(aor, {key, call})` — le clavage par file de
   la correction des fuites est déjà en place) ;
2. l'appel qui poll reçoit sa paire ; les autres la leur à leur prochain poll
   (≤ `poll_ms`, 1 s par défaut) ;
3. un appel réservé qui abandonne avant de poller : libéré par la machinerie
   existante (DOWN du scénario, `drop_call`).

Le poll borne la fraîcheur à 1 s — conforme au plan (« recalculées toutes les
1 s ») : **pas de wake-up framework en v1**. `park_if_round_complete` reste
générique. L'affinité reconnecté → opérateur précédent ne demande aucun
changement de contrat : `choose/3` rend librement des paires, donc une
politique peut scorer des paires `(appel, agent)` ; il lui faut la donnée
(l'entrée porte `previous_aor`).

## 4. Entrées enrichies et explicabilité

- `calls` : `%{id, tried, arrived_at, from, callid, client, reconnect,
  previous_aor}` — la mémoire courte des appels par appelant (dernier issue,
  dernier agent ; tampon borné, runtime) détecte « reconnecté /
  multi-appelant non répondu » et porte l'affinité.
- `agents` : `%{aor, last_call_ended_at}` suffisent — le plan sépare
  strictement les pools, **pas de compétences par membre en v1**.
- paires enrichies : `{call_id, aor, %{score:, parts: %{aging, sla, bonus}}}` ;
  le serveur journalise à chaque décision et porte les parties dans la ligne
  kelescope (le plan demande « affichable en supervision et journalisé »,
  les deux surfaces existent — lot A7).

## 5. L'EWT sans position

`estimate/3` : simulation à blanc — agents occupés (temps restant ≈ AHT du
client − durée écoulée ; les dialogues en cours sont dans les lignes de la
table agents, avec leur début), séquence de libérations, règle de score →
instant de décroché prévu. Appelé par `announcement/3` avec un cache par
sweep (le plan dit 5–10 s ; coût négligeable). Variante loi de Little : le
serveur expose le débit de décroché observé (EMA sur les `last_call_ended`
existants), la politique compte les appels de score ≥ S_i.

Surfaces impactées par la disparition de la position : handler
`announcement` du serveur, facade `queue.ex`, corps XML du `182` (`reply_182`),
`acd-media.exs` (fourchette hystérésis côté script), annexe de
`docs/kelixip/modules/queue.md`, ligne kelescope.

Garde-fous numériques à pincer **dans le module SLA** : division par
`1 − p_c` quand `p_c = 1` ; `T_c` indéfini pour un client neutre
(`x_i` non défini → vieillir sur l'attente brute, à trancher).

## 6. Dégradations documentées

Crash du serveur de file : le ctx (fenêtres `SL_c`, mémoire courte) est
perdu → `U_c` neutre jusqu'à re-remplissage, détection de reconnexion
aveugle quelques minutes — acceptable à froid, à écrire dans le moduledoc.
L'alternative (table module-level à la `Agents`) n'est pas recommandée en v1.

## 7. Découpage en lots

1. **Contrat v2 + migration des deux politiques** (choose global, ctx opaque
   entier, fold en helper, motif capacité + `positions/2` sur les deux
   politiques existantes, `Policy.implements?/2`) — comportement observable
   inchangé, tests verts ;
2. **Application atomique** dans `offer/5` — « deux appelants et un agent,
   le premier est servi » reste vert, plus un test d'ordre par score ;
3. **`strategy_params`** (schéma déclaratif, validation déléguée, store,
   contrôle) ;
4. **Annuaire clients** (objet, contrôle, store, résolution `from` → client) ;
5. **La politique SLA** (le score du plan, `observe`, garde-fous,
   explicabilité) — n'implémente pas `positions/2` ;
6. **EWT + annonce** (estimate, `position: nil`, fourchette hystérésis, ligne
   kelescope dans l'ordre de service) ;
7. **Rejeu de calibration** (outil dev/test, jeu de données ; les `???` du
   plan — fenêtre `SL_c`, W_max — sont des paramètres à défauts, calibrés ici).

Les lots 1-3 sont le socle, vérifiables chacun isolément ; après le lot 2
l'invariant 4 tient pour de vrai.

## 8. Points ouverts à trancher avant d'implémenter

1. Grammaire kelictl des paramètres (REST : objet JSON imbriqué ; kelictl :
   suggestion — les clés déclarées par la politique acceptées comme arguments
   directs de `queue create/update`) ;
2. fenêtre glissante de `SL_c` et valeur de W_max (défauts au lot 3, calibrés
   au lot 7) ;
3. `T_c` des clients neutres : vieillissement sur l'attente brute ou sur un
   `T` par défaut de la file ;
4. résolution client : AOR exact + client par défaut de file (recommandé),
   ou aussi le domaine ;
5. mémoire appelante : fenêtre de rétention et périmètre (par file, ou
   cross-file du même domaine ?) ;
6. produit : quand une politique offre **et** la position **et** l'EWT
   (un FIFO peut répondre les deux), que l'annonce affiche — proposition :
   position seule (la donnée la plus forte), EWT en secours.