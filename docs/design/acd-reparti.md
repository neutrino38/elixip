# acd-reparti.md — état partagé à propriétaire unique, et forward SIP de l'appel vers le nœud de l'agent (préparation de kelixip 2.0)

**Status : plan, rien n'est encore construit. Cible : kelixip 2.0.** Design de
la file : [DESIGN-ACD.md](DESIGN-ACD.md) (§1 « Not in 1.10.0 » : *queues shared
across nodes … planned for 2.0.0*) ; plan de construction :
[acd-plan.md](acd-plan.md) ; contrat des politiques :
[acd-politiques-prio-variables.md](acd-politiques-prio-variables.md).

**Décisions retenues** (après réanalyse du code) :

1. **La file a un état partagé à propriétaire unique** : un seul processus de
   décision par file dans tout le cluster (serveur de file, service, table des
   agents + réservations, ctx de politique) — des changements core + module queue
   sont nécessaires et assumés (lots R1–R7) ;
2. **L'appel vers un agent non enregistré localement est forwardé en SIP vers le
   nœud propriétaire de l'enregistrement** — aucune flow distante n'est
   numérotée (lot R10) ;
3. **Le registrar et le serveur de présence deviennent répartis** : l'index
   des bindings (AOR → nœud) est cluster-wide, et les états de présence sont
   répliqués sur tous les nœuds (lots R8–R9), pour que le propriétaire de la
   file voie tous les agents, où qu'ils soient enregistrés.
4. **Le contrat avec kelescope évolue (lot R12)** pour administrer le cluster
   sans couture : champs `node:`/`owner:` sur les lignes, tag de push
   `{:kelix_cluster, …}`, abonnements agrégés, commandes routées au bon nœud —
   de façon additive, un nœud plus ancien restant lisible (§11).
5. **Perte d'un nœud** : la coupure des appels traités par le nœud tombé est
   acceptée en v1 ; le cluster converge sans intervention (ré-élection,
   nettoyage des index, quorum de config) — analysé au §12.

---

## 1. Objectif

En 2.0, deux (ou n) instances kelixip — des VM BEAM connectées en cluster —
servent **la même file comme un seul objet logique** : une liste d'attente, une
table de réservations, un ctx de politique, une définition, tenus par **un
propriétaire unique par file** dans le cluster. Un appel entrant pour
`support@acd.example.com` peut arriver sur n'importe quel nœud (DNS SRV, load
balancer) ; la décision — quel appel, quel agent — est prise par le
propriétaire, quel que soit le nœud d'entrée.

La **donnée** est, elle, répartie : le registrar publie dans le cluster quel
nœud détient chaque binding (AOR → nœud), et la présence réplique ses états sur
tous les nœuds — le propriétaire de la file voit ainsi tous les agents, leurs
présences et leurs dialogs, où qu'ils soient.

Le **leg d'appel** reste local au nœud d'entrée : si l'agent choisi est
enregistré **localement**, la cible est son contact (flow locale) ; s'il est
enregistré **sur un autre nœud**, l'appel est **forwardé en SIP vers ce nœud**
(R-URI = AOR de l'agent, envoyé à l'adresse SIP du nœud) — le nœud receveur
route l'INVITE vers le domaine des users, son plan de numérotation, et sonne les
contacts locaux de l'agent via son registrar local.

---

## 2. Réanalyse du code : trois catégories d'état

Le nœud est déjà distribué (`RELEASE_DISTRIBUTION=name`, `rel/env.sh.eex`,
`[server] node_name`, cookie par hôte) ; `kelictl` fait déjà
`:rpc.call(node, Kelix.Control, …)` ; `Kelix.Module.safe_call/3` résout déjà
`{:global, _}` et `{:via, _, _}` (`module.ex:168`) ; `GenServer.call`,
`Process.monitor`, `send` traversent les nœuds (un kelescope « clustered » est
déjà documenté, `control.ex`). La répartition ne demande donc qu'une
**résolution de nom cluster-aware** pour l'état partagé, et de la **réplication**
pour la donnée.

| Catégorie | Composants | Aujourd'hui | En 2.0 |
|---|---|---|---|
| **Propriétaire unique** (état partagé) | `Queue.Server` (par file), service `Kelix.Mod.Queue`, `Queue.Agents` + réservations, ctx de politique | un par nœud, registres/ETS locaux | **un seul par cluster**, élu via `Kelix.Cluster.register_unique`, résolu depuis chaque nœud (R4–R5) |
| **Réparti / répliqué** (donnée) | registrar (usrloc ETS privé par nœud, `registrar.ex:1117`) | local | **index cluster AOR → nœud** + réplication optionnelle de l'usrloc pour les lectures (R8) |
| | présence (`Kelix.Mod.Presence`, état en mémoire du GenServer) | local | **reports répliqués sur tous les nœuds**, lectures locales sur l'union, NOTIFY par le nœud qui a les watchers (R9) |
| **Flux croisés** (pas de copie d'état) | `DialogState.subscribe_dialogs(domain, pid)` | local, abonnement par pid | le propriétaire s'abonne aux flux de **tous** les nœuds (les pids distants sont déjà supportés) (R6) |
| **Strictement locaux** | `Registry.SIP.*`, legs, `InstancePool`/`FSL.Monitor`, `MediaPool`, métriques, listeners | local | **inchangés** — un appel n'est jamais déplacé de nœud |
| **Configuration métier** | `domains.toml`, `queues.json` par nœud | local | **stockage réparti à propriétaire unique** : écriture routée au propriétaire, snapshot versionné diffusé à tous les nœuds, fichier local = dernier état connu au boot (§6, R7/R11) |
| **Configuration infra** | `config.toml` (listeners, modules, pool média) | par nœud, restart-only | **inchangé** — reste par nœud |
| Contrôle | `kelictl` → RPC un nœud | un nœud | `nodes/0` + fan-out `call_all` (R3) |

---

## 3. Principes directeurs

1. **La transparence des pid fait le gros du travail** : `GenServer.call`,
   `Process.monitor`, `send` traversent les nœuds. La couture pour l'état
   partagé est la **résolution de nom** (`whereis`/`lookup_unique`), pas la
   réécriture des appels.
2. **Un propriétaire unique par objet à état partagé**, enregistré via
   `Kelix.Cluster.register_unique/2` et ré-élu à la perte du nœud (réservations
   et ctx perdus avec lui — sémantique « crash du serveur » documentée dans
   `acd-politiques-prio-variables.md` §6, acceptable à froid).
3. **La donnée (bindings, présence) est répliquée**, pas possédée : chaque nœud
   répond localement, la source de vérité reste le nœud d'enregistrement.
4. **Les legs, instances, média, métriques restent par nœud.** Un appel est
   numéroté là où il est arrivé ; vers un agent distant, c'est un **appel SIP
   entre les deux kelixip** (aucune socket SIP ne traverse les nœuds).
5. **La configuration métier (domaines, files) a un stockage réparti** (§6) :
   propriétaire unique, snapshot versionné diffusé, fichier local = dernier
   état connu au boot ; **jamais d'état runtime dans ce stockage** (invariant 5
   de DESIGN-ACD.md, partie « pas d'état runtime » préservée).
6. **En 1.x, le cluster vaut un nœud** : chaque couture a un comportement
   bit-identique à l'actuel sans peer configuré ; les suites existantes passent
   sans modification.

---

## 4. Les coutures dans le core

### R1 — `Kelix.Cluster` : identité, membership, nommage unique, fan-out

Nouveau service supervisé dans `Kelix.Application`, après `Kelix.Config` (lit
`[server] node_name` et le nouveau bloc `[cluster]`) et avant
`Kelix.ModuleSupervisor`. Il :

- se connecte aux peers déclarés : nouveau bloc optionnel `[cluster]`, avec une
  adresse SIP par peer, ex.
  `[[cluster.peer]] name = "kelixip@10.0.0.3" sip = "sip:10.0.0.3:5060;transport=tcp"`
  (validé dans `Kelix.Config` ; absent = aucun peer, cluster d'un nœud) ;
- expose `self/0`, `nodes/0`, `alive?/1`, `node_sip_uri(node)` (l'adresse `sip`
  déclarée pour le peer), et relaie `:nodeup`/`:nodedown` ;
- fournit le **nommage unique par cluster** : `register_unique(name, pid)` /
  `lookup_unique(name) :: pid | nil` / `unregister_unique(name)` — registre
  local en 1.x, `:global` (ou `:pg` + élection) en 2.0, un seul propriétaire par
  `name`, ré-attribué à la perte du nœud (mécanisme exact : point ouvert §15) ;
- fournit le **fan-out** : `call_all(module, fun, args)` / `cast_all(...)` —
  local + `:rpc.call` sur chaque peer (R3 s'en sert pour le contrôle, R9 pour
  la présence) ;
- fournit un **registre clé → valeur cluster-wide** (index AOR → nœud pour
  le registrar, R8) : `publish(key, value)`, `lookup(key)`, avec nettoyage à
  la perte du nœud qui a publié.

`Kelix.Control.status/0` rapporte `node: node()` (déjà) et en plus
`cluster: %{nodes: [...], peers: [...]}`.

### R2 — contrat d'enregistrement des services de modules

Règle inscrite dans `Kelix.Module` : **un service qui doit être unique par
cluster s'enregistre via `Kelix.Cluster.register_unique/2` et ses facades
l'appellent par la référence cluster** — `safe_call/3` résout déjà `{:global, _}`
et `{:via, _, _}`. Un service strictement local garde son nom local. Contrat
posé maintenant, utilisé par le module queue (R5), presence (R9) et registrar
(R8).

### R3 — fan-out du plan de contrôle

`Kelix.Control` gagne `nodes/0` et le fan-out `Kelix.Cluster.call_all/3` est
branché sur les écritures qui doivent toucher tout le cluster : `reload-all`,
`domain delete`, et les commandes de modules à état partagé (`queue create/…`)
— chaque nœud applique la commande localement ; c'est le propriétaire (R5) qui
démarre/arrête les serveurs de file.

---

## 5. Les coutures dans le module queue (état partagé, propriétaire unique)

### R4 — `Server.whereis/1` comme point de résolution unique

`next_target/3` et `attempt_ended/3` font aujourd'hui `GenServer.call(via(key), …)`
avec `via/1` = registre **local** (`server.ex:82,146,153`). Changement :
`whereis(key)` = registre local d'abord, sinon
`Kelix.Cluster.lookup_unique({:queue_server, key})` ; **tous** les appelants
passent par `whereis/1` et un `GenServer.call(pid, …)` (un pid distant marche
tel quel, monitor du scénario appelant compris). Le nœud propriétaire enregistre
`{:queue_server, key}` au démarrage. `peer/2` : `{:error, :down}` = « déclaré mais
aucun propriétaire dans le cluster ».

### R5 — service et table des agents uniques par cluster

`Kelix.Mod.Queue` (service) et `Queue.Agents` (rows + réservations ETS) s'enregistrent
via `register_unique/2` : en 1.x chaque nœud est propriétaire (identique à
aujourd'hui) ; en 2.0 un seul nœud les démarre, les autres résolvent le pid
distant. La table de réservations devient globale sans changer `reserve/release`
— l'owner `{key, call}` reste valide cluster-wide. Les
`Process.whereis(Kelix.Mod.Queue)` internes (`server.ex:513,695`, `agents.ex:651`)
passent par un helper `service/0` (local || `lookup_unique`). Le `sync` ne
démarre un `Server` que sur le propriétaire de la file.

### R6 — flux dialog croisés sur tous les nœuds

Les dialogs vivent sur le nœud de leur leg ; `DialogState.subscribe_dialogs(domain, pid)`
accepte déjà un pid distant. La table `Agents` (unique) s'abonne aux flux dialog
de **tous** les nœuds (`Kelix.Cluster.nodes()`) — en 1.x un seul nœud. (La
présence, elle, est répliquée — R9 — donc plus besoin de s'abonner à distance
pour elle.)

### R7 — files d'attente : stockage réparti tenu par le service queue

Voir §6 : le service queue (unique, R5) est le propriétaire du stockage des
files — les commandes sont routées au propriétaire, qui persiste et diffuse le
snapshot versionné ; chaque nœud garde la copie en mémoire, son `queue_file`
local n'étant que le dernier état connu au boot. Seul le propriétaire démarre
ou met à jour le serveur de la file (R4–R5). `purge_domain/1` est exécuté sur
tous les nœuds (R3).

---

## 6. Stockage réparti de la configuration — domaines et files d'attente

**Proposition** : remplacer « fichier identique poussé par la gestion de
config sur chaque nœud » par un **stockage réparti à propriétaire unique** pour
les deux ensembles de configuration métier — les domaines (`domains.toml`) et
les files (`queues.json`). `config.toml` (infrastructure du nœud : listeners,
modules, pool média) reste par nœud, restart-only.

### Le modèle

- **Un propriétaire unique par ensemble**, élu via `register_unique/2`
  (R1–R2) : `:kelix_domains_store` pour les domaines, le service queue (R5)
  pour les files ;
- **Écriture routée au propriétaire** : `kelictl domain add …` ou
  `queue create …` sur n'importe quel nœud est routé au propriétaire
  (référence cluster R2, ou `:rpc.call` vers son pid) ; il **valide, applique
  atomiquement (swap de snapshot versionné), persiste sur son fichier local**,
  puis **diffuse le snapshot** (version + contenu sérialisé) à tous les peers
  (R1 `call_all`) ;
- **Lecture locale partout** : chaque nœud applique le snapshot reçu
  (validation + swap atomique — le même chemin que le hot-reload d'aujourd'hui
  de `Kelix.Domains`) et le garde en mémoire ; `Domains.current/0`,
  `queues/1`, `queue_declared?/2` répondent localement, inchangés ;
- **Boot** : chaque nœud démarre sur son fichier local (dernier état connu) ;
  à la connexion des peers (`nodeup`), échange de versions et **adoption du
  snapshot de version maximale** — un seul écrivain, donc pas de conflit, et la
  version tranche au boot ;
- **Le fichier local est un secours, pas une source** : éditer
  `domains.toml`/`queues.json` à la main sur un nœud non propriétaire en
  cluster produit une divergence écrasée au prochain snapshot du propriétaire
  (documenté).

### Pourquoi pas une base de données locale répartie ?

La question a été posée et tranchée une fois dans ce dépôt
(`apps/kelix_modules/lib/kelix/mod/mcu/store.ex`) : **« Not `:mnesia` »** — le
schéma Mnesia est bound au nom du nœud, qu'un simple edit de `/etc/default/kelixip`
(`[server] node_name`) peut changer, et les modules sont hot-reloadables ; pour un
jeu de données « qui tient dans une page », Mnesia ajoute un sous-système
(répertoire de schéma par nœud, politique de netsplit, `majority`) pour rien.
Les ensembles de configuration (domaines, files) sont exactement ce cas :
petits, lisibles par un opérateur, déjà fichier.

Les trois options comparées :

| Option | Avantages | Inconvénients | Verdict |
|---|---|---|---|
| **Propriétaire unique + snapshot diffusé** (§6, R7/R11) | zéro nouvelle dépendance ; boot 100 % local (fichier = source, un mauvais config abort le boot, comme aujourd'hui) ; hot-reload = swap atomique déjà existant ; version tranche les divergences | un point d'écriture (le propriétaire) ; code de diffusion à écrire (R1 `call_all`) | **retenu pour 2.0** |
| **Mnesia embarquée** (base locale répartie d'OTP) | lectures/écritures transactionnelles depuis tout nœud, réplication intégrée | schéma bound au node name (déjà écarté dans ce dépôt) ; netsplit/`majority` à opérer ; le fichier ne serait plus la source au boot | **écarté** (déjà acté dans `mcu/store.ex`) |
| **SQL externe partagé** (MariaDB/Postgres via `Kelix.DB.Pool`, `[database]`) | pattern déjà en place (auth_db, Silo, conversation) ; vrai multi-writers | le boot et le routage dépendraient de la DB — contre le contrat actuel (config locale, abort loud) ; compte/accès à ouvrir pour la config ; la plupart des déploiements ont déjà la DB (registrar exige auth_db), donc l'option reste ouverte | **alternative documentée**, pas retenue en v1 : les fichiers locaux restent la source au boot, la DB ne serait qu'une couche de distribution |
| **SQLite embarquée répliquée** (DQLite/Raft) | locale, embarquée | dépendance native (NIF) + Raft à opérer, pour des données qui tiennent dans une page | **écarté** |

Décision : le stockage réparti de la configuration reste **propriétaire unique +
snapshot versionné diffusé** (R7/R11). La piste « SQL externe partagé » est gardée
comme option de déploiement pour ceux qui ont déjà la base (auth_db la rend
quasi obligatoire) — à creuser en 2.0, point ouvert §15.

### R11 — domaines : `Kelix.Domains` réparti (core)

- `Kelix.Domains` enregistre `:kelix_domains_store` via `register_unique/2`
  (en 1.x : soi — comportement inchangé) ;
- les écritures de `Kelix.Control` (`domain add/update/delete`,
  `reload_domains`) sont routées au propriétaire : il valide, swap atomique
  (`version++`), réécrit son `domains.toml`, diffuse le snapshot ; en cluster,
  `reload-all` / `systemctl reload` relit le fichier **du propriétaire** et
  diffuse ;
- au `nodeup`, les nœuds échangent leur version et adoptent le maximum ;
- le chemin de lecture (`Domains.current/0` → `Router.resolve/2`, preflight,
  `ModuleSupervisor` pour le bloc registrar) est inchangé : snapshot local.

### R7 — files d'attente : le service queue propriétaire tient le store

- les commandes `queue create/update/delete/member …` arrivent sur le nœud du
  kelictl et sont routées au service queue propriétaire (R5 : `handle_control/2`
  tourne sur le propriétaire grâce à la référence cluster) ;
- le propriétaire applique, persiste sur son `queue_file` (backing), diffuse
  l'ensemble des files versionné à tous les nœuds ;
- chaque nœud garde la copie en mémoire dans son service local (lectures :
  `queues/1`, `queue_declared?` de `peer/2`, contrôle en lecture) ; au boot,
  restauration du fichier local puis adoption du snapshot diffusé au premier
  contact avec le propriétaire ;
- `purge_domain/1` (appelé par le core sur `domain delete`) s'exécute sur tous
  les nœuds (R3) : chacun purge ses files/membres locaux.

*Preuves* : mono-nœud, suites `Domains`/queue vertes sans modification (le
fichier local EST le stockage). Cluster simulé (registre + deux nœuds mockés) :
écriture sur le non-owner → snapshot diffusé → lu sur l'autre nœud ; boot
avec versions divergentes → adoption du max.

---

## 7. Démarrage du cluster — quelle configuration prend la main

### 7.1 Boot d'un nœud (inchangé en mono-nœud)

1. `config.toml` **local** (infra : listeners, modules, pool média, `[cluster]`)
   est lu et validé comme aujourd'hui — restart-only, **jamais fusionné** entre
   nœuds ;
2. l'arbre de supervision habituel (`Kelix.Application`) démarre :
   `Kelix.Config` → registres SIP → **`Kelix.Cluster`** (R1 : se connecte aux
   peers déclarés d'`[cluster]`, cookie/epmd déjà en place) → stores →
   modules → … → listeners **last** ;
3. `domains.toml` et `queues.json` **locaux** sont chargés comme aujourd'hui :
   ce sont le **dernier état connu** (boot seed), pas une seconde source en
   cluster ;
4. en cluster, la gate des listeners (`Kelix.Listener.Supervisor.close_gate` /
   `mark_listening`) s'ouvre **après la première réconciliation cluster** (ou
   un timeout de 5 s) : un nœud qui rejoint n'accepte pas de trafic SIP avec
   une configuration potentiellement périmée. Sans peer configuré, la gate
   s'ouvre immédiatement — 1.x bit-identique.

### 7.2 Connexion des peers

- `[cluster]` déclare les peers (`name` + adresse `sip`) ; la connexion Erlang
  étant transitive, une **liste seed** (un nœud commun) suffit, mais une liste
  symétrique est recommandée ;
- à chaque `nodeup`, `Kelix.Cluster` déclenche : échange des versions de config
  et réconciliation (§7.3), ré-élection des propriétaires `register_unique`
  (§7.4), full-sync de la présence (§7.5) ;
- à chaque `nodedown` : nettoyage des entrées de l'index AOR→nœud publiées par
  ce nœud (R8) et ré-élection des propriétaires.

### 7.3 Quelle conf prend la main — règle de réconciliation

- **`config.toml`** : local, jamais fusionné (infrastructure du nœud) ;
- **`[cluster]`** : local ; la connectivité découverte est transitive ;
- **`domains.toml` / `queues.json`** (R7/R11) : un seul écrivain, le
  propriétaire. Règle : **la version maximale gagne** ; à version égale,
  tie-break déterministe par **nom de nœud** (ordre lexicographique). Le nœud
  perdant applique le snapshot gagnant par le swap atomique du hot-reload
  existant ; son fichier local est réécrit au prochain persist du propriétaire ;
- **quorum d'écriture** : une écriture de configuration n'est acceptée que si le
  propriétaire voit une **majorité des peers déclarés**
  (`nodes/0 ≥ (peers + 1) / 2`), sinon `503 no quorum`. Pendant un netsplit,
  le côté minoritaire refuse donc les écritures : pas de split-brain, rien à
  réconcilier au heal hormis la version max ;
- une édition manuelle du fichier sur un non-owner diverge et est écrasée au
  prochain snapshot du propriétaire (§6, point ouvert §15.9).

### 7.4 Ré-élection des propriétaires de l'état partagé (R4–R5)

- `register_unique/2` (`:global` ou `:pg`, point ouvert §15.1) : à la perte du
  propriétaire, un autre nœud reprend le nom ; le nouveau propriétaire démarre les
  `Server` des files, qui **libèrent d'abord les réservations orphelines**
  (`Agents.release_reservations/1` à l'`init` du serveur — déjà en place) et
  repartent **à froid** (ctx de politique re-seedé — sémantique « crash du
  serveur » documentée) ;
- les appels en attente du nœud perdu tombent avec leurs scénarios (le
  serveur les monitorait à distance : le DOWN arrive, la place et la réservation
  partent avec) ;
- `whereis`/`lookup_unique` résolvent désormais le nouveau pid : aucun
  changement côté appelants.

### 7.5 Reconnexion : index registrar et présence

- **index AOR→nœud** (R8) : au `nodedown`, les entrées publiées par le nœud
  parti sont nettoyées ; au boot d'un nœud, son registrar re-publie ses bindings
  (au premier `save` et au sweep) ;
- **présence** (R9) : au `nodeup`, chaque nœud pousse son état complet vers le
  nouveau venu et réciproquement — le même pattern que le resync de
  `DialogState` à son redémarrage ; la réplication des reports (fan-out sans
  re-diffusion) fait converger l'union. En mono-nœud, aucun échange.

### 7.6 Récapitulatif « qui gagne »

| Objet | Au boot | Au `nodeup` | Pendant un netsplit |
|---|---|---|---|
| `config.toml`, `[cluster]` | local, jamais fusionné | inchangé | inchangé |
| `domains.toml` | dernier état connu local | version max du propriétaire R11 (tie-break : nom de nœud) | écriture refusée sans majorité (503 no quorum) ; au heal, version max |
| `queues.json` | idem | idem via le service queue propriétaire (R5/R7) | idem |
| propriétaire `Server`/`Agents`/service | élu via `register_unique` | ré-élu au `nodedown`, repart à froid (réservations orphelines libérées) | un seul propriétaire par partition ; au heal, un seul gagnant, version max pour la config |
| index AOR→nœud (R8) | publié au boot par le registrar local | nettoyé au `nodedown`, re-publié au boot | le nœud de l'AOR reste la source |
| présence (R9) | état local | full-sync au `nodeup`, puis reports répliqués | chaque côté garde son union ; au heal, full-sync + fan-out, union convergée |
| état runtime de la file (attente, réservations, ctx) | vide (recréé à froid) | perdu avec le propriétaire, recréé par le nouveau | idem |

---

## 8. R8 — le registrar devient réparti

Aujourd'hui les bindings vivent dans un ETS **privé par nœud**
(`:kelix_usrloc_#{domain}`, `registrar.ex:1117`), avec leur flow (pid de
transport local) et leur `expires_at`. En 2.0 :

- **index cluster** : à chaque `save`/unregister/expiry, le registrar publie
  `{aor → node()}` dans `Kelix.Cluster` (registre clé→valeur cluster-wide,
  nettoyé au `nodedown` du nœud publié). Nouvelle facade
  `Registrar.binding_owner(aor) :: node() | nil` — lecture locale de l'index ;
  en 1.x l'index ne contient que soi, `binding_owner` rend toujours `node()` ou
  nil.
- **`targets_aor/1` reste une lecture locale** : on ne numérote jamais une
  flow distante. Le nœud qui doit appeler un AOR d'un autre nœud le fait **en
  SIP** (R10).
- **réplication optionnelle de l'usrloc** (lot séparé) : chaque nœud miroite
  les bindings de tout le cluster (feed d'événements save/unregister diffusé par
  R1) pour que les lectures (`registrations list`, `bindings/2`) répondent
  localement partout. Optionnel : l'index suffit pour la répartition.
- les bindings gardent leur flow **locale** ; c'est le nœud d'enregistrement qui
  sait les numéroter (son transport écrit sur sa socket).

## 9. R9 — le serveur de présence devient réparti

Aujourd'hui `Kelix.Mod.Presence` tient son état en mémoire, par nœud ; un agent
enregistré sur B publie sur B, et A ne le voit pas. En 2.0 :

- **réplication des reports** : quand un report entre sur un nœud
  (`report/5`, PUBLISH, ou un module local — registrar, dialog_state, queue), ce
  nœud l'applique localement, notifie **ses** watchers locaux (comportement
  actuel), et le **diffuse aux peers** (`Kelix.Cluster.call_all` sur le module
  presence, avec un marqueur « répliqué »). Chaque peer applique l'état,
  notifie ses propres watchers, et **ne re-diffuse pas** — pas de boucle, pas
  de NOTIFY en double (chaque nœud ne notifie que ses watchers à lui) ;
- **mêmes règles pour les événements d'enregistrement** : l'open par device
  publié à l'enregistrement (`registration_changed`) suit le même chemin de
  diffusion ;
- **withdraw on death** : le reporter est monitoré par le nœud d'entrée du
  report ; sa mort déclenche le withdraw, diffusé de la même façon ;
- **lectures locales sur l'union** : `state_of/2`, `presentity/2`,
  `subscribe_presentities/2` répondent depuis l'état local, qui contient
  maintenant les documents de tout le cluster — la table `Agents` du
  propriétaire de la file lit donc la présence de tous les agents localement
  (R6 n'est plus nécessaire pour la présence) ;
- en 1.x (`nodes/0 == [self]`), la diffusion ne touche que soi : comportement
  bit-identique.

## 10. R10 — le cas de l'appel : forward SIP vers le nœud de l'agent

Quand le serveur de la file (propriétaire, R4–R5) a choisi un agent, il regarde
l'index registrar (R8) :

- **binding local** → cible = le rung des contacts locaux (`targets_aor/1`),
  flow locale, stamp `aor:` comme aujourd'hui — inchangé ;
- **binding sur un autre nœud C** (`binding_owner(aor) == C`) → cible =
  `%SIP.Uri{userpart, domain, destip, destport, destproto}` construite depuis
  l'AOR de l'agent + l'adresse `sip` de C déclarée dans `[cluster]`
  (`Kelix.Cluster.node_sip_uri(C)`), avec `aor: nil` (pas de stamp sur le leg
  d'entrée : l'occupancy est rapportée par le leg de C, qui l'estampille — sinon
  double compte dans la table `Agents`). Le mécanisme de routage existe déjà :
  `SIP.Resolver.resolve/2` (`when is_tuple(uri.destip)`) utilise la dest
  estampée sans DNS ; `ruri: :peer` garde `user@domaine` comme R-URI sur le fil.
  **Aucun changement framework** ; preuve : un test dans
  `b2bua_provider_test.exs` (provider rendant une cible AOR estampée → requête
  envoyée à cette adresse, R-URI = AOR).

Le nœud d'entrée numérote cette cible : l'INVITE part en SIP vers C avec le
R-URI `sip:alice@example.com`. C route normalement (`Kelix.Router` → domaine
`example.com` → plan de numérotation → `direct-call.exs` →
`Registrar.targets/2` **local** → contacts locaux d'alice, flow locale). Pas de
boucle : le R-URI est le domaine des users, jamais le domaine ACD. Le 200 de C
remonte, le pont se fait sur le nœud d'entrée ; `attempt_ended` remonte au
propriétaire de la file, la réservation est libérée sur la table unique.

**La SBB `queue/1` et les scénarios de référence ne changent pas** : la chasse
numérote la cible rendue par le provider, qu'elle soit contact local ou AOR
routé vers un pair. (Le chaînage de scénario « sur `:empty` » étudié
précédemment reste une variante sans état partagé — elle n'est pas nécessaire
ici.)

```
INVITE sip:support@acd.example.com → nœud A → acd.exs sur A → Queue.SBB.queue()
  → provider {Kelix.Mod.Queue, {acd.example.com, "support"}} → Server.whereis → propriétaire B
  → B : policy.choose(calls de TOUT le cluster, agents vus partout grâce à R8–R9)
    → réserve sur Agents (unique, B) : owner {key, call}
    → index registrar : alice → nœud C ; [cluster] : C → sip:10.0.0.3:5060
    → binding local ? non → cible = sip:alice@example.com estampée dest 10.0.0.3:5060, aor: nil
  → A numérote la cible : INVITE R-URI sip:alice@example.com → 10.0.0.3:5060
  → C : Router (example.com) → direct-call.exs → Registrar.targets LOCAL
    → sonnerie des contacts locaux d'alice (flow locale)
  → 200 de C → A bridge ; attempt_ended → B ; wrap-up sur la ligne d'alice (Agents B)
```

---

## 11. Contrat avec kelescope — administrer le cluster sans couture (modification future)

Aujourd'hui, le contrat kelescope (les fonctions `Kelix.Control.subscribe_*`
et les tags de push documentés dans DESIGN-KELIXIP.md §11.1) est **par nœud** :
kelescope s'abonne à un nœud (le pid abonné peut être distant — « clustered
kelescope » déjà supporté, `control.ex`), et chaque commande vise un nœud
(`kelictl` RPC un nœud). En 2.0, le contrat évolue de façon **additive et
rétrocompatible** pour que kelescope administre le cluster comme un seul
objet, sans couture.

### Principes du contrat

- **Règle de tolérance déjà posée** (DESIGN-KELIXIP.md §11.1) : « tout est
  donnée simple et traverse la distribution telle quelle ; un nœud plus ancien
  n'envoie pas le champ ». kelescope traite donc l'absence de champ : un
  cluster en rolling upgrade (un nœud plus ancien) dégrade gracieusement —
  pas de champ `node` = nœud unique/inconnu ;
- **nouveaux champs optionnels** sur les lignes existantes : `node:` (le
  nœud qui répond / possède la ressource), `owner:` (pour une file, le nœud
  propriétaire de son serveur, R4–R5) ;
- **nouveau tag de push** : `{:kelix_cluster, {:upsert, node_row}}` /
  `{:remove, node}` à chaque `nodeup`/`nodedown`, snapshot à l'abonnement,
  émis depuis `Kelix.Cluster` (R1).

### Vue cluster — s'abonner une fois, tout voir

- `subscribe_cluster(pid)` → snapshot des nœuds (name, adresse `sip`
  déclarée, version, uptime, appels actifs) puis push `nodeup`/`nodedown` ;
- `subscribe_monitor/1` : les lignes de scénario portent `node:` ; en mode
  cluster l'abonnement **agrège tous les nœuds** (chacun pousse ses lignes
  taguées) — kelescope voit tous les scénarios du cluster, filtrable par nœud ;
- `subscribe_queues/2` : la ligne d'une file porte `owner:` (R4–R5) — la vue
  live montre chaque file **une fois**, avec son propriétaire, et sa liste
  d'attente vue par ce propriétaire ;
- compteurs de domaine : `{:kelix_domain_counter, domain, :active_calls, n}`
  complété par le total cluster (somme des nœuds) ;
- registrations / présence / dialogs : chaque nœud répond localement sur
  l'union (R8–R9) ; un `subscribe_*_cluster` optionnel interroge tous les nœuds
  et pousse le merge (les lignes portent `node:`).

### Commandes sans couture

- kelescope envoie la commande à **un nœud quelconque** ; `Kelix.Control`
  la route : écriture de configuration → propriétaire (R7/R11, avec le
  quorum §7.3) ; commande d'état partagé → propriétaire (R5) ; lecture →
  locale ou fan-out (R3). La réponse porte `node:` (le nœud qui a répondu) ;
- `kelictl` gagne `--node <name>` / `--all` : mêmes commandes, mêmes codes de
  sortie, aucune commande nouvelle à apprendre ;
- un refus de quorum (`503 no quorum`, §7.3) est remonté tel quel à kelescope
  avec sa raison.

### Lot

| Lot | Contenu | Preuve |
|---|---|---|
| R12 | contrat kelescope cluster : champs `node:`/`owner:`, tag `{:kelix_cluster, …}`, `subscribe_cluster/1`, abonnements agrégés, routage des commandes (R3) + `kelictl --node/--all` | tests de contrat côté serveur : forme des lignes et des push, tolérance au champ absent (nœud « ancien ») |

Kelescope vit hors de ce dépôt ; seuls le contrat (`Kelix.Control` + tags de
push) et ses tests serveur sont ici.

---

## 12. Perte d'un nœud — comportement attendu (analyse)

**Position retenue pour la v1 : la coupure des appels traités par le nœud
tombé est acceptée.** Un nœud est une unité de panne : ses legs, ses scénarios,
son média tombent avec lui. Ce qui compte est que le cluster **converge sans
intervention** et que les ressources redeviennent disponibles ailleurs.

### 12.1 Ce qui tombe avec le nœud X

- les instances de scénarios sur X (`InstancePool`) : leurs dialogs meurent, les
  peers reçoivent l'erreur de transport / le timeout SIP ;
- les legs A→X et X→C coupés des deux côtés ;
- si X était propriétaire : service queue, table `Agents` + réservations,
  serveurs de file, ctx de politique ;
- les bindings usrloc de X et leurs flows de transport ;
- les états de présence publiés sur X ;
- l'exemplaire local de la configuration (dernier état connu, pas une source).

### 12.2 Ce qui converge, et comment — par composant

| Composant | Au `nodedown` de X | Reprise |
|---|---|---|
| appels en cours sur X | **coupés — accepté en v1** | — |
| appels en attente dont le scénario tourne sur X | tombent avec X (accepté) | — |
| appels en attente sur un autre nœud A, owner = X | le poll vers X échoue (`provider_down` → `:exhausted` → 480), ou **re-attachement** au nouvel owner si `whereis/1` est re-résolu à chaque poll (R4) | ré-élection du propriétaire (§7.4), la file repart à froid |
| réservations | la table ETS de X est perdue avec X ; recréée vide sur le nouvel owner ; `Agents.release_reservations/1` à l'`init` couvre le redémarrage sur le même nœud | — |
| propriétaire `Server`/`Agents`/service | ré-élection `register_unique` (§7.4) | le nouveau propriétaire démarre les serveurs, libère les réservations orphelines, ctx re-seedé (froid) |
| configuration (domaines, files) | inchangée sur les autres nœuds (snapshot local) | quorum : pas d'écriture sans majorité (§7.3) ; au heal, version max gagne ; le nouvel owner persiste sur son fichier |
| index AOR→nœud (R8) | entrées publiées par X **nettoyées au `nodedown`** | re-publiées au re-REGISTER / au sweep du registrar |
| présence (R9) | règle ajoutée : au `nodedown` de X, chaque nœud **purge les états dont l'origine est X** (le report répliqué porte l'origine) | re-répliqués quand les agents re-publient / re-REGISTER |
| agents enregistrés sur X | bindings et flows perdus, index nettoyé, présence purgée | re-REGISTER (expiry / keepalive) vers un nœud survivant → re-login (autologin) ou re-SUBSCRIBE ; présence re-répliquée (R9) |
| flux dialog de X | mort avec X ; chaque nœud ne gardait que ses propres dialogs | le reconcile de `Agents` (R6) se réabonne aux nœuds restants |
| kelescope | `{:kelix_cluster, {:remove, node}}` (R12) | commandes re-routées vers les survivants |
| média (MCU) | les appels médiatisés par X tombent avec X (accepté) | le pool des survivants re-probe ses serveurs |

### 12.3 Règles déclenchées par `Kelix.Cluster` au `nodedown`

1. nettoyage de l'index AOR→nœud des entrées publiées par X (R8) ;
2. purge des états de présence d'origine X sur chaque nœud (R9) ;
3. ré-élection des propriétaires `register_unique` (§7.4) ;
4. retrait de la ligne nœud côté kelescope (R12) ;
5. blocage des écritures de config sans majorité → `503 no quorum` (§7.3).

### 12.4 Piste d'amélioration (hors v1)

La coupure d'appel est acceptée **en v1**. Améliorations possibles en 2.x :
re-hunt de la chasse quand la cible distante tombe (le leg A→C échoue →
`attempt_ended` → agent suivant — mécanique déjà en place côté framework) ;
session timers RFC 4028 côté survivant pour re-établir un leg terminal ; survie
des appels de file via re-attachement au nouvel owner (§12.2 ligne 3).

### 12.5 Preuves (2.0, tests à deux VM, `:peer`)

- tuer le propriétaire → ré-élection, réservations orphelines libérées, la
  file repart à froid, un nouvel appel est servi ;
- tuer le nœud d'un agent → index nettoyé, agent indisponible, l'appel
  suivant part vers un autre agent ;
- netsplit → écriture refusée `503 no quorum` côté minoritaire ; au heal,
  version max adoptée ;
- appel en cours sur le nœud tué → coupé (accepté), le cluster continue de
  servir.

---

## 13. Lots et preuves

| Lot | Contenu | Preuve isolée |
|---|---|---|
| R1 | core : `Kelix.Cluster`, `[cluster]` (+ `sip` des peers), registre clé→valeur, `status` | tests config + membership + registre, cluster d'un nœud |
| R2 | core : contrat `register_unique` dans `Kelix.Module` | module de test, `safe_call` par référence cluster |
| R3 | core : `nodes/0` + fan-out `call_all` dans le contrôle | `status`, `call_all` local |
| R4 | queue : `whereis/1` cluster-aware, propriétaire unique par file | suite queue verte + test fausse référence cluster |
| R5 | queue : service + `Agents` uniques, `service/0` | suite queue verte + test unicité |
| R6 | queue : flux dialog des tous les nœuds | test abonnement × nœuds simulés |
| R7 | queue : stockage réparti des files — service queue propriétaire, snapshot versionné diffusé, `queue_file` local = secours (§6) | suite queue/contrôle verte + test cluster simulé (écriture sur non-owner → snapshot lu ailleurs) |
| R11 | core : stockage réparti des domaines — `Kelix.Domains` propriétaire (`:kelix_domains_store`), snapshot versionné diffusé, `domains.toml` local = secours (§6) | suite Domains verte + test cluster simulé + adoption du max au boot |
| R8 | registrar : index AOR → nœud, `binding_owner/1`, réplication usrloc optionnelle | tests avec entrée cluster simulée ; mono-nœud inchangé |
| R9 | présence : reports répliqués (fan-out sans re-diffusion), withdraw diffusé, lectures locales sur l'union | tests présence + test répliqué à 2 nœuds simulés ; mono-nœud inchangé |
| R10 | appel : `serve/6` rend contact local ou AOR estampé du nœud de l'agent ; test framework de la cible estampée | test `b2bua_provider_test.exs` + test `serve` avec index simulé |
| R12 | contrat kelescope cluster (§11) : `node:`/`owner:`, `{:kelix_cluster, …}`, abonnements agrégés, routage des commandes + `kelictl --node/--all` | tests de contrat serveur (formes des lignes/push, champ absent toléré) |

R1–R3 = socle core. R4–R5 = la file a un propriétaire unique « en dur ».
R6–R9 = la donnée (dialogs, bindings, présence) est visible du propriétaire
depuis tous les nœuds. R7/R11 = la configuration métier (files, domaines) est
un stockage réparti à propriétaire unique. R10 = le leg d'appel vers un agent
distant est un appel SIP. Aucun lot ne branche de vrais peers en 1.x ; les tests
à deux VM (`:peer`) arrivent avec 2.0.

---

## 14. Ce qui n'est PAS fait maintenant

- aucune connexion réelle entre nœuds en 1.x, aucun test distribué à deux VM ;
- pas de mécanisme d'élection avancé au-delà de `register_unique` (`:global` vs
  `:pg` tranché en 2.0) ;
- pas de réplication CRDT : état partagé = propriétaire unique ; donnée =
  index + réplication de présence ;
- la réplication complète de l'usrloc (R8, optionnel) n'est pas retenue pour
  la v1 de la répartition — l'index AOR → nœud suffit ;
- pas de stockage réparti en 1.x : mono-nœud, le fichier local EST le stockage
  (R7/R11 n'ont un propriétaire unique que quand des peers sont connectés) ;
- `config.toml` et les autres stores (mcu, sip_servers, debug_triggers)
  restent par nœud / fichier en v1 de la répartition ;
- pas de label `node=` sur les métriques Prometheus en v1 (le `node:` du
  contrat kelescope R12 suffit pour distinguer les nœuds dans la console).

---

## 15. Points ouverts à trancher en 2.0

1. **Mécanisme d'unicité** : `:global` (re-registration auto au `nodedown`) ou
   `:pg` + élection explicite ? Ré-attribution la plus rapide d'un
   `{:queue_server, key}` ?
2. **Owner d'une réservation** : `{key, call}` — `call` est une référence mintée
   par le scénario du nœud d'entrée (unique par nœud) : épaissir en
   `{node(), call}` pour être sûr cluster-wide ?
3. **Réplication de présence : fan-out vs propriétaire par ressource**
   (hash du resource → nœud) — la v1 retient le fan-out (présence petite,
   lecture-heavy) ; le NOTIFY reste local au nœud des watchers.
4. **Réplication usrloc** : feed d'événements (save/unregister) diffusé, chaque
   nœud miroite — ou index seul ? (index retenu pour v1, réplication pour les
   lectures globales type `registrations list` cluster).
5. **Adresse SIP d'un peer** : une seule adresse `sip` par peer dans `[cluster]`,
   ou une liste (plusieurs `[[listen]]`) avec choix par profil réseau ?
6. **Stamp `aor:` des cibles distantes** : R10 pose `aor: nil` (l'occupancy est
   rapportée par le nœud de l'agent) — à confirmer en test deux nœuds que la
   ligne de l'agent ne double-compte pas.
7. **Perte du propriétaire** : réservations et ctx de politique perdus,
   ré-éllection (R1) ; les appels en attente du nœud perdu tombent avec leurs
   scénarios (leur DOWN libère via le monitor distant) — même sémantique que le
   crash mono-nœud (`acd-politiques-prio-variables.md` §6).
8. **Comportement au `nodedown` (§12)** : la règle « purge des états de présence
   d'origine X au `nodedown` » et le re-attachement des appels en attente au
   nouvel owner sont à valider en test à deux VM.
9. **Login d'un agent** : par nœud d'enregistrement (REGISTER/autologin) ;
   pour le vecteur SUBSCRIBE, le déploiement pince le SUBSCRIBE vers le nœud de
   l'agent (sinon la présence répliquée montrera l'agent connecté sur le nœud
   du SUBSCRIBE mais absent du nœud d'enregistrement — règle de déploiement).
10. **Édition manuelle des fichiers de configuration en cluster** (R7/R11) :
   un `domains.toml`/`queues.json` édité à la main sur un non-owner diverge
   et est écrasé au prochain snapshot du propriétaire — le documenter, et
   décider si `kelictl` refuse une édition fichier quand le cluster est formé.
11. **Stockage de la configuration dans la SQL externe partagée** (alternative
    à R7/R11, §6) : viable pour les déploiements qui ont déjà la base
    (registrar exige `auth_db`), mais le boot resterait sur les fichiers
    locaux — la DB ne serait qu'une couche de distribution. À creuser si le
    propriétaire unique + snapshot se révèle pénible en exploitation (netsplit,
    perte du propriétaire entre deux écritures).
12. **Règles de démarrage (§7)** : quorum d'écriture = majorité des peers
    déclarés ; tie-break à version égale = nom de nœud lexicographique ; la
    gate des listeners attend la première réconciliation en cluster (timeout
    5 s). À valider en test à deux VM en 2.0.

---

## 16. Invariants

1. **Un objet à état partagé a un propriétaire unique par cluster**
   (`register_unique`), résolu par `whereis`/`lookup_unique` — jamais par un
   registre local en dur (R4, R5).
2. **La donnée est répartie, pas possédée** : index AOR → nœud (R8), reports
   de présence répliqués sans re-diffusion (R9) ; lectures locales partout.
3. **Un leg d'appel vers un agent distant est un appel SIP vers le nœud de
   l'agent** (R10) : aucune flow/port de transport ne traverse les nœuds.
4. **Legs, instances, média, métriques restent par nœud** : un appel n'est jamais
   déplacé d'un nœud à l'autre.
5. **La configuration métier (domaines, files) vit dans un stockage réparti à
   propriétaire unique** (R7, R11) : l'écriture est routée au propriétaire,
   qui applique atomiquement, persiste sur son fichier local et diffuse le
   snapshot versionné ; chaque nœud applique le snapshot reçu et répond
   localement. Au démarrage du cluster, **c'est la version maximale qui prend la
   main** (tie-break : nom de nœud), les écritures exigeant la majorité des
   peers (§7) ; le fichier local n'est que le **dernier état connu au boot**,
   jamais une seconde source. **Jamais d'état runtime dans ce stockage**
   (invariant 5 de DESIGN-ACD.md, partie « pas d'état runtime » préservée).
6. **En 1.x (cluster d'un nœud), rien ne change** : chaque lot a un
   comportement bit-identique à l'actuel, les suites existantes passent sans
   modification.
