# acd-reparti.md — répartir une même file sur plusieurs instances, par les scénarios seuls (préparation de kelixip 2.0)

**Status : plan, rien n'est encore construit. Décision retenue : aucun changement
ni dans le core (`apps/kelixip`) ni dans le module queue (`apps/kelix_modules`) —
seuls les scénarios de référence (`apps/kelixip/scripts/acd*.exs`) sont modifiés.**
La répartition d'une file sur deux (ou n) instances kelixip se fait par
**chaînage SIP entre les scénarios**, pas par un état partagé. Design de la
file : [DESIGN-ACD.md](DESIGN-ACD.md) (§1 « Not in 1.10.0 » : *queues shared
across nodes … planned for 2.0.0*) ; plan de construction :
[acd-plan.md](acd-plan.md) ; contrat des politiques :
[acd-politiques-prio-variables.md](acd-politiques-prio-variables.md).

---

## 1. Objectif et modèle retenu

En 2.0, deux (ou n) instances kelixip servent **la même file** `support@acd.example.com`.
Chaque instance reste un kelixip **autonome et complet** : son propre module
queue, son propre `queues.json` (identique sur tous les nœuds, poussé par la
gestion de config), sa propre table d'agents, ses propres flux présence/dialog —
rien n'est partagé. La répartition se joue **au niveau de l'appel, en SIP** :

- un INVITE pour la file arrive sur n'importe quel nœud (DNS SRV, load balancer) ;
- le scénario de ce nœud consulte la file **locale** (`Kelix.Mod.Queue.peer/2`) :
  - un membre est connecté localement (`:ok`) → la chasse a lieu localement,
    exactement comme aujourd'hui (comportement inchangé) ;
  - aucun membre connecté localement (`:empty`, `join_empty` false) → le scénario
    **forward l'INVITE en SIP au nœud pair** : cible = l'URI de la file
    `sip:support@acd.example.com` estampée de l'adresse SIP du pair
    (`destip`/`destport`/`destproto`), R-URI inchangé sur le fil. Le nœud pair
    reçoit un INVITE ordinaire pour son domaine ACD, spawn le même scénario et
    chasse avec **ses** agents locaux.
- boucle interdite : un en-tête de chemin (`X-Kelixip-Queue-Path`) est accumulé
  à chaque saut ; un nœud qui s'y trouve déjà répond **482 Loop Detected**.

**Granularité, posée honnêtement** : la répartition est au niveau du **nœud**,
décidée à l'entrée sur `:empty`. Ce n'est PAS une liste d'attente partagée :
une fois chaîné, l'appel appartient entièrement au nœud qui le chasse (sa file,
ses réservations, son ctx de politique sont locaux et cohérents). Un appel qui
attend sur le nœud A n'est pas visible sur B, et ne sera pas « déplacé ».

---

## 2. Pourquoi aucun changement core/module ne suffit — réanalyse

Tout l'état reste par nœud, **par conception** cette fois :

| Composant | Comportement en 2.0 (scénarios seuls) |
|---|---|
| `Registry.SIP.*`, `Kelix.Domains`, `InstancePool`, `FSL.Monitor`, `MediaPool`, métriques | inchangés, locaux |
| `Kelix.ModuleRegistry` | inchangé, local |
| registrar (usrloc ETS par nœud) | inchangé, local — chaque nœud ne résout que ses propres bindings |
| `Kelix.Mod.Presence`, `Kelix.Mod.DialogState` | inchangés, locaux — chaque nœud ne voit que ses propres agents |
| `Kelix.Mod.Queue` (service, serveurs, `Agents` + réservations) | **inchangé, local** — chaque nœud a sa file complète et cohérente |
| définitions (`queues.json` par nœud) | inchangé — fichier identique poussé par la gestion de config sur chaque nœud |
| `Kelix.Control` / kelictl | inchangé — on opère chaque nœud séparément (déjà le cas) |

Et les mécanismes nécessaires existent **déjà**, sans toucher au core ni au
module ni au framework :

- **cible estampée de sa destination** : `%SIP.Uri{}` porte
  `destip`/`destport`/`destproto` (marques de routage, jamais sérialisées) ;
  `SIP.Resolver.resolve/2` a une clause `when is_tuple(uri.destip)` qui les
  utilise telles quelles, sans DNS. Un scénario construit donc
  `%SIP.B2bua.Peer{uris: [%SIP.Uri{userpart: slug, domain: acd_domain, destip: …,
  destport: …, destproto: …}], fork: :none}` et fait `b2bua_forward(req, peer, …)` :
  avec `ruri: :peer` (défaut), le R-URI sur le fil reste `sip:support@acd.example.com`
  et la requête est envoyée à l'adresse du pair — c'est le même mécanisme qu'un
  contact de registrar, qui porte sa flow ;
- **en-tête personnalisé** : les en-têtes sont des clés string de la map
  requête ; `SIP.Msg.Ops.update_sip_msg(req, {"X-Kelixip-Queue-Path", "…"})` pose
  l'en-tête, `Map.get(req, "X-Kelixip-Queue-Path")` le relit, et
  `prepare_forwarded_request/2` ne droppe que `@b2bua_dropped_fields` —
  l'en-tête de chemin **survit au forward** ;
- **décision de chaînage propre** : `Kelix.Mod.Queue.peer/2` répond `:empty` avant
  qu'aucun leg existe — le scénario peut décider d'envoyer l'appel ailleurs sans
  laisser la SBB répondre 480 ;
- **482 Loop Detected** est une réponse standard (table des reason phrases de
  `SIPMsgOps`) ;
- **domaine ACD servi sur chaque nœud** (même `domains.toml`) : l'INVITE chaîné
  est routé normalement sur le nœud pair vers le même script ;
- **`Max-Forwards`** est décrémenté à chaque forward par
  `prepare_forwarded_request/2` (défaut 70) — largement suffisant pour
  quelques sauts.

Le nœud est déjà distribué (`RELEASE_DISTRIBUTION=name`, `rel/env.sh.eex`) mais
ça ne sert ici à rien de plus que le RPC de `kelictl` : **aucun pid ne traverse
les nœuds pour la répartition**, seuls des messages SIP entre les deux kelixip.

---

## 3. Les changements — scénarios de référence uniquement

Fichiers : `apps/kelixip/scripts/acd.exs` (forme ringback), `acd-media.exs`
(média d'attente), `queue-with-auth.exs`. La SBB `Queue.SBB.queue()` est
**inchangée** : la chasse locale reste exactement le bloc d'aujourd'hui. Ce qui
change est autour : le pré-contrôle et le chaînage.

### S1 — `acd.exs` : chaînage sur `:empty`

- Nouvel attribut du script : `@peers ["sip:10.0.0.3:5060;transport=tcp", …]` —
  les adresses SIP des nœuds pairs (déploiement, déclarées **dans le script** :
  aucun changement de `config.toml`), plus `@self_sip "sip:10.0.0.2:5060"` (l'adresse
  SIP de ce nœud, pour l'en-tête de chemin). `@peers == []` (défaut) →
  comportement bit-identique à aujourd'hui, mono-nœud.
- À l'entrée de l'INVITE (avant tout forward) : lire
  `Map.get(req, "X-Kelixip-Queue-Path")` ; si `@self_sip` y figure →
  `b2bua_reply(req, 482, "Loop Detected")` + fin de scénario.
- Pré-contrôle : `case Kelix.Mod.Queue.peer(sip_ctx, slug)` —
  - `{:ok, _}` → `Queue.SBB.queue()` comme aujourd'hui (chasse locale, inchangée) ;
  - `{:error, :empty}` → chaînage : premier pair de `@peers` non déjà dans le
    chemin ; construire la cible estampée
    (`%SIP.Uri{userpart: slug, domain: ctx_get(:domain), destip: ip, destport: port,
    destproto: proto}` parsés de l'URI du peer), poser l'en-tête de chemin
    (`visited ++ [@self_sip]`), et `b2bua_forward(req2, %SIP.B2bua.Peer{uris: [cible],
    fork: :none, notify_progress: true}, false)` ;
  - `{:error, :unknown_queue}` → 404 comme aujourd'hui ; `{:error, :down}` → 503.
- La marche du leg chaîné est un `call/1` de `SBB.Call` (comme
  `direct-call.exs` : `use SBB.Call`, `call(args: %{peer: peer, request: req2})`) —
  la SBB queue n'intervient pas sur ce leg :
  - `{:call, :connected, _}` → `goto(connected)` + `bridge()`, comme aujourd'hui ;
  - `{:call, :rejected, %{code: code}}` avec code 480/404/482/503/603 (le pair
    n'a pas pu servir : sa file vide chaînée plus loin a abouti à un refus, ou
    boucle détectée) → essayer le **pair suivant** non visité ; plus de pair →
    480 au caller ;
  - `{:call, :cancelled, _}` / caller gone → comme aujourd'hui.
- Le nœud pair exécute le même script : il reçoit l'INVITE pour
  `sip:support@acd.example.com`, saute le chaînage (path) s'il s'y trouve, sinon
  pré-contrôle local et chasse locale ou chaînage vers son pair suivant. La
  profondeur est bornée par la liste des pairs et l'en-tête de chemin.

### S2 — `acd-media.exs` et `queue-with-auth.exs`

- Même pré-contrôle et même chaînage. Pour `acd-media.exs` : le 183 + prompt
  est sur le leg caller du nœud d'entrée ; le leg chaîné A→B est du SIP
  ordinaire, le scénario de B refait sa propre chasse (et éventuellement son
  propre 183 vers A — chaînage B2BUA classique). Le média hairpin à travers les
  MCU des nœuds traversés est documenté ; en `media: false` le SDP est relayé de
  bout en bout (caller ↔ agent) et le chaînage n'ajoute aucun saut média.
- `queue-with-auth.exs` : l'authentification du caller a lieu sur le nœud
  d'entrée avant le chaînage (inchangé) ; le pair ne re-challenge pas (le
  forward B2BUA ne porte pas les credentials — déploiement : le domaine ACD des
  nœuds pairs est en `none`/même realm de confiance, note de déploiement).

### S3 — contrat de déploiement (documentation, aucun code)

- `domains.toml` identique sur tous les nœuds : le domaine ACD servi partout
  avec le script chaînant, plus le domaine des users avec une règle catch-all
  `[[domain.call]] default = true, script = "direct-call.exs"` (pour la sonnerie
  locale des agents) ;
- `queues.json` identique poussé par la gestion de config : mêmes files, mêmes
  membres déclarés sur chaque nœud ;
- login par nœud : vecteur `autologin` (REGISTER) naturellement accroché au
  nœud d'enregistrement ; pour le vecteur SUBSCRIBE, le déploiement pince le
  SUBSCRIBE de l'agent vers son nœud (DNS/pointe par site) — note dans
  `docs/kelixip/modules/queue.md` ;
- `join_empty` reste false (défaut) : c'est `:empty` qui déclenche le chaînage.

---

## 4. Lots et preuves

| Lot | Contenu | Preuve isolée |
|---|---|---|
| S1 | `acd.exs` : `@peers`/`@self_sip`, en-tête de chemin, 482, pré-contrôle `peer/2`, chaînage sur `:empty` via peer statique estampé + `SBB.Call.call/1` | tests de script sur un nœud sous test (pattern `queue_acd_script_test.exs`) : deux listeners sur une VM, `@peers` pointant sur le second — la file vide du premier chaînée vers le second, agent local sonné, 200 ponté ; boucle A→B→A → 482 ; `@peers == []` → comportement 1.10 inchangé (suite existante verte) |
| S2 | `acd-media.exs`, `queue-with-auth.exs` : même chaînage | mêmes patterns de test |
| S3 | docs : annexe cluster de `docs/kelixip/modules/queue.md`, `DESIGN-ACD.md` §1, commentaire de `domains.toml.example` | revue de doc |

Aucun lot ne touche `apps/kelixip/lib` ni `apps/kelix_modules/lib` : la suite
core et la suite queue restent vertes sans modification. Les tests à deux VM
réelles (`:peer`) restent du 2.0 ; en 1.x on teste à deux adresses d'écoute sur
une VM, ce qui exerce tout le chemin (estampage de dest, en-tête, 482, chaînage).

---

## 5. Ce que ce modèle ne fait PAS (et ne fera pas sans toucher au core)

- **pas de liste d'attente partagée** : un appel en attente sur A n'existe pas
  sur B ; la file « support » est logiquement une par nœud, chaînées en SIP ;
- **pas de réservation globale** : deux files de deux nœuds peuvent offrir le
  même agent si celui-ci est déclaré membre des deux — d'où la règle de
  déploiement : un agent ne se connecte (login) que sur un nœud ;
- **pas de chaînage sur `max_wait` dépassé ou attente estimée longue** : la SBB
  répond 480 elle-même sur `:exhausted` (le leg de chasse existe déjà) — y
  chaîner demanderait de modifier la SBB (module), exclu ici ;
- **pas de répartiteur de charge entre nœuds au-delà de `:empty`** : le DNS
  répartit les appels entrants, le chaînage ne sert que le trop-plein ;
- **pas d'index AOR → nœud, pas de `[cluster]`, pas de `Kelix.Cluster`** : le
  scénario ne cherche jamais où est enregistré un agent — il chaîne la file,
  et c'est le nœud d'arrivée de l'agent qui le sonne (via son registrar local,
  `direct-call.exs`).

L'approche « un propriétaire unique par file dans le cluster » (état partagé,
résolution distante des serveurs de file) a été étudiée et **écartée pour 2.0** :
elle demande des changements core/module pour un bénéfice (liste d'attente
unique, politique globale) que le chaînage SIP couvre pour le cas visé —
répartir le traitement d'une même file sur deux instances — sans aucun.

---

## 6. Points ouverts

1. **Liste des pairs dans le script** (`@peers`) vs injectée par le router dans le
   ctx (override de config) — l'utilisateur retient le script ; une variable
   d'env `KELIXIP_QUEUE_PEERS` reste une option si le script est partagé tel quel.
2. **Choix du pair** : premier non visité (déterministe, sûr) vs round-robin —
   v1 premier non visité.
3. **En-tête de chemin** : `X-Kelixip-Queue-Path`, valeurs = adresses SIP
   (`@self_sip`), séparées par des virgules ; en-tête facultatif à l'entrée
   (mono-nœud) — défaut « pas de chemin ».
4. **Chaînage aussi sur attente estimée longue** : les figures `announcement/3`
   n'existent qu'une fois l'appel dans la file, donc décidé après le forward —
   un chaînage préventif sur seuil d'attente demanderait une figure avant chasse
   (ex. « agents disponibles locaux ») que la facade ne expose pas aux scripts
   aujourd'hui — reporté.
5. **Média du leg chaîné en forme `acd-media`** : hairpin MCU documenté ; une
   variante « chaînage en ringback même en acd-media » est-elle utile ? — à décider
   au déploiement.
6. **Longueur max de chaîne** : bornée par `@peers` + path ; `Max-Forwards`
   (70) est le backstop framework — suffisant.
7. **Auth du leg chaîné** (`queue-with-auth`) : le pair ne re-challenge pas —
   le domaine ACD des pairs doit être en confiance (même realm / `none`) — à
   documenter.

---

## 7. Invariants

1. **Aucun changement dans `apps/kelixip/lib` ni `apps/kelix_modules/lib`** pour
   la répartition : seuls les scripts de `apps/kelixip/scripts/` changent ;
   `@peers == []` = comportement 1.10 bit-identique.
2. **Un appel chaîné appartient au nœud qui le chasse** : file, réservations,
   annonces, ctx de politique restent locaux à ce nœud — jamais d'état de file
   partagé entre nœuds.
3. **Pas de boucle** : l'en-tête `X-Kelixip-Queue-Path` est posé à chaque
   saut et tout nœud qui s'y trouve répond 482.
4. **Pas de socket BEAM entre les nœuds pour la répartition** : le chaînage est
   du SIP entre les adresses des nœuds ; la distribution BEAM existante ne sert
   qu'au RPC de `kelictl`.
5. **Déploiement** : `domains.toml` et `queues.json` identiques sur tous les
   nœuds (gestion de config) ; un agent ne se logue que sur un nœud.
