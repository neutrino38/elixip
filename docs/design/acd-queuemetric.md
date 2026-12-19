# ACD ↔ QueueMetrics — appels, agents, rapports et temps réel (`acd-queuemetric.md`)

**Status : lots Q1–Q4 et Q7 implémentés (branche `feat/queuemetrics`, v1) —
Q0 reste le prérequis bloquant externe (contrat d'ingestion à valider avec
Loway), Q5/Q6 restent des validations sur une QueueMetrics réelle. Cible :
une mineure après 1.11, module `queuemetrics` — aucun changement du core,
extension légère de `queue` (un flux d'événements interne) + le correctif
framework `{:answered, uri}` (backporté en 1.10.2-2/3, voir « Implémentation »
ci-dessous).**
Compatible avec `acd-proxy-exterieur.md` (agents externes) et `acd-reparti.md`
(export par le nœud propriétaire uniquement).

**Contraintes posées : pas d'Uniloader, pas de base intermédiaire, pas de
fichier partagé — kelixip pousse directement en HTTP vers QueueMetrics
(`jsonQLoaderApi.do`), le client HTTP est implémenté dans le module.**

Ce plan définit comment exposer l'ACD de kelixip dans **QueueMetrics** (Loway) :
les **appels** (pour les rapports), les **agents** (configuration et états), et
les **affichages temps réel** (files, agents, appels en cours) dans QueueMetrics
et QueueMetrics Live, via ses API.

## Ce que QueueMetrics attend (état de l'art, à confirmer sur la version cible)

QueueMetrics s'intègre nativement à Asterisk par deux canaux :

1. **Le modèle d'événements `queue_log`** — le journal d'événements de file
   d'Asterisk (`ENTERQUEUE`, `CONNECT`, `COMPLETEAGENT`, `ABANDON`,
   `AGENTLOGIN`, `PAUSE`, …), que QueueMetrics lit pour ses **rapports** et son
   **temps réel**. C'est le seul format d'ingestion d'**événements d'appel**
   documenté : les PBX tiers (Yeastar, Grandstream, MiRTA, …) le reproduisent.
   **Le transport, lui, est libre** : fichier `queue_log` collecté, ou **push
   HTTP** vers `jsonQLoaderApi.do` (le webservice utilisé par l'outil Loway
   Uniloader, que la doc Loway indique pouvoir être réimplémenté tel quel) —
   credentials `user`/`password`/`token` (partition), sémantique *at-least-once*
   avec *high-water mark*, **un seul writer par PBX**, envoi **dans l'ordre**
   (du plus ancien au plus récent), latence de quelques secondes acceptable
   pour le temps réel.
2. **Les API JSON** (docs Loway, manuals versionnés v22.02 / v23.09) —
   authentification HTTP basic (utilisateur « robot ») :
   - `jsonEditorApi.do` : lire/créer/modifier la **configuration** (agents,
     files, DNIS) — complété par le synchroniseur de config JSON
     (`QmPushCfgService`, fichier `data.json`) qui crée/met à jour/supprime
     agents, files et PBX selon des permissions configurables ;
   - `jsonStatsApi.do` : les **rapports** (blocs de données, période, files
     séparées par `|`, à encoder URL) ;
   - l'API **actions PBX** : `login`, `logout`, `join`, `remove`, `pause`,
     `unpause`, `calloutcome`, ….
   **Aucune de ces API JSON n'insère d'événements d'appel** : elles lisent,
   configurent et pilotent.

QueueMetrics Live (composant séparé, 200+ métriques, wallboards) consomme les
mêmes flux. Conséquence pour ce plan : **le format `queue_log` est imposé pour
les appels, le transport ne l'est pas** — le push HTTP `jsonQLoaderApi.do`
evite tout fichier partagé et colle directement à notre outbox (retry, ordre,
un writer). Reste à valider avec Loway sur la version déployée : l'URL exacte,
l'auth (`user`/`password`/`token`), le format de ligne accepté et la latence
temps réel supportée. Tout le plan isole ce choix dans un adaptateur (lot Q1)
pour absorber la réponse sans toucher au reste.

## Principe directeur

**kelixip ne modifie pas sa distribution pour QueueMetrics : il émet des
événements, un exportateur asynchrone les transforme et les envoie.**

- La file ne tient jamais un leg (invariant 1 de DESIGN-ACD.md) : l'export ne
doit jamais ralentir ni bloquer la distribution. Tout part dans une **outbox
  bornée**, vidée par un processus dédié, avec retry et alarme.
- **L'état est lu, pas copié** (invariant 3) : les événements sont produits là
  où l'état vit (le serveur de file pour les appels, la table `Agents` pour les
  agents), jamais recalculés ailleurs.
- **Un seul exportateur** : en cluster, seul le nœud **propriétaire** de la file
  exporte ses appels (R5 de `acd-reparti.md`) — pas de doublons dans les
  rapports QueueMetrics. En mono-nœud (1.x), c'est le nœud.

## Ce que kelixip sait donner (l'existant)

| Donnée | Où elle vit | Événement interne disponible |
|---|---|---|
| Appel entrant en file, position, attente, caller, agent offert | `queue/server.ex` (`waiting`) | push `{:kelix_queues, …}` (`subscribe_queues/2`) |
| Issue de tentative : répondue, sans réponse, rejetée (code), abandonnée | `queue/server.ex` (`attempt_ended/3`) | **à émettre** (lot Q2) |
| Durée des appels servis (estimations) | `queue/server.ex` (`call_durations`) | dérivé des issues |
| État d'un agent : `available`, `on_call`, `ringing`, `paused`, `wrapup`, `logged_out`, `absent`, `invalid` | `queue/agents.ex` (`state/1`) | push `{:agent_changed, aor}` + panel presence |
| Login/logout agent, autopause | service `queue` (`agent_login`, `{:autopause, …}`) | **à émettre** (lot Q3) |
| Agents externes (derrière un proxy) | `acd-proxy-exterieur.md` | idem, l'AOR complet porte le domaine |

Le manquant principal : un **flux d'événements de cycle de vie d'appel**
(entrée, offre, réponse, fin, abandon) horodaté, avec Call-ID, file, agent et
caller — aujourd'hui dispersé dans `Server`. Le lot Q2 l'ajoute, sobrement.

## Architecture retenue

```
queue/server.ex ──{:kelix_queue_call, …}──┐
service queue ────{:kelix_queue_agent, …}─┼──► module queuemetrics ──► outbox bornée
Agents (états) ───pushs presence/agent_changed┘        │              (retry, alarme)
                                                        ▼
                                              adaptateur QueueMetrics
                                      (lignes queue_log → push HTTP direct)
                                                        │
                                                        ▼
                                              QueueMetrics / Live
                                              (rapports, temps réel)
```

Nouveau module `queuemetrics` (sous-paquet `kelixip-mod-queuemetrics`, sur le
modèle de `kelixip-mod-queue`) :

- **Configuration** `[module.queuemetrics]` : `url`, `user`, `password`,
  `token` (partition — jamais loggés, même discipline que les `auth_ha1`),
  `buffer_max`, `retry_ms`, et la **table de mapping** file kelixip
  `(domain, slug)` ↔ file QueueMetrics, agent AOR ↔ agent QueueMetrics.
- **Adaptateur** : un behaviour `Kelix.Mod.Queuemetrics.Sink` qui transforme
  les événements internes en **lignes `queue_log`** (horodatage epoch, champs
  séparés par `|`) et les **pousse directement en HTTP** vers
  `jsonQLoaderApi.do` — client HTTP implémenté dans le module (pas d'Uniloader,
  pas de base intermédiaire, pas de fichier partagé), envoi dans l'ordre en
  attendant la réponse de l'envoi précédent, reprise au *high-water mark*
  après interruption. La configuration miroir (Q4) passe par `jsonEditorApi.do`
  ou le synchroniseur JSON (`QmPushCfgService`), également en HTTP direct.
- **Outbox** : file d'événements en mémoire, bornée ; l'exportateur les dépile
  dans l'ordre, retry à backoff exponentiel plafonné, **alarme** sur échec
  prolongé ; à saturation, politique tranchée : spill sur disque
  (`/var/lib/kelixip/queuemetrics.outbox`) plutôt que perte silencieuse.
  Ce spill est un **tampon interne à kelixip** (reprise après redémarrage),
  pas un intermédiaire d'intégration : seul le module le lit et le vide vers
  QueueMetrics.
- **Identité** : appel = Call-ID (+ nœud en cluster) ; file = `slug@domain`
  mappée ; agent = partie user de l'AOR (l'AOR complet pour un agent externe,
  `acd-proxy-exterieur.md`) ; horodatage UTC.

## Correspondance des événements

| kelixip | queue_log (Asterisk) | QueueMetrics |
|---|---|---|
| appel entre en file | `ENTERQUEUE` | appel en attente (temps réel + rapport) |
| agent offert (réservation) | `RINGNOANSWER` à l'issue, `CONNECT` à la réponse | tentative agent |
| réponse | `CONNECT` | appel pris, wait time |
| fin côté agent | `COMPLETEAGENT` | talk time, disposition |
| fin côté appelant / abandon | `COMPLETECALLER` / `ABANDON` | appel perdu, wait time |
| sans réponse / rejeté | `RINGNOANSWER` (+ code) | tentative échouée |
| login / logout agent | `AGENTLOGIN` / `AGENTLOGOFF` | agent connecté (temps réel) |
| pause / fin de pause (autopause inclus) | `PAUSE` / `UNPAUSE` (+ code) | agent en pause, code de pause |
| wrap-up | `WRAPUPSTART`/`WRAPUPSTOP` (si supporté) | indisponibilité planifiée |

Les **rapports** QueueMetrics (temps d'attente, taux de réponse, occupation,
ABANDON vs COMPLETE, par file et par agent) sont calculés par QueueMetrics à
partir de ces événements : kelixip n'a pas à les recalculer, seulement à
émettre des événements **complets et correctement horodatés**. `jsonStatsApi.do`
sert ensuite à vérifier côté kelixip que les chiffres QueueMetrics correspondent
(lot Q5).

Le **temps réel** (page Realtime / Live, wallboards) suppose des événements
poussés à la seconde : l'outbox vise une latence < 2 s en régime normal, et le
lot Q6 valide l'affichage (appels en attente avec leur temps d'attente, agents
connectés/en pause/occupés, appels en cours avec durée).

## Lots et preuves

| Lot | Fichiers | Preuve |
|---|---|---|
| Q0 — validation Loway | — (hors code) | contrat d'ingestion de la version cible confirmé par écrit : canal, format, auth, latence temps réel acceptée |
| Q1 — socle module + adaptateur | `mod/queuemetrics.ex`, `queuemetrics/sink.ex`, `sink/http_push.ex`, config, outbox | test : événements transformés en lignes `queue_log` exactes ; push HTTP direct ordonné avec reprise au HWM contre un serveur mocké ; outbox bornée, retry, alarme, spill disque ; credentials jamais loggés |
| Q2 — flux appels | `queue/server.ex` (émission `{:kelix_queue_call, …}` à l'entrée, l'offre, `attempt_ended`, abandon caller), `mod/queuemetrics.ex` (abonnement) | test : un appel simulé produit ENTERQUEUE → CONNECT → COMPLETEAGENT dans l'outbox, avec Call-ID, file, agent, caller, horodatages ; un abandon produit ABANDON ; **la distribution n'est pas ralentie** (mesure) |
| Q3 — flux agents | service `queue` (login/logout/autopause), `mod/queuemetrics.ex` | test : login → AGENTLOGIN, autopause → PAUSE avec code, logout → AGENTLOGOFF ; agent externe : l'AOR complet est exporté |
| Q4 — configuration miroir | `sink/config_sync.ex` (`jsonEditorApi.do` ou `QmPushCfgService`), table de mapping | test contre un QueueMetrics mocké : files et agents créés/mis à jour ; mapping inconnu → alarme explicite, pas de création sauvage |
| Q5 — rapports | — (validation) | test d'acceptation : une journée de traffic simulé dans kelixip → les rapports QueueMetrics (attente, réponses, abandons, occupation) correspondent aux compteurs kelixip, à la tolérance d'horloge près |
| Q6 — temps réel | — (validation) | test d'acceptation : page Realtime / wallboard QueueMetrics affiche appels en attente, agents et appels en cours avec une latence < 2 s ; bascule proxy down/up sans trou dans l'affichage |
| Q7 — exploitation + doc | `kelictl queuemetrics status` (profondeur outbox, dernier envoi, dernière erreur), alarme, `docs/kelixip/modules/queuemetrics.md`, ce document | test contrôle : `status` rend l'état de l'outbox ; la doc décrit config, mapping, limites |

Chaque lot passe la suite existante des modules `queue` et `queuemetrics` sans
modification (règle du dépôt : un lot se termine vert isolé). Q0 Conditionne
Q1 ; Q5 et Q6 sont des validations sur une QueueMetrics réelle, pas des tests
unitaires.

## Décisions tranchées (proposées)

1. **Export unidirationnel en v1** : kelixip pousse vers QueueMetrics ; les
   actions depuis l'interface QueueMetrics (login/pause d'un agent) ne pilotent
   pas kelixip en v1 — à ouvrir en v2 via l'API actions PBX, avec authentification
   de l'ordre et journal d'audit.
2. **Format `queue_log` comme contrat pivot, push HTTP direct** : c'est le
   seul format d'événements d'appel que QueueMetrics sait ingérer (rapports
   ET temps réel). Le transport est un **push HTTP direct kelixip →
   `jsonQLoaderApi.do`**, implémenté dans le module : **pas d'Uniloader, pas
   de base intermédiaire, pas de fichier partagé** (contrainte posée). Reprise
   au HWM, un writer — cohérent avec la décision 3. Les API JSON servent pour
   la configuration miroir (Q4) et la vérification (Q5), pas pour les
   événements. Si la validation Q0 impose un autre endpoint, seul l'adaptateur
   change.
3. **Export par le nœud propriétaire** uniquement (R5) ; en cluster, l'identité
   d'appel porte le nœud pour dédupliquer.
4. **Jamais de perte silencieuse** : saturation de l'outbox → spill disque +
   alarme, plutôt que drop.
5. **Agents externes inclus** dès v1 : leur AOR complet (domaine du proxy) est
   exporté, pour que les rapports QueueMetrics distinguent les agents locaux
   des agents derrière proxy (`acd-proxy-exterieur.md`).

## Points ouverts

1. **Bloquant — paramètres d'ingestion de la version cible** : le format
   `queue_log` est tenu pour acquis (seul format d'événements d'appel documenté) ;
   reste à confirmer avec Loway l'URL exacte de `jsonQLoaderApi.do` sur la
   version déployée, l'authentification (`user`/`password`/`token`), le format
   de ligne accepté (champs, séparateurs, horodatage) et la latence temps réel
   supportée. À obtenir de la doc Loway versionnée ou du support avant Q1.
   Les manuals JSON APIs sont versionnés (v22.02, v23.09) : viser le manual de
   la version déployée.
2. **Codes de pause** : kelixip a `autopause` (file) et l'activité RPID
   (pause agent) ; QueueMetrics a ses propres codes de pause protégés par
   clés. Table de correspondance à définir avec l'exploitation.
3. **Schéma d'identité agent** : `Agent/101` (Asterisk) vs AOR kelixip — la
   table de mapping tranche, mais le conventionnement doit être validé avec
   qui administre QueueMetrics.
4. **Actions bidirectionnelles** (v2) : login/pause depuis QueueMetrics vers
   kelixip — authentification, audit, et cohérency avec le login ACD
   (`agent_login/3`, vecteurs REGISTER/SUBSCRIBE).
5. **Version cible kelixip** : ce plan suppose les lots E1–E7 livrés
   (1.10.2+) ; à planifier dans une mineure ultérieure (1.11+).

## Références

- Loway Documentation Center, *QueueMetrics JSON APIs* :
  `https://docs.loway.ch/QueueMetrics_JSON_APIs/` (intro, config
  `020_config.html`, reports `030_reports.html`) — manuals PDF versionnés sur
  `downloads.loway.ch`.
- Doc Loway *QLoader / jsonQLoaderApi.do* (upload HTTP de données `queue_log`,
  HWM, at-least-once, un writer, envoi ordonné) — référencée depuis
  `docs.loway.ch` et le blog QueueMetrics (intégrations MiRTA/Uniloader).
- Loway Documentation Center, *The RealTime Status Panel* :
  `https://docs.loway.ch/QueueMetrics/060_TheRealTimeStatusPanel.html`.
- QueueMetrics blog, *Configuration and Usage APIs* (2025-02-11) :
  `https://www.queuemetrics.com/blog/2025/02/11/API-configuration-and-usage/`.
- Intégrations PBX tiers uploadant `queue_log` en temps réel (Yeastar,
  Grandstream) — précédents du canal retenu en décision 2.
- Documents kelixip liés : `acd-proxy-exterieur.md` (agents externes),
  `acd-reparti.md` (R5 propriétaire unique), `DESIGN-ACD.md` (invariants).

## Implémentation (v1, branche `feat/queuemetrics`)

Ce qui a été construit, et les écarts assumés par rapport au plan :

- **Q1** — `Kelix.Mod.Queuemetrics` + `Queuemetrics.{QueueLog, Outbox,
  Exporter, Sink, Sink.HttpPush, Sink.ConfigApi, ConfigSync}`. L'outbox est en
  mémoire bornée avec spill disque à saturation (pas de write-ahead log : les
  entrées en mémoire à un crash sont perdues — choix du plan, documenté dans
  `docs/kelixip/modules/queuemetrics.md`). Une ligne par requête HTTP, dans
  l'ordre, en attendant la réponse précédente. Le contrat exact
  (URL/auth/format) est isolé dans les sinks, en attendant Q0.
- **Q2** — le flux d'événements est émis par `queue/server.ex` vers le service
  `queue`, qui le forward aux abonnés (`Queue.subscribe_call_events/1`) ;
  le module queuemetrics transforme et empile. L'appel répondu est retenu
  (`answered_calls`) jusqu'à la mort du process appelant : c'est là que
  l'appel finit, que COMPLETEAGENT part avec le talk time, et que
  `call_durations` / `last_call_ended` sont alimentés — **à la fin, pas à la
  réponse** (écart assumé avec le code d'avant : alimenter à la réponse
  enregistrait le temps de sonnerie ; le correctif est backporté en
  1.10.2-3).
- **Q3** — les transitions d'agents sont détectées par **lecture de la table
  Agents à chaque push** (edge detection dans le module, invariant 3), pas
  par émission explicite de login/logout ; seuls les flags autopause de la
  file (invisibles dans la table) sont émis explicitement par le service.
  Une transition est émise une fois par file dont l'agent est membre. À
  (ré)abonnement, les états courants sont ré-exportés (reprise).
- **Q4** — le miroir de configuration pousse files et agents sous les
  **mêmes identités** que les lignes d'événements (cohérence par
  construction) ; `sync_mapped_only = true` rend les tables de mapping
  autoritaires (entité non mappée → alarme, pas de création sauvage).
  Création/mise à jour seulement, jamais de suppression (v1).
- **Correctif framework prerequisite** — le plan supposait `{:answered, uri}`
  rapporté par le framework ; il ne l'était **jamais en live**. Corrigé dans
  `SIPSessionB2bua.ex` (`note_attempt_outcome/3` rapporte
  `{:answered, target}` et clôt le hunt sur le 2xx) — backporté en
  **1.10.2-2** avec deux companions : l'exclusion d'un membre externe
  `on-the-phone` de la distribution (sa réservation est relâchée à la
  réponse et ses dialogs sont toujours vides), et l'alimentation de
  `call_durations` / `last_call_ended` à la fin d'appel (**1.10.2-3**).
- **Limites v1 documentées** : COMPLETEAGENT toujours émis (qui a raccroché
  le premier n'est pas connu du serveur de file) ; PAUSE/UNPAUSE
  chevauchants possibles entre pause RPID et autopause ; pas de suppression
  côté miroir de config ; pas d'actions bidirectionnelles (décision 1).
- **Packaging** — sous-paquet `kelixip-mod-queuemetrics` (RPM + deb) ; le
  glob `Queue*` du sous-paquet `mod-queue` a été resserré en
  `Queue.beam` + `Queue.*.beam` car `Queuemetrics` commence par `Queue`.
