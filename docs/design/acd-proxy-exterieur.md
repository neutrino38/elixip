# ACD externe — agents derrière un proxy SIP tiers (`acd-proxy-exterieur.md`)

**Status : implémenté (lots E1 à E7) sur la branche `feat/acd-proxy-exterieur`.
Cible : prochaine mineure (1.11), modules `queue` et `sip_servers` seulement —
aucun changement du core. Voir § « Notes d'implémentation » en fin de document
pour les points où l'implémentation tranche différemment de ce plan.**
Compatible avec le plan ACD réparti ([acd-reparti.md](acd-reparti.md), cible 2.0) :
voir § « Cohérence avec le plan ACD réparti ».**

Cette spec définit une nouvelle fonction qui permet d'utiliser kelixip comme
ACD externe : la file d'attente distribue des appels vers des agents qui ne
sont pas enregistrés sur ce nœud, mais derrière un proxy SIP tiers.

Le cas d'usage est le cas classique d'un ACD qui ne joue pas le rôle de proxy :

```
Usager ----> trunk SIP ---> kelixip (ACD) -----> proxy SIP ---> agent
```

On ne peut pas connaître localement l'état d'enregistrement d'un abonné ni son
état de présence : il est tenu par le proxy externe.

## Définition d'un agent externe

Un agent externe est un membre de file doté de deux propriétés
supplémentaires :

1. `ext_proxy1=slug-proxy1`,
2. `ext_proxy2=slug-proxy2` (optionnel).

Les slugs font référence à des définitions de type `sip-proxy` définies dans le
**même domaine** que celui auquel se rattache la file d'attente.

La partie domaine de l'URI de l'agent doit correspondre au domaine extérieur
cité dans les proxies (`ext_domain` ou une de ses `ext_domain_aliases`,
`Server.claims/1`). En cas d'incohérence, l'agent est ajouté mais est en état
`invalid` : on doit savoir facilement que tel proxy ne correspond pas au domaine
de l'agent.

## État d'un agent distant

L'état d'enregistrement des agents est connu à l'aide de l'option « Sonder les
AOR distantes » (`probe_remote_aors`) d'un serveur SIP de type proxy : un OPTIONS
par AOR, dont le 2xx dit `open` et toute autre réponse `closed`.

L'agent distant a aussi une présence et un état dialog : kelixip s'y abonne
auprès des proxies externes (SUBSCRIBE `presence` et `dialog`, R-URI = l'AOR de
l'agent) pour connaître son état de présence et d'occupation.

## Conception logicielle

Trois options :

1. l'état de présence et d'enregistrement des agents externes est maintenu
   dans la file d'attente
   - conception simple
   - code redondant avec le serveur de présence
   - traitement multiple si un même agent fait partie de plusieurs files
     d'attente
2. l'état de présence et d'enregistrement des agents externes est maintenu dans
   le serveur SIP
   - extension de la fonction « sonder les AOR distantes »
   - il faut réconcilier les deux états si on utilise deux proxies
   - réutilisable pour d'autres modules
   - code redondant avec le serveur de présence
3. on modifie le registrar et le serveur SIP pour pouvoir les brancher à des
   proxies distants afin de refléter l'état d'AOR distants
   - complexe et déstabilisant
   - déporte la complexité hors du module queue qui est peu touché
   - pas de redondance de code

## Décision retenue : l'option 2, précisée

**L'état de présence et d'enregistrement d'un agent externe est maintenu par le
serveur SIP — le process `Link` du proxy, extension de « sonder les AOR distantes
» (lot L5) — et rapporté à `Kelix.Mod.Presence`. Il n'est jamais copié dans la
file d'attente.**

Pourquoi pas les deux autres, au regard du plan ACD réparti
(`acd-reparti.md`) :

- **Option 1 (état dans la file) rejetée** : la table `Agents` est un état
  partagé à propriétaire unique (R5) ; y maintenir de la présence en ferait le
  propriétaire de *données*, contre l'invariant 2 d'`acd-reparti.md` (« la
  donnée est répartie, pas possédée ») et l'invariant 3 de `DESIGN-ACD.md` §12
  (« l'état d'un agent est lu, pas copié »). Un même agent membre de plusieurs
  files serait sondé plusieurs fois par le propriétaire de la table.
- **Option 3 (le registrar reflète les AOR distantes) rejetée** : R8 rend le
  registrar réparti par un index AOR → nœud *du cluster* ; `targets_aor/1`
  reste une lecture locale de bindings réels et « on ne numérote jamais une flow
  distante » (R10). Un agent externe n'a ni nœud ni flow locale : fabriquer un
  binding local conduirait la file à appeler une flow qui n'existe pas.
- **Option 2 retenue** : le sondage vit dans `Link`, qui rapporte déjà à
  `Presence` ; R9 réplique les reports de présence sur tous les nœuds, donc le
  propriétaire de la file lit l'agent externe localement, sur l'union, comme
  toute presentity. La file ne change que sa **lecture** (quelle presentity lire
  pour un membre externe) et sa **cible d'appel** (vers le proxy, pas vers le
  registrar).

Précisions qui rendent l'option 2 tranchée :

- la **source** du report porte le slug du proxy — `:"sip_servers:<slug>"` (un
  atome : `Presence.report/5` l'exige) au lieu de `:sip_servers`. Deux proxies
  (`ext_proxy1`/`ext_proxy2`) sont alors deux sources, et la composition RFC
  3863 (`SIP.Presence.Doc.compose/2`, open si une source dit open) tranche sans
  code de réconciliation ad hoc — c'est la réponse au « il faut réconcilier les
  deux états si on utilise deux proxies » ;
- le sondage reste dans le module sip_servers : réutilisable par d'autres
  modules, et sans redondance avec le serveur de présence — `Link` *rapporte*,
  `Presence` *détient*.

---

## Modèle de données

### `Kelix.Mod.Queue.Member` (`queue/definition.ex`)

```elixir
defstruct aor: nil, autopaused: false, autologin: false,
          ext_proxy1: nil, ext_proxy2: nil   # slugs, persistés dans le fichier d'état
```

- `Member.parse/2` lit en plus `"ext_proxy1"` / `"ext_proxy2"` dans `fields`
  (chaînes, validées comme un slug : `^[a-z0-9][a-z0-9._-]*$` ; chaîne vide =
  efface le champ).
- `Definition.public/1` rend les deux champs pour `show`.
- Un membre **sans** `ext_proxy1` est un agent local : inchangé.
- Un membre **avec** `ext_proxy1` est un agent externe.

### La ligne `Agents` (`queue/agents.ex`)

La ligne gagne deux champs :

- `external: nil | queue_domain` — pour un membre externe, le domaine de la
  file (où le proxy rapporte la présence), nil pour un membre local ;
- `invalid: nil | String.t()` — la raison de l'état `invalid`, calculée, jamais
  persistée.

L'état `invalid` est **calculé à la lecture**, pas stocké : à chaque sync (et à
chaque changement des serveurs SIP, voir ci-dessous), le service queue recalcule
pour chaque membre externe si `ext_proxy1`/`ext_proxy2` désignent bien un
`simp-proxy` du domaine de la file dont les `claims` couvrent le domaine de
l'AOR, et pousse le résultat par `Agents.set_invalid(aor, reason | nil)`.
Un proxy créé *après* l'ajout du membre rend donc le membre valide tout seul.

`Agents.state/1` gagne `:invalid` en tête du fold :

```
invalid (raison connue) → :absent → on-the-phone (externe) → :paused
  → dialog confirmé → :ringing → wrapup → not logged_in → :available
```

### Persistance

Seuls `ext_proxy1`/`ext_proxy2` atteignent le fichier d'état
(`queue_file`, via `Definition.public/1` → store). Login, présence, `invalid`,
wrap-up restent du runtime (invariant 5 de DESIGN-ACD.md).

## Contrat de contrôle

```
kelictl queue member add <domain> <slug> <aor> [autologin=true|false]
                                       [ext_proxy1=slug] [ext_proxy2=slug]
```

- `member add` : deux args optionnels de plus ; `errors` inchangé
  (`not_found`, `exists`, `unknown_domain` — un domaine non servi n'est refusé
  que pour un membre *local* ; pour un membre externe le domaine de l'AOR
  n'a pas à être servi, il doit être couvert par le proxy).
- `show` : la colonne imbriquée `members` gagne `ext_proxy1 ext_proxy2` ;
  l'état rendu par la ligne push (lot A7) peut être `invalid`.
- `sip_servers aor.list <domain> <slug>` (existant) montre `open`/`closed`
  par AOR sondée.

## Composant par composant

### `sip_servers` — le sondage et les subscriptions distantes

1. **Source du report** : `Link.report_aor/3` passe de `:sip_servers` à
   `:"sip_servers:#{server.slug}"` (atome fabriqué une fois par slug, en
   cache, pas à chaque report).
2. **Cible d'appel vers le proxy** : nouvelle facade publique
   `SipServers.proxy_target(domain, slug, aor) :: {:ok, %SIP.Uri{}} |
   {:error, :not_found | :no_reachable_uri}`, qui réutilise l'appel interne
   `{:forward, domain, slug}` (serveur, `resolved`, `turn`, `link`) et estampille
   `sip:<aor>` avec la première URI résolue et non `down` — la même mécanique
   que `Link.stamp_resolved/3` / `Route.located_targets`. Ajoutée aux
   `exports` de `describe/0`.
3. **SUBSCRIBE presence + dialog par AOR** : le côté watcher du framework existe
   (`SIP.Session.SubscribeUAC`, `send_SUBSCRIBE/3`, refresh géré par le dialog,
   un `{:subscription_terminated, …}` unique) — c'est un **scénario**, pas un
   transac brut. Le module sip_servers lance donc une instance du script
   embarqué `watch-remote-aor.exs` par `(slug, aor, package)`, via
   `Kelix.InstancePool.launch/3`, avec le R-URI de l'AOR estampillé sur une
   URI du proxy (même `stamp_resolved`). À chaque NOTIFY, le script rapporte :
   `Presence.report(server.domain, user, :"sip_servers:<slug>", doc, package)`
   ; le package `dialog` est traduit en activité RPID `on-the-phone` sur le doc
   `presence` — comme `DialogState` le fait pour un dialog local stampé — donc
   **un seul package à lire côté file**. Withdraw (`doc = nil`) à la fin de la
   subscription, au retrait de l'AOR, ou à la mort de l'instance.
4. **Attachement de l'AOR** : quand un membre externe déclare un proxy, la file
   appelle `SipServers.handle_control("aor.add", …)` (idempotent) pour que le
   sondage démarre ; au retrait, `aor.rm` seulement si aucun autre membre d'aucune
   file ne référence le même couple (proxy, AOR).

### `queue` — service

- `member add` avec `ext_proxy1` : validation croisée —
  `SipServers.servers(queue.domain)` → le slug existe, `type == "sip-proxy"`,
  domaine de l'AOR ∈ `Server.claims(server)`. Le membre est ajouté dans tous
  les cas ; la raison `invalid` est calculée au sync (pas à l'ajout).
- Le service s'abonne à `SipServers.subscribe_sip_servers(pid, domain)` pour
  chaque domaine de file : un proxy créé/supprimé/changé déclenche un re-sync
  (recalcul des `invalid`, des attachements d'AOR).
- `sync/2` transmet à la table `Agents` non plus la liste des AOR seule, mais
  aussi la map `external: %{aor => queue.domain}` des membres externes
  (`Agents.sync_members(aors, external)` — `sync_members/1` reste, équivalent
  à `sync_members(aors, %{})`).

### `queue` — table `Agents`

- `wanted_domains` = domaines servis des membres ∪ domaines des files ayant au
  moins un membre externe (le panel presence du domaine de la file est lu pour
  les presentities `user@domaine-de-la-file`).
- Mapping à la réception d'une ligne de panel `(domain, user)` :
  si un membre externe a `external == domain` et la même partie user, la ligne
  alimente ce membre (`u@ext`) ; sinon le membre `user@domain` local, comme
  aujourd'hui.
- La ligne garde aussi `activity` (lu du panel, comme `status`) ; le fold
  rend `:on_call` pour un membre externe dont l'activité est `on-the-phone`.

### `queue` — `Server.serve` : la cible d'appel

Pour un membre externe, pas de `Registrar.targets_aor/1` (pas de binding
local) :

```elixir
case SipServers.proxy_target(state.key_domain, member.ext_proxy1, aor) do
  {:ok, %SIP.Uri{} = target} -> {:ok, target, [ring_timeout: def.ring_timeout * 1000, aor: nil]}
  _ -> # ext_proxy2 en repli, sinon agent sauté pour cet appel (comme :no_aor)
end
```

- R-URI = l'AOR de l'agent (`sip:u@ext`), destination estampée sur le proxy :
  l'INVITE part vers le proxy, qui le route vers le contact enregistré.
- `aor: nil` sur le leg (comme R10) : pas de double compte — l'occupancy vient du
  report dialog du proxy.
- C'est un INVITE SIP ordinaire émis par le nœud d'entrée : aucune flow ne
  traverse de nœud, la voix ne dépend pas du propriétaire de la file.

## Séquences

### Ajout d'un membre externe

```
kelictl queue member add acd.example.com support alice@partner.net ext_proxy1=partner-pbx
  → Member.parse (ext_proxy1 persisté)
  → SipServers.servers("acd.example.com") : validation du slug/type/claims
      (membre ajouté même si invalide ; raison calculée au sync)
  → SipServers.handle_control("aor.add", partner-pbx, alice@partner.net)
      → Link démarre le sondage OPTIONS + lance watch-remote-aor ×2 (presence, dialog)
  → Agents.sync_members(aors, %{alice@partner.net => acd.example.com})
      → souscription du panel presence de acd.example.com, set_invalid si besoin
  → reports Presence :"sip_servers:partner-pbx" sur la presentity alice@acd.example.com
  → Agents : alice@partner.net absent → available (→ on_call si on-the-phone)
```

### Appel vers un agent externe

```
INVITE sip:support@acd.example.com → acd.exs → Queue.peer → Server (propriétaire)
  → policy.choose → réserve alice@partner.net (Agents, owner {key, call})
  → membre externe : SipServers.proxy_target(acd.example.com, partner-pbx, alice@partner.net)
      → sip:alice@partner.net, dest = IP:port résolue du proxy, non down
  → {:ok, target, [ring_timeout: …, aor: nil]} → arm_target → INVITE R-URI alice@partner.net
      émis vers le proxy par le nœud d'entrée
  → 200 du proxy → pont ; attempt_ended → propriétaire → réservation libérée
  → occupancy de l'agent lue du report dialog (on-the-phone), pas du leg
```

## Cycle de vie du proxy externe : modification et suppression

### Ce que fait déjà le module sip_servers (code en place)

- **`server.update`** : `Server.build` est appliqué sur la définition courante,
  mais `domain` et `slug` sont exclus des args — **ils ne changent jamais**, donc
  la source `:"sip_servers:<slug>"` et la presentity `user@domaine` restent stables.
  `no_conflict` refuse avant tout effet un `ext_domain` déjà revendiqué par un
  autre serveur (409 `ext_domain_in_use`). Le service pousse
  `{:kelix_sip_servers, domain, {:upsert, row}}`, re-résout les URIs et appelle
  `Link.update(pid, server, resolved)` : **le process `Link` survit à un update**.
- **`server.delete`** : le service pousse `{:remove, slug}`, retire la ligne des
  tables ETS et termine le `Link` (`DynamicSupervisor.terminate_child`).
- **Retrait des reports** : `Presence` monitore chaque reporter — à la mort du
  `Link`, tout ce qu'il a rapporté sous sa source est withdraw automatiquement.
  À l'update, `Link.update_aors/1` withdraw les AOR qui ne sont plus sondées
  (`aors` raccourcie, `probe_remote_aors` passé à `false`, ou type devenu
  non `sip-proxy`).

### Nouvelles règles pour les watchers (lot E3)

Le service tient l'inventaire des instances `watch-remote-aor.exs` :
`%{{slug, aor, package} => instance_id}`. À chaque upsert du serveur :

- terminer (un-SUBSCRIBE, puis `InstancePool.shutdown/2`) les instances dont
  l'AOR n'est plus dans `aors`, ou dont le sondage est désactivé ;
- lancer celles qui manquent (AOR ajoutée, sondage activé).

À la **suppression** du serveur : toutes les instances de ce slug sont
terminées. La mort de chaque instance withdraw ses reports (reporter monitoré
par `Presence`) — le même mécanisme que pour le `Link`.

### Réaction de la file (service queue)

Le service queue est abonné à `subscribe_sip_servers(pid, domain)` pour chaque
domaine de file (avec monitor du service et ré-abonnement au `:DOWN`, comme la
facade le documente). Sur chaque push :

| Événement | Effet côté file |
|---|---|
| `{:remove, slug}` | les membres référençant ce slug passent `invalid` (« proxy 'slug' absent du domaine … », via `Agents.set_invalid/2`) ; plus d'attachement AOR (`aor.rm` sur un serveur absent est ignoré) ; appels : `proxy_target` → `:not_found` → agent sauté, repli `ext_proxy2` |
| `{:upsert, row}` | recalcul des `invalid` (`ext_domain`/`claims`/type changés) ; ré-assertion des attachements AOR (`aor.add` idempotent) |

- **Suppression puis recréation avec le même slug** : push upsert → membre
  re-validé, AOR ré-attachée, sondage et watchers relancés, reports à nouveau —
  aucune action opérateur côté file.
- **Les membres ne sont jamais supprimés automatiquement** : un membre dont le
  proxy disparaît reste déclaré, en état `invalid` (visible dans `show` et la
  ligne push A7).
- **Ré-assertion des AOR** : un opérateur qui retire à la main une AOR encore
  voulue par un membre la voit ré-ajoutée au prochain sync ; pour la retirer,
  retirer le membre (décision E4).

### Appels en cours et nouveaux appels

- Un leg déjà émis vers le proxy **n'est pas affecté** par un update ou un
  delete : il vit jusqu'à sa fin (réponse, timeout, ou transport down →
  `attempt_ended/3` → réservation libérée → agent suivant, comme aujourd'hui).
- Les nouvelles tentatives lisent l'état courant : `proxy_target` → `:not_found`
  (serveur supprimé) ou `:no_reachable_uri` (toutes les URIs down) → agent sauté
  pour cet appel, repli sur `ext_proxy2` s'il est déclaré et valide.
- `server.update` changeant les URIs : re-résolution ; les états `:up`/`:down`
  des URIs conservées sont gardés (`initial_states`), les nouvelles partent
  `:unknown` (comptent reachable) ; sondages et watchers repartent vers la
  nouvelle adresse sans couper les legs en cours.

### En cluster (v1 de la répartition)

`sip_servers.json` reste par nœud (`acd-reparti.md` §14) : **règle de
déploiement — le fichier identique sur tous les nœuds** (gestion de config),
comme aujourd'hui. Une modification appliquée sur un seul nœud crée une
divergence transitoire : ce nœud rapporte selon la nouvelle définition, les autres
selon l'ancienne, bornée par `probe_interval` (R9 — conséquence déjà admise).
La mort d'un `Link` sur un nœud withdraw ses reports localement et, diffusée
(R9), sur tous les nœuds ; ceux qui ont encore le proxy re-rapportent au
sondage suivant.

### Preuves ajoutées aux lots

- **E2/E3** : `server.update` retirant une AOR de `aors` → withdraw du report +
  watcher terminé ; `probe_remote_aors=false` → retrait de tous les reports ;
  `server.delete` → reports retirés (mort du `Link` + watchers arrêtés) et push
  `{:remove, slug}` ; recréation du même slug → re-sondage.
- **E4** : delete du proxy → membres `invalid`, `aor.rm` non appelé (serveur
  absent) ; recréation → AOR ré-attachée automatiquement ; update d'`ext_domain`
  couvrant moins → `invalid` recalculé au push.
- **E6** : proxy supprimé entre deux tentatives → `proxy_target` `:not_found` →
  repli `ext_proxy2` ; un leg en cours n'est pas coupé par un update des URIs.

## Cohérence avec le plan ACD réparti

| Objet | Ici | `acd-reparti.md` |
|---|---|---|
| état présence / enregistrement de l'agent externe | report `Presence` par le `Link` / le script watcher, source `:"sip_servers:<slug>"` | R9 : reports répliqués sans re-diffusion, purge des états d'origine X au `nodedown`, lectures locales sur l'union |
| index AOR | aucun binding local falsifié | R8 : l'index AOR → nœud reste réservé aux nœuds du cluster ; `targets_aor/1` inchangé |
| leg vers l'agent externe | INVITE vers le proxy, destination estampée, `aor: nil` | R10 : même forme de cible (URI estampée, appel SIP vers l'extérieur) — ici la « destination » est le proxy externe, pas un nœud |
| configuration des proxies | `sip_servers.json`, par nœud | §14 : sip_servers reste par nœud / fichier en v1 de la répartition — chaque nœud sonde le proxy et rapporte ; la source par slug et l'origine du report gèrent le `nodedown` (re-sondage au prochain `probe_interval`) |
| mono-nœud (1.x) | cluster d'un nœud | invariant 6 : comportement bit-identique à l'actuel |

Conséquence admise : en cluster, chaque nœud sonde le même proxy (N reports de
la même source) ; une divergence transitoire entre nœuds est bornée par
`probe_interval`.

## Lots et preuves

| Lot | Fichiers | Preuve |
|---|---|---|
| E1 — modèle membre + contrôle | `queue/definition.ex` (champs, parse, public), `queue.ex` (args `member add`, validation croisée, render), `queue/store.ex` | tests contrôle : membre externe valide persisté ; slug de mauvais type → ajouté + `invalid` ; domaine hors claims → `invalid` ; proxy créé ensuite → valide ; membre local inchangé |
| E2 — source par slug | `sip_servers/link.ex` (`report_aor/3`) | test présence : deux proxies simulés rapportent le même user sous deux sources, la composition open-gagne ; `aor.list` inchangé |
| E3 — SUBSCRIBE distants | script embarqué `watch-remote-aor.exs` + lancement par le service sip_servers (`InstancePool.launch/3`) | test avec peer mocké : NOTIFY → `Presence.report` ; refresh à mi-vie ; `subscription_terminated` → withdraw ; mort de l'instance → withdraw |
| E4 — attachement AOR | `queue.ex` (appels `aor.add`/`aor.rm` au sync, règle « encore référencé ») | test : `member add` externe → AOR dans `aors` du proxy ; `member rm` → retirée ; deux files partageant le proxy → retirée seulement au dernier retrait |
| E5 — lecture côté file | `queue/agents.ex` (`sync_members/2`, mapping, row `external`/`invalid`/`activity`, fold, `state/1`) | test de la table : membre externe `absent → available → on_call (on-the-phone) → available` selon les reports du panel du domaine de la file |
| E6 — cible d'appel | `sip_servers.ex` (`proxy_target/3` + exports), `queue/server.ex` (branche externe, repli `ext_proxy2`, `aor: nil`) | test provider avec transport mocké : membre externe → rung = AOR avec destination du proxy ; proxy down → agent sauté, tentative suivante |
| E7 — documentation | `docs/kelixip/modules/queue.md`, `docs/kelixip/modules/sip_servers.md`, ce document | — |

Chaque lot passe la suite existante du module queue et du module sip_servers
sans modification (règle du dépôt : un lot se termine vert isolé).

## Décisions tranchées (ex-points ouverts)

1. **Source par slug** retenue pour la v1 (pas de `node()` dans la source) : le
   flap transitoire entre nœuds est borné par `probe_interval`, et la purge au
   `nodedown` (R9) est suivie d'un re-sondage par un nœud survivant. La variante
   `(slug, nœud)` reste notée pour 2.0 si le flap se révèle gênant.
2. **Attachement automatique de l'AOR au proxy** retenu (E4) : la liste `aors`
   du proxy n'est pas éditée à la main pour les agents de file ; ne pas mélanger
   les deux.
3. **Collision de user part** documentée, non interdite : deux proxies de la
   même file couvrant des `ext_domain` différents avec le même `u` composent
   leurs reports sur `u@domaine-de-la-file` (open si l'un dit open).
4. **Contrat provider non étendu** en v1 : la cible reste une URI, `trunk_pid`
   n'y passe pas ; un proxy down se voit en tentative échouée, pas en skip
   préalable.
5. **En cluster, tous les nœuds sondent** le proxy (coût en OPTIONS, pas
   correction) ; à revoir avec R1 si besoin d'élire un sondeur.

## Points ouverts

1. **Credentials vers le proxy externe** : le sondage OPTIONS et le SUBSCRIBE
   partent sans authentification (les `auth_ha1` n'existent que pour les trunks).
   Si le proxy externe challenge, v1 échoue en `closed` — prévoir un jour un
   mécanisme de credentials pour les `sip-proxy`.
2. ~~Le push du panel presence porte-t-il `activity` jusqu'à `Agents`~~ —
   **résolu** : la ligne du panel porte `activity` (rendu `on_the_phone`, la
   forme `to_string` de l'atome) et la table `Agents` la garde sur la ligne.
3. **Version cible** (1.11.0 ?) à confirmer avec `CLAUDE.md` « Changing the
   version ».

## Notes d'implémentation (écarts tranchés par rapport à ce plan)

L'implémentation (lots E1–E7, branche `feat/acd-proxy-exterieur`) tranche
quatre points où le plan bute sur le code en place :

1. **Sources des watchers distincts de celles des sondes.** Le plan donne la
   source `:"sip_servers:<slug>"` à tous les reporters d'un proxy. Or
   `Presence` garde **une entrée par (ressource, source)** et résout l'état par
   « dernier report gagné » (`reported_doc`, `max_by seq`) — pas par composition
   RFC 3863 entre sources. Un watcher partageant la source des sondes
   écraserait leur entrée, et son withdraw (ou sa mort) les effacerait. Les
   reporters ont donc chacun leur source : `:"sip_servers:<slug>"` (sondes
   OPTIONS du `Link`), `:"sip_servers:<slug>:presence"` et
   `:"sip_servers:<slug>:dialog"` (watchers). Conséquence admise : l'activité
   `on-the-phone` peut être masquée par un report plus récent plus pauvre
   (sémantique « dernier gagne » de `Presence`, inchangée — hors scope de ce
   plan).
2. **Validité = au moins un proxy couvrant.** Le plan invalide le membre si
   l'un de ses proxies ne couvre pas le domaine de l'AOR. Or la règle
   `no_conflict` de `sip_servers` refuse deux proxies d'un domaine partageant
   un claim — deux proxies ne peuvent donc pas couvrir le même domaine d'AOR,
   et le membre serait invalide dès qu'un repli est déclaré. Le membre est
   valide dès qu'**au moins un** de ses proxies déclare un `sip-proxy` du
   domaine dont les claims couvrent le domaine de l'AOR ; les autres sont
   essayés au moment de l'appel (`external_target` saute un proxy qui ne
   couvre pas). C'est aussi ce que la preuve E6 du plan exige (« proxy
   supprimé entre deux tentatives → repli `ext_proxy2` » : le membre doit
   rester appelable). Conséquence : la suppression d'un proxy n'invalide que
   les membres dont c'était le dernier proxy couvrant.
3. **Un membre `invalid` n'est pas offert aux appels** (`available_agents`
   saute les lignes `invalid`), le fold le rendant de toute façon en tête.
4. **Le login d'un membre externe suit la sonde** : le open/closed du OPTIONS
   *est* son enregistrement, donc `logged_in` suit `present` sur sa ligne —
   sans cela `peer_check` répondrait `:empty` à une file ne contenant que des
   agents externes joignables.
5. **Édition d'un membre : `member update`** (ajouté pour kelescope, qui édite
   un agent sans le retirer puis le ré-ajouter). La commande ne touche que les
   champs propres du membre — `autologin`, `ext_proxy1`, `ext_proxy2` —, les
   clés absentes sont gardées et un `ext_proxy` vide efface le champ ; l'AOR et
   le drapeau `autopaused` ne changent jamais. Le `sync` qui suit la commande
   déplace les attachements AOR vers les proxies nouvellement déclarés et
   recalcule la raison `invalid` — déclarer un agent externe après coup, le
   déplacer vers un autre proxy ou le redevenir local se fait donc en une
   commande atomique.

Preuves : `apps/kelix_modules/test/queue_external_agents_test.exs` (E1–E6,
et le describe « member update ») ; les suites existantes `queue_*` et
`sip_servers_*` passent sans modification.
