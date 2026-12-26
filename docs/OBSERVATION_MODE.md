# Mode observation — première étape A0 de MGD 2.0

Le mode observation permet d'examiner les décisions de la politique existante
sans intervenir sur les applications. Il ne constitue pas encore le nouveau
contrôleur adaptatif de prêt mémoire.

## Activation et migration

Dans `~/.config/mgd/priorities.toml` (ou la configuration système utilisée) :

```toml
[policy]
mode = "observe"
```

`observe` est la valeur par défaut, y compris pour une ancienne configuration
sans section `[policy]`. Une valeur de mode inconnue invalide la configuration ;
au démarrage, le repli sur la configuration embarquée reste en observation.
`mode = "apply"` réactive les interventions de la politique existante.

Le mode est fixé pour toute la durée de vie du daemon. `mgctl reload` et SIGHUP
refusent tout changement de mode, dans les deux sens, et conservent alors
l'ensemble de la configuration précédente. Un redémarrage est nécessaire : une
tâche asynchrone ou une autorisation de plugin ne doit pas franchir un changement
de mode en cours d'exécution.

Avant de passer d'`apply` à `observe`, terminer la récupération des applications
gelées ou checkpointées en mode `apply`, puis arrêter proprement le daemon.
L'observation n'effectue aucun dégel, aucune restauration et aucun nettoyage des
snapshots ou des fichiers persistants de victimes laissés par une exécution
précédente. Elle ne répare pas les interventions résiduelles d'un ancien crash.

## Contrat

| Chemin | Comportement en observation |
| --- | --- |
| Plan d'éviction, y compris Emergency | Recommandations, aucun signal ni checkpoint |
| Reclaim mémoire, cache et zram | Aucune écriture de contrôle ni lancement du helper de reclaim |
| Limites CPU et `memory.max` | Recommandations, aucune écriture ni limite déclarée appliquée |
| Spike mode, idle freeze, leak guard | Observation et recommandations, aucune intervention |
| Nettoyage, y compris `cleanup.mode = "auto"` et `mgctl clean` | Candidats listés et journalisés, rien n'est arrêté ni supprimé, `ERR` à toute demande |
| Hibernation système | Recommandation, aucun lancement de `systemctl hibernate` |
| IPC `freeze`, `unfreeze`, `restore`, `kill` | Réponse `ERR policy.mode=observe`, aucune action mise en file |
| Plugins : kill, freeze, redémarrage de service | Réponse `approved=false` ; mesures et changement de fenêtre acceptés |
| Récupération et arrêt du daemon | Aucun signal, aucune restauration, aucun abandon de snapshot |
| Démarrage | Aucun dégel de victime spike ni suppression de snapshot orphelin |

Le verrou central se trouve dans `mgd/src/policy.rs`. Les chemins de décision
journalisent les recommandations avant l'exécution. Les primitives d'action
vérifient aussi le mode et retournent une erreur, jamais un succès simulé.
Les registres d'interventions et les compteurs d'actions exécutées ne sont pas
alimentés par les recommandations.

MGD continue à consommer des ressources pour observer : lecture de `/proc` et
des métriques cgroup, enregistrement des notifications PSI, IPC, journaux,
calibration passive et gestion de ses propres plugins. L'intégration KDE peut
installer et charger son script d'observation KWin. Le verrou ne constitue pas
un bac à sable pour un plugin arbitraire : les plugins doivent respecter le
protocole d'autorisation. Les helpers lancés directement hors de MGD, le noyau,
systemd-oomd et les autres daemons conservent leur comportement.

## Lecture des résultats

```bash
mgctl status       # mode effectif et fonctions bloquées
mgctl logs -f      # toutes les recommandations : [observe] would ...
mgctl events       # événements du plan principal, leak guard, plugins et IPC
mgctl spike-status # would_throttle décrit une recommandation
```

Les recommandations indiquent une action proposée et sa raison. Elles ne sont
ni des mesures de mémoire récupérée ni des preuves que l'action aurait réussi.
La file `events` est bornée et ne remplace pas le journal complet. Les chemins
utilisant le logger écrivent aussi des lignes `OBSERVE` dans `~/memlogs/`.

La simulation n'est pas une prédiction exacte du mode actif : faute d'action,
les mesures suivantes restent celles du système non modifié. Des recommandations
peuvent se répéter ; les trackers spike/leak conservent leurs états de décision
internes, sans enregistrer de victime gelée. Les délais de sélection et les
cooldowns internes des trackers ne constituent pas des actions exécutées.

## Validation de cette étape

Les tests couvrent le plan sans appels à l'exécuteur, les primitives de signaux
sur des processus jetables, le refus des frontières mémoire et hibernation, le
non-lancement d'un faux helper, le refus des commandes IPC et demandes de
plugins, les rechargements de configuration, et la conservation des données de
récupération et snapshots même après le nombre maximal d'essais de restauration.

```bash
cargo test --workspace --offline
cargo check --workspace --offline
```

Ils ne prouvent pas la sûreté des interventions en mode `apply`, une restauration
CRIU réelle, ni une absence d'impact sur les performances. L'étape suivante est
une baseline reproductible comparant MGD arrêté et MGD en observation, avant
de remplacer progressivement la politique active.
