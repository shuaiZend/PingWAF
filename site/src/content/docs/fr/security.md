---
title: Sécurité
description: Comment signaler une vulnérabilité en privé, quelles versions reçoivent des correctifs et comment durcir l'instance avant d'exposer PingWAF à Internet.
minutes: 8
---

## Signaler une vulnérabilité

PingWAF se trouve dans le chemin des requêtes des applications qu'il protège :
une vulnérabilité dans PingWAF compte autant qu'une dans les sites derrière lui.
Signalez-la toujours en privé — jamais dans une issue, une discussion ou une
pull request publique.

- **GitHub private vulnerability reporting (recommandé) :**
  [Signaler une vulnérabilité](https://github.com/shuaiZend/PingWAF/security/advisories/new)
  — privé, suivi, et le chemin le plus rapide vers un correctif.
- **E-mail :** `security@pingwaf.com`, surveillé par au moins deux mainteneurs.
  Une clé PGP est en cours de publication ; tant que son empreinte n'est pas
  listée ici, envoyez d'abord un résumé en texte clair et nous répondrons avec
  la clé.

Indiquez la version affectée, le mode d'exécution (`all-in-one`, `server`,
`agent`), le backend TLS, les étapes de reproduction et les prérequis d'attaque ;
masquez jetons et mots de passe. Nous accusons réception sous trois jours ouvrés,
donnons des nouvelles chaque semaine pendant la préparation du correctif et
coordonnons la divulgation après sa publication (ou à 90 jours, au plus tôt). La
politique complète se trouve dans
[SECURITY.md](https://github.com/shuaiZend/PingWAF/blob/main/SECURITY.md).

## Versions supportées

| Version | Statut | Correctifs de sécurité |
| --- | --- | --- |
| `0.32.x` (ligne actuelle) | Supportée | Oui |
| `0.31.x` | Correctifs critiques uniquement | Sur demande, best effort |
| `0.30.x` et antérieures | Fin de vie | Non |

Seule la ligne actuelle reçoit des correctifs garantis ; les correctifs de
sécurité sortent en versions de patch et sont listés sous `### Security` dans le
[changelog](https://github.com/shuaiZend/PingWAF/blob/main/CHANGELOG.md).

## Durcissement avant exposition

La console embarque des valeurs par défaut pensées pour le développement. Avant
d'exposer une instance à un réseau que vous ne contrôlez pas :

1. **Identifiants** — changez le mot de passe administrateur initial, définissez
   `PINGWAF_JWT_SECRET` et `PINGWAF_SECRET_KEY` avec 32 octets aléatoires
   chacun, fermez l'inscription (`PINGWAF_ALLOW_REGISTRATION=false`) et changez
   le mot de passe PostgreSQL.
2. **Réseau** — liez la console (`9080`) à loopback ou à une interface privée et
   passez par un VPN ou un reverse proxy ; n'exposez le port gRPC (`9090`)
   qu'aux hôtes agents ; n'exposez jamais PostgreSQL (`5432`).
3. **TLS** — importez un vrai certificat pour la console ou terminez TLS devant
   elle ; activez HTTPS et HSTS sur chaque site ; gardez TLS sur gRPC.
4. **Secrets au repos** — `PINGWAF_SECRET_KEY` chiffre les secrets des canaux de
   notification, la clé du fournisseur d'IA et les identifiants des cibles de
   sauvegarde. Sans elle, ils sont stockés en clair. Sauvegardez la clé
   séparément ; il n'y a pas encore de rotation en ligne.
5. **Journaux** — les logs d'accès conservent les en-têtes complets (dont
   `Authorization`, `Cookie` et `Set-Cookie`) et jusqu'à 8 Kio de chaque corps,
   pendant 180 jours par défaut. Traitez PostgreSQL et Elasticsearch comme des
   coffres d'identifiants et réduisez la rétention quand c'est possible.
6. **MCP et IA** — une clé MCP `write` est un identifiant administrateur global ;
   une clé `read` ne voit que les sites de son propriétaire. L'assistant IA envoie
   les résultats d'outils (sites, logs, événements WAF, audit) au fournisseur
   configuré : activez-le uniquement là où ces données peuvent sortir du
   déploiement.

La liste complète, avec les variables exactes, les étapes de sauvegarde et les
avertissements de rotation, se trouve dans
[SECURITY.md](https://github.com/shuaiZend/PingWAF/blob/main/SECURITY.md#hardening-checklist)
et [docs/deployment.md](https://github.com/shuaiZend/PingWAF/blob/main/docs/deployment.md).

## Portail d'authentification unifiée

Quand plusieurs sites partagent un même fournisseur OIDC externe, le portail
d'authentification unifiée optionnel leur donne une seule page de connexion et
une seule URL de retour à enregistrer auprès du fournisseur. Activez-le dans
**Security Assets → Site auth → Unified authentication** : définissez l'origine
publique du portail (HTTPS hors localhost), choisissez Password, OIDC ou both,
et faites pointer l'upstream d'un site PingWAF normal vers le listener du
portail en loopback (`127.0.0.1:9081` par défaut ; `PINGWAF_UNIFIED_AUTH_ADDR`
le remplace). Les sites applicatifs activent ensuite **Utiliser le portail d’authentification
unifié** dans leur configuration OIDC ; le fournisseur géré est associé
automatiquement. Le fournisseur OIDC externe n'a besoin que de
`<portal-origin>/login/oidc/callback`.

Le listener n'écoute qu'en loopback. Son limiteur de débit ne croit
`X-Real-IP`, puis le saut le plus à droite de `X-Forwarded-For`, que depuis un
pair loopback : le proxy frontal doit écraser ces en-têtes et ne jamais
transmettre les valeurs du client ; un site PingWAF en front doit utiliser
`forwarded_headers = replace` ou `off`. Les sessions concernées sont révoquées
si le mode de connexion, le fournisseur, l'issuer ou l'origine du portail
changent. Les versions de configuration et les sauvegardes masquent le secret
maître du portail et la clé privée ES256 ; restaurer un instantané masqué sans
clé active est refusé. Voir le
[modèle de menaces de l'authentification unifiée](https://github.com/shuaiZend/PingWAF/blob/main/docs/unified-auth-threat-model.md)
pour les frontières de confiance et les risques résiduels.

La porte OIDC d’un site conserve son propre secret de cookie. La console peut
générer un secret hexadécimal minuscule de 64 caractères (32 octets aléatoires,
256 bits d’entropie) ; les valeurs saisies manuellement doivent contenir
16–256 caractères et au plus 256 octets UTF-8, sans restriction de jeu de
caractères (`+ / =` base64, espaces/ponctuation et non-ASCII acceptés). Après
enregistrement il est masqué : inutile de conserver le texte en clair en local.
