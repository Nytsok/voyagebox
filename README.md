# Playbook « voyagebox » — GL.iNet → routeur de voyage Mullvad

Reproduit intégralement la configuration mise au point le 15/07/2026 sur un
GL-MT300N-V2 (« Mango ») : tunnel **Mullvad WireGuard obligatoire**, **kill
switch** sans fuite (données *et* DNS), NAT fiabilisé contre les resets du
firmware GL, **mode portail captif** temporisé, et **rotation des
MAC/hostname** à chaque démarrage.

Testé sur : firmware GL.iNet **4.3.25** / OpenWrt 22.03 (fw4/nftables).
Cible : tout GL.iNet en firmware **4.x** (voir §Notes par modèle).

## Contenu du dépôt

```
deploy.py                  # déploiement automatisé + audit --dry-run
files/99-wgclient-masq.nft # NAT vers le tunnel, rechargé par fw4 (increvable)
files/99-wgclient-guard    # garde-fou hotplug+cron (kill switch, DNS, portail)
files/portal-mode          # accès temporisé aux portails captifs d'hôtel
files/newmac               # rotation MAC/BSSID/hostname à chaque boot
```

## 0. Installation (sur votre PC)

```bash
git clone https://github.com/Nytsok/voyagebox && cd voyagebox
pip install paramiko        # seul module python requis (openssl et curl : déjà sur votre système)
```

---

## 1. Déploiement automatique (recommandé)

Prérequis PC : `python3` + `paramiko`, `openssl`, `curl`.
Routeur : sorti de boîte, mot de passe admin défini via l'assistant web,
PC branché sur le port **LAN**.

```bash
cd voyagebox
./deploy.py \
  --password 'MotDePasseRootDuRouteur' \
  --mullvad-account 1234123412341234 \
  --country fr \
  --ap-ssid voyagebox --ap-key 'UneCleWPA2Solide' \
  --upstream-ssid 'WifiDeLaMaison' --upstream-key 'CleDuWifi'
```

- **Audit sans rien modifier** (avant/après déploiement, ou pour vérifier une
  box en production) : `./deploy.py --password '…' --dry-run` — 10 contrôles
  en lecture seule, code retour 0 si tout est conforme.
- Sans `--upstream-ssid` : branchez un câble box→port **WAN** à la place.
- Si « limite de 5 clés Mullvad atteinte » : le script liste vos appareils ;
  révoquez-en un sur <https://mullvad.net/account/devices> et relancez.
- À la fin : **redémarrez le routeur** et vérifiez que tout remonte seul
  (~2 min) — c'est le test de persistance.

## 2. Ce qui est installé (et pourquoi)

| Élément | Rôle |
|---|---|
| `wireguard.group_9000` + `peer_9001..3` (uci) | Profil Mullvad : clé privée dans `/etc/mullvad/wg.key`, 3 relais du pays choisi |
| `vpnpolicy.global.kill_switch=1`, `wan_access=0`, forwardings lan/guest→wan désactivés | Les clients ne peuvent **jamais** sortir hors tunnel |
| `files/99-wgclient-masq.nft` → `/usr/share/nftables.d/ruleset-post/` | **NAT vers le tunnel** rechargé par fw4 à chaque reload — le module GL remet `masq=0` à chaque stop/start du VPN, ce fichier rend le NAT increvable |
| `files/99-wgclient-guard` → `/etc/hotplug.d/iface/` + cron `*/2 min` | Ré-impose kill switch/NAT/DNS si le firmware les écrase ; expire le mode portail après 10 min |
| `dhcp.@dnsmasq[0].noresolv=1` + `server=10.64.0.1` | DNS **fail-closed** : le résolveur Mullvad n'est joignable que dans le tunnel → aucune fuite DNS, même pendant le boot |
| `files/portal-mode` → `/usr/bin/portal-mode` | `portal-mode on` : débloque 10 min max l'accès au portail captif de l'hôtel ; `off` : reverrouille |
| `files/newmac` → `/usr/bin/newmac` + hook `/etc/rc.local` | À chaque boot, prépare des identifiants aléatoires pour le boot suivant : MAC radio de base (→ BSSID AP **et** MAC client), MAC du port WAN, hostname DHCP `PC-xxxxxx` |

## 3. Pas-à-pas manuel (si le script ne convient pas)

Toutes les commandes en SSH root sur le routeur, sauf mention contraire.

1. **Horloge** (sinon TLS échoue : « certificate is not yet valid ») :
   `date -s '2026-07-15 18:00:00'; /etc/init.d/sysntpd restart`
2. **Répéteur** — ne pas utiliser l'API `repeater connect` (elle perd
   `encryption`/`password`). Écrire `/etc/config/repeater` :
   section `network` avec `ssid`, `encryption=psk2`, `password`, `key`,
   `device` (nom du wifi-device), `selected=1` — **pas de `bssid`** (les
   hotspots téléphone en changent). Puis `/etc/init.d/repeater restart`.
3. **Clé WireGuard** : `wg genkey > /etc/mullvad/wg.key` ;
   enregistrer la clé publique :
   `curl https://api.mullvad.net/wg/ -d account=… --data-urlencode pubkey=…`
   → renvoie l'IP tunnel (ex. `10.x.y.z/32`).
4. **Profil uci** `wireguard` : groupe `group_9000` (private_key,
   address_v4, dns=10.64.0.1) + pairs `peer_900N` (end_point `IP:51820`,
   public_key du relais, allowed_ips `0.0.0.0/0,::0/0`, keepalive 25) —
   relais listés sur `https://api.mullvad.net/public/relays/wireguard/v1/`.
5. **Démarrage** : via l'API web GL (`wg-client start {group_id, peer_id}`)
   — c'est elle qui crée la zone pare-feu et le routage par table 8000.
6. **Kill switch** : `vpnpolicy.global.kill_switch=1`, `wan_access=0` ;
   vérifier que `firewall.@forwarding[0]` (lan→wan) passe à `enabled=0`.
7. **Artefacts** : copier les 4 fichiers de `files/` aux emplacements du
   tableau ci-dessus (+ cron du guard), `chmod +x` les scripts.
8. **DNS** : `dhcp.@dnsmasq[0].noresolv=1`, `server=10.64.0.1`,
   restart dnsmasq.
9. **Reboot de validation.**

## 3bis. Utilisation au quotidien (une fois déployé)

- **Arrivée dans un lieu** : allumez la box (chaque boot = nouvelle identité
  MAC/BSSID/hostname), interface web `http://192.168.8.1` → Répéteur →
  choisissez le WiFi public. Vos appareils restent sur votre SSID à vous ;
  ils n'ont Internet **que** via Mullvad.
- **Hôtel avec page de connexion** : en SSH sur la box, `portal-mode on`,
  validez la page du portail depuis un appareil, puis `portal-mode off`
  (re-verrouillage automatique après 10 min dans tous les cas).
- **Nouvelle identité immédiate** sans attendre un déplacement :
  `newmac now` (redémarre la box, ~2 min).
- **Changer de serveur Mullvad** : interface web → VPN → WireGuard →
  choisir un autre pair (Paris/Marseille/Bordeaux préconfigurés).
- **Contrôle de santé** (p. ex. après une mise à jour de firmware) :
  `./deploy.py --password '…' --dry-run` depuis votre PC.

## 4. Vérifications (après chaque déploiement)

```sh
# depuis le routeur :
curl -sm15 https://am.i.mullvad.net/connected   # → "You are connected…"
nft list tables | grep wgmasq                   # → table inet wgmasq
uci get vpnpolicy.global.kill_switch            # → 1
uci get firewall.@forwarding[0].enabled         # → 0
nslookup mullvad.net 192.168.8.1                # → répond (DNS via tunnel)
```
Test kill switch réel : couper le WiFi amont → les clients doivent perdre
Internet **sans** basculer sur l'IP réelle ; le rétablir → retour ~1 min.

## 4bis. Temps de démarrage — à quoi s'attendre

Mesuré sur MT300N-V2 (SoC MT7628, 128 Mo). Repère power-on → prêt :

| Phase | Durée | Nature |
|---|---|---|
| Noyau + montage overlay | ~17 s | matériel |
| Attente d'entropie (`crng init`) | ~12 s | matériel (SoC bas de gamme) |
| **Init/calibration puce WiFi MediaTek** | **~24 s** | **matériel — le plus gros poste, incompressible** |
| Services + réseau LAN prêt (SSH) | → **~90 s** cumulés | |
| Association à l'AP amont + handshake WireGuard | +~25–35 s | dépend de l'AP |
| **Internet utilisable via Mullvad** | **~2 min** sur un AP public normal | |

Points clés :
- Les ~55 s de bas niveau (noyau + entropie + WiFi MTK) sont un **plancher
  matériel** : aucun réglage logiciel ne les réduit sur ce modèle. Un GL.iNet
  plus puissant (ex. GL-AXT1800) démarre nettement plus vite.
- Un **partage de connexion de téléphone** rallonge fortement l'attente : il se
  met en veille sans client et **randomise son BSSID**, si bien que le routeur
  fait plusieurs cycles de scan avant de l'accrocher (jusqu'à +2–3 min observés).
  Sur un vrai WiFi public toujours diffusé, l'association est quasi immédiate
  après l'init WiFi.
- Un **reboot logiciel** (`reboot`) ajoute ~35 s d'arrêt propre des services ;
  débrancher/rebrancher saute cette étape.

Optimisations appliquées par le playbook (étape 7c) :
- répéteur : délai de re-tentative après échec 30 s → **10 s**, scan 60 s → 30 s ;
- `dnscrypt-proxy` et `stubby` **désactivés** (résolveurs DNS inutilisés puisque
  le DNS est forcé vers Mullvad) : boot allégé et RAM/CPU économisés.

## 5. Dépannage (leçons apprises)

- **Clients sans Internet, routeur OK** → NAT : `nft list chain inet fw4 srcnat`
  doit mentionner `wgclient`. Sinon le fichier ruleset-post manque.
  Symptôme associé : le client refait du DHCP toutes les ~70 s.
- **« certificate is not yet valid »** → horloge (l'horloge repart en 2023 à
  froid, NTP ne synchronise qu'une fois le tunnel monté — c'est normal
  pendant ~2 min au boot).
- **Répéteur « not found matched BSS »** → un `bssid` épinglé est périmé
  (hotspot téléphone). Supprimer l'option `bssid`.
- **Répéteur « failed » juste après « connecting »** → mauvaise clé WPA.
- **Le hotspot du téléphone disparaît** → il se met en veille sans client
  associé ; le réactiver sur le téléphone.
- **`set_mullvad_info` / `update_mullvad_config` sans effet** → flux Mullvad
  intégré capricieux sur 4.3.x ; ce playbook passe par le profil manuel.
- **NE JAMAIS** recharger à chaud le module WiFi MTK (`rmmod mt7628`) :
  panique noyau assurée (le watchdog redémarre la box en ~30 s).
- **Portail captif d'hôtel** : `portal-mode on`, valider la page, puis
  `portal-mode off` (auto-verrouillage après 10 min de toute façon).

## 6. Notes par modèle

- **MAC aléatoire** : la méthode `MacAddress=` dans le `.dat` est propre aux
  drivers MTK propriétaires (MT300N-V2, MT1300…). Sur un modèle à driver
  open-source (ath79, mt76 mainline — ex. GL-AR750, GL-AXT1800), utiliser à
  la place `network.<iface>.macaddr` / `wireless.<sta>.macaddr` (supporté
  nativement) et adapter `newmac`.
- Le script détecte le `.dat` automatiquement et prévient s'il faut adapter.
- Sur les modèles double bande, penser à sécuriser les **deux** SSID.

## 7. Identifiants à conserver ailleurs (gestionnaire de mots de passe)

- Mot de passe root/admin du routeur, clé WPA2 du SSID diffusé,
  numéro de compte Mullvad. Rien de tout ça n'est stocké dans ce dossier.
- La clé **privée** WireGuard reste sur le routeur (`/etc/mullvad/wg.key`) ;
  en cas de revente/perte de la box, révoquer l'appareil côté Mullvad.
