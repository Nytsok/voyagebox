#!/usr/bin/env python3
"""
Déploiement "voyagebox" sur un routeur GL.iNet firmware 4.x (OpenWrt 22.03+).

Transforme un GL.iNet neuf en boîte de voyage :
  tunnel Mullvad WireGuard obligatoire + kill switch + NAT fiabilisé
  + DNS fail-closed + mode portail captif + rotation des MAC/hostname.

Usage typique (routeur neuf, branché en Ethernet LAN, mot de passe admin déjà posé) :

  ./deploy.py --password 'MotDePasseRoot' \
              --mullvad-account 1234123412341234 \
              --country fr \
              --ap-ssid voyagebox --ap-key 'CleWifiSolide!' \
              --upstream-ssid 'MonWifi' --upstream-key 'CleWifi'

Prérequis côté PC : python3 + paramiko, openssl, curl.
Voir README.md pour le pas-à-pas manuel et le dépannage.
"""
import argparse
import hashlib
import json
import subprocess
import sys
import time
import urllib.request

HERE = __import__("pathlib").Path(__file__).resolve().parent
FILES = HERE / "files"


# ---------- SSH ----------
class Router:
    def __init__(self, host, password):
        import paramiko
        self.host = host
        c = paramiko.SSHClient()
        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        c.connect(host, username="root", password=password,
                  look_for_keys=False, allow_agent=False, timeout=15)
        self.ssh = c

    def run(self, cmd, timeout=120, check=True):
        _, out, err = self.ssh.exec_command(cmd, timeout=timeout)
        o = out.read().decode(errors="replace")
        rc = out.channel.recv_exit_status()
        e = err.read().decode(errors="replace")
        if check and rc != 0:
            raise RuntimeError(f"[router] `{cmd}` rc={rc}\n{o}{e}")
        return o.strip()

    def put(self, local, remote, mode=0o755):
        sftp = self.ssh.open_sftp()
        sftp.put(str(local), remote)
        sftp.chmod(remote, mode)
        sftp.close()


# ---------- API GL.iNet (même flux que l'UI web) ----------
class GlApi:
    def __init__(self, host, password):
        self.url = f"http://{host}/rpc"
        ch = self._rpc("challenge", {"username": "root"})
        if ch["alg"] != 1:
            raise RuntimeError(f"algo de login inconnu: {ch['alg']}")
        cipher = subprocess.run(
            ["openssl", "passwd", "-1", "-salt", ch["salt"], password],
            capture_output=True, text=True, check=True).stdout.strip()
        h = hashlib.md5(f"root:{cipher}:{ch['nonce']}".encode()).hexdigest()
        self.sid = self._rpc("login", {"username": "root", "hash": h})["sid"]

    def _rpc(self, method, params):
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                              "params": params}).encode()
        req = urllib.request.Request(
            self.url, data=payload, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=180) as r:
            resp = json.loads(r.read().decode())
        if "error" in resp:
            raise RuntimeError(f"RPC {method}: {resp['error']}")
        return resp["result"]

    def call(self, obj, method, params=None):
        return self._rpc("call", [self.sid, obj, method, params or {}])


# ---------- Mullvad ----------
def mullvad_register(account, pubkey):
    """Enregistre la clé du routeur, renvoie 'ipv4/32,ipv6/128'."""
    r = subprocess.run(
        ["curl", "-sSL", "-m30", "https://api.mullvad.net/wg/",
         "-d", f"account={account}", "--data-urlencode", f"pubkey={pubkey}"],
        capture_output=True, text=True, check=True).stdout.strip()
    if "KEY_LIMIT_REACHED" in r:
        tok = json.loads(subprocess.run(
            ["curl", "-sS", "-m20", "-X", "POST",
             "https://api.mullvad.net/auth/v1/token",
             "-H", "Content-Type: application/json",
             "-d", json.dumps({"account_number": account})],
            capture_output=True, text=True, check=True).stdout)["access_token"]
        devs = json.loads(subprocess.run(
            ["curl", "-sS", "-m20", "https://api.mullvad.net/accounts/v1/devices",
             "-H", f"Authorization: Bearer {tok}"],
            capture_output=True, text=True, check=True).stdout)
        print("\n!! Limite de 5 clés Mullvad atteinte. Appareils existants :")
        for d in devs:
            print(f"   - {d['name']}  (créé {d['created'][:10]}, id {d['id']})")
        print("Révoquez-en un sur https://mullvad.net/account/devices "
              "(ou: curl -X DELETE .../accounts/v1/devices/<id>) puis relancez.")
        sys.exit(2)
    if not r or "/" not in r:
        raise RuntimeError(f"réponse Mullvad inattendue: {r!r}")
    return r


def mullvad_relays(country, n=3):
    data = json.loads(subprocess.run(
        ["curl", "-gsS", "-m30",
         "https://api.mullvad.net/public/relays/wireguard/v1/"],
        capture_output=True, text=True, check=True).stdout)
    out = []
    for c in data["countries"]:
        if c["code"] != country:
            continue
        for city in c["cities"]:
            for rel in city["relays"]:
                out.append((rel["hostname"], rel["ipv4_addr_in"], rel["public_key"]))
    if not out:
        raise RuntimeError(f"aucun relais WireGuard pour le pays '{country}'")
    return out[:n]


# ---------- dry-run : audit lecture seule, aucune modification ----------
def dry_run(a):
    results = []

    def step(name, ok, detail=""):
        results.append((name, ok, detail))
        mark = "✅" if ok else "⚠️ "
        print(f"  {mark} {name}" + (f" — {detail}" if detail else ""))

    print(f"[dry-run] Audit de {a.router} (aucune écriture)\n")
    r = Router(a.router, a.password)
    ver = r.run("cat /etc/glversion 2>/dev/null || echo inconnu")
    model = r.run("cat /tmp/sysinfo/board_name 2>/dev/null || echo inconnu")
    step("1. SSH + firmware 4.x", ver.startswith("4."), f"GL {ver}, {model}")

    skew = abs(int(r.run("date +%s")) - int(time.time()))
    step("2. Horloge", skew < 60, f"écart {skew}s vs ce PC")

    wan = "WAN_OK" in r.run("ping -c1 -W3 1.1.1.1 >/dev/null 2>&1 && echo WAN_OK",
                            check=False)
    rep = r.run("uci -q get repeater.@network[0].ssid || echo aucun", check=False)
    step("3. Internet amont", wan, f"répéteur: {rep}")

    key = r.run("test -f /etc/mullvad/wg.key && wg pubkey < /etc/mullvad/wg.key "
                "|| echo ABSENTE", check=False)
    grp = r.run("uci -q get wireguard.group_9000.address_v4 || echo ABSENT",
                check=False)
    peers = r.run("uci show wireguard 2>/dev/null | grep -c '=peers'", check=False)
    step("4. Clé WireGuard + profil Mullvad",
         key != "ABSENTE" and grp != "ABSENT",
         f"pubkey {key[:12]}…, IP tunnel {grp}, {peers} pair(s)")
    try:
        relays = mullvad_relays(a.country)
        step("5. API relais Mullvad (depuis ce PC)", True,
             f"{len(relays)} relais {a.country}: {relays[0][0]}…")
    except Exception as e:
        step("5. API relais Mullvad (depuis ce PC)", False, str(e))

    try:
        api = GlApi(a.router, a.password)
        st = api.call("wg-client", "get_status")
        step("6. API GL + tunnel", st.get("status") == 1,
             f"status={st.get('status')} pair={st.get('name') or '-'}")
    except Exception as e:
        step("6. API GL + tunnel", False, str(e))

    ks = r.run("echo \"$(uci -q get vpnpolicy.global.kill_switch)/"
               "$(uci -q get vpnpolicy.global.wan_access)/"
               "$(uci -q get firewall.@forwarding[0].enabled)\"")
    step("7a. Kill switch", ks == "1/0/0",
         f"kill_switch/wan_access/lan2wan = {ks} (attendu 1/0/0)")

    art_ok, art_detail = True, []
    for local, remote in [
        ("99-wgclient-masq.nft",
         "/usr/share/nftables.d/ruleset-post/99-wgclient-masq.nft"),
        ("99-wgclient-guard", "/etc/hotplug.d/iface/99-wgclient-guard"),
        ("portal-mode", "/usr/bin/portal-mode"),
        ("newmac", "/usr/bin/newmac"),
    ]:
        lmd5 = subprocess.run(["md5sum", str(FILES / local)],
                              capture_output=True, text=True).stdout.split()[0]
        rmd5 = r.run(f"md5sum {remote} 2>/dev/null | cut -d' ' -f1 || echo ABSENT",
                     check=False)
        same = lmd5 == rmd5
        art_ok &= same
        art_detail.append(f"{local}:{'ok' if same else rmd5[:8] or 'ABSENT'}")
    cron = r.run("grep -c wgclient-guard /etc/crontabs/root 2>/dev/null || echo 0",
                 check=False)
    rcl = r.run("grep -c newmac /etc/rc.local 2>/dev/null || echo 0", check=False)
    step("7b. Artefacts persistants", art_ok and cron != "0" and rcl != "0",
         ", ".join(art_detail) + f", cron={cron}, rc.local={rcl}")

    dns = r.run("echo \"$(uci -q get dhcp.@dnsmasq[0].noresolv)/"
                "$(uci -q get dhcp.@dnsmasq[0].server)\"")
    step("8. DNS fail-closed", dns == "1/10.64.0.1", f"noresolv/server = {dns}")

    swi = r.run("uci -q get repeater.@main[0].switch_interval || echo -", check=False)
    dcp = r.run("ls /etc/rc.d/S*dnscrypt* /etc/rc.d/S*stubby* 2>/dev/null | wc -l")
    step("8b. Accélération boot", swi == "10" and dcp == "0",
         f"repeater retry={swi}s, resolveurs DNS inutiles au boot={dcp}")

    mull = r.run("curl -sm15 https://am.i.mullvad.net/connected", check=False)
    wgm = r.run("nft list tables | grep -c wgmasq", check=False)
    step("9. Sortie Mullvad + NAT", "You are connected" in mull and wgm == "1",
         mull.strip() or "pas de réponse")

    bad = [n for n, ok, _ in results if not ok]
    print(f"\n[dry-run] {len(results) - len(bad)}/{len(results)} contrôles conformes."
          + (f" À corriger : {', '.join(bad)}" if bad else " Rien à changer."))
    sys.exit(1 if bad else 0)


# ---------- étapes ----------
def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--router", default="192.168.8.1")
    p.add_argument("--password", required=True, help="mot de passe root du routeur")
    p.add_argument("--mullvad-account")
    p.add_argument("--country", default="fr", help="code pays des relais (fr, ch, se…)")
    p.add_argument("--ap-ssid", default="voyagebox")
    p.add_argument("--ap-key", help="clé WPA2 du WiFi diffusé")
    p.add_argument("--upstream-ssid", help="WiFi amont pour configurer/tester (optionnel)")
    p.add_argument("--upstream-key")
    p.add_argument("--dry-run", action="store_true",
                   help="audit lecture seule de l'état actuel, aucune modification")
    a = p.parse_args()

    if a.dry_run:
        dry_run(a)
    if not a.mullvad_account or not a.ap_key:
        p.error("--mullvad-account et --ap-key sont requis (sauf --dry-run)")

    print(f"[1/9] Connexion SSH à {a.router}…")
    r = Router(a.router, a.password)
    ver = r.run("cat /etc/glversion 2>/dev/null || echo inconnu")
    model = r.run("cat /tmp/sysinfo/board_name 2>/dev/null || echo inconnu")
    print(f"      firmware GL {ver}, modèle {model}")
    if not ver.startswith("4."):
        sys.exit("!! Ce playbook cible le firmware GL.iNet 4.x. Mettez à jour d'abord.")

    print("[2/9] Synchronisation de l'horloge (indispensable pour TLS)…")
    r.run(f"date -s '{time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())}' "
          ">/dev/null; /etc/init.d/sysntpd restart 2>/dev/null || true", check=False)

    if a.upstream_ssid:
        print(f"[3/9] Répéteur sur « {a.upstream_ssid} »…")
        # L'API 'repeater connect' de GL 4.x oublie encryption/password :
        # on écrit la config nous-mêmes. Ne PAS épingler le bssid
        # (les hotspots de téléphone changent de MAC).
        dev = r.run("uci show wireless | sed -n 's/^wireless\\.\\([^.]*\\)=wifi-device.*/\\1/p' | head -1")
        r.run(f"""
while uci -q delete repeater.@network[0]; do :; done
uci add repeater network >/dev/null
uci set repeater.@network[0].ssid='{a.upstream_ssid}'
uci set repeater.@network[0].encryption='psk2'
uci set repeater.@network[0].password='{a.upstream_key}'
uci set repeater.@network[0].key='{a.upstream_key}'
uci set repeater.@network[0].device='{dev}'
uci set repeater.@network[0].selected='1'
uci commit repeater
/etc/init.d/repeater restart""")
        for _ in range(20):
            time.sleep(8)
            if "WAN_OK" in r.run("ping -c1 -W3 1.1.1.1 >/dev/null 2>&1 && echo WAN_OK",
                                 check=False):
                break
        else:
            sys.exit("!! Pas d'Internet amont — vérifiez SSID/clé, puis relancez.")
        print("      amont connecté.")
    else:
        print("[3/9] Pas de WiFi amont fourni — branchez un câble sur le port WAN.")
        if "WAN_OK" not in r.run("ping -c1 -W3 1.1.1.1 >/dev/null 2>&1 && echo WAN_OK",
                                 check=False):
            sys.exit("!! Le routeur n'a pas d'Internet. Uplink requis pour continuer.")

    print("[4/9] Clé WireGuard + enregistrement Mullvad…")
    r.run("umask 077; mkdir -p /etc/mullvad; "
          "[ -f /etc/mullvad/wg.key ] || wg genkey > /etc/mullvad/wg.key")
    pub = r.run("wg pubkey < /etc/mullvad/wg.key")
    priv = r.run("cat /etc/mullvad/wg.key")
    addr = mullvad_register(a.mullvad_account, pub)
    v4 = addr.split(",")[0]
    v6 = addr.split(",")[1] if "," in addr else ""
    print(f"      IP tunnel: {v4}")

    print(f"[5/9] Profil WireGuard ({a.country})…")
    relays = mullvad_relays(a.country)
    cmds = [
        "uci set wireguard.group_9000=groups",
        "uci set wireguard.group_9000.group_name='Mullvad'",
        "uci set wireguard.group_9000.group_type='0'",
        f"uci set wireguard.group_9000.private_key='{priv}'",
        f"uci set wireguard.group_9000.address_v4='{v4}'",
        f"uci set wireguard.group_9000.address_v6='{v6}'",
        "uci set wireguard.group_9000.dns='10.64.0.1'",
    ]
    for i, (hostname, ip, pk) in enumerate(relays, start=1):
        s = f"peer_900{i}"
        cmds += [
            f"uci set wireguard.{s}=peers",
            f"uci set wireguard.{s}.name='{hostname}'",
            f"uci set wireguard.{s}.group_id='9000'",
            f"uci set wireguard.{s}.end_point='{ip}:51820'",
            f"uci set wireguard.{s}.public_key='{pk}'",
            f"uci set wireguard.{s}.allowed_ips='0.0.0.0/0,::0/0'",
            f"uci set wireguard.{s}.persistent_keepalive='25'",
            f"uci set wireguard.{s}.dns='10.64.0.1'",
        ]
    r.run("; ".join(cmds) + "; uci commit wireguard")

    print("[6/9] Démarrage du tunnel via l'API GL…")
    api = GlApi(a.router, a.password)
    api.call("wg-client", "start", {"group_id": 9000, "peer_id": 9001})
    for _ in range(12):
        time.sleep(5)
        if api.call("wg-client", "get_status").get("status") == 1:
            break
    else:
        sys.exit("!! Le tunnel ne monte pas — voir README §Dépannage.")

    print("[7/9] Kill switch + DNS fail-closed + artefacts persistants…")
    r.run("uci set vpnpolicy.global.kill_switch=1; "
          "uci set vpnpolicy.global.wan_access=0; uci commit vpnpolicy")
    r.run("uci set dhcp.@dnsmasq[0].noresolv='1'; "
          "uci -q delete dhcp.@dnsmasq[0].server; "
          "uci add_list dhcp.@dnsmasq[0].server='10.64.0.1'; uci commit dhcp; "
          "/etc/init.d/dnsmasq restart")
    r.run("mkdir -p /usr/share/nftables.d/ruleset-post /etc/hotplug.d/iface")
    r.put(FILES / "99-wgclient-masq.nft",
          "/usr/share/nftables.d/ruleset-post/99-wgclient-masq.nft", 0o644)
    r.put(FILES / "99-wgclient-guard", "/etc/hotplug.d/iface/99-wgclient-guard")
    r.put(FILES / "portal-mode", "/usr/bin/portal-mode")
    r.run("grep -q wgclient-guard /etc/crontabs/root 2>/dev/null || "
          "echo '*/2 * * * * ACTION=ifup INTERFACE=wgclient "
          "/etc/hotplug.d/iface/99-wgclient-guard' >> /etc/crontabs/root; "
          "/etc/init.d/cron restart")
    r.run("ACTION=ifup INTERFACE=wgclient /etc/hotplug.d/iface/99-wgclient-guard; "
          "/etc/init.d/firewall reload >/dev/null 2>&1", check=False)

    print("[7c] Accélération boot/reconnexion…")
    # Reconnexion plus rapide quand un AP est brièvement absent (défaut GL 30s).
    r.run("uci set repeater.@main[0].switch_interval=10; "
          "uci set repeater.@main[0].scan_interval=30; uci commit repeater",
          check=False)
    # dnscrypt-proxy/stubby tournent au boot mais sont inutilisés (DNS forcé
    # vers Mullvad 10.64.0.1) : ralentissent le boot et consomment sur 128 Mo.
    for svc in ("dnscrypt-proxy", "stubby"):
        r.run(f"/etc/init.d/{svc} disable 2>/dev/null; "
              f"/etc/init.d/{svc} stop 2>/dev/null", check=False)

    print("[8/9] WiFi diffusé + rotation des identifiants…")
    r.run(f"uci set wireless.@wifi-iface[0].ssid='{a.ap_ssid}'; "
          f"uci set wireless.@wifi-iface[0].key='{a.ap_key}'; "
          "uci set wireless.@wifi-iface[0].encryption='psk2'; "
          "uci commit wireless; wifi reload", check=False)
    dat = r.run("ls /etc/wireless/*/*.dat 2>/dev/null | head -1", check=False)
    if dat:
        r.run(f"cp {dat} {dat}.orig 2>/dev/null || true", check=False)
        r.put(FILES / "newmac", "/usr/bin/newmac")
        # newmac cible /etc/wireless/mt7628/mt7628.dat : adapter si autre modèle
        r.run(f"sed -i 's|/etc/wireless/mt7628/mt7628.dat|{dat}|g' /usr/bin/newmac")
        r.run("grep -q newmac /etc/rc.local || "
              "sed -i '/^exit 0/i /usr/bin/newmac' /etc/rc.local; /usr/bin/newmac")
        print(f"      rotation MAC active (profil {dat}). Effective à chaque boot.")
    else:
        print("      !! Pas de profil driver MTK .dat trouvé : rotation MAC à adapter"
              " (modèle différent du MT300N-V2, voir README §MAC).")

    print("[9/9] Vérification finale…")
    time.sleep(3)
    check = r.run("curl -sm15 https://am.i.mullvad.net/connected", check=False)
    print(f"      {check}")
    ks = r.run("echo \"killswitch=$(uci get vpnpolicy.global.kill_switch) "
               "lan2wan=$(uci get firewall.@forwarding[0].enabled) "
               "wgmasq=$(nft list tables | grep -c wgmasq)\"")
    print(f"      {ks}")
    if "You are connected to Mullvad" in check and "lan2wan=0" in ks:
        print("\n✅ Boîte de voyage opérationnelle. Redémarrez-la une fois pour valider"
              " la persistance (tout doit remonter seul en ~2 min).")
    else:
        print("\n⚠️ Vérification incomplète — voir README §Dépannage.")


if __name__ == "__main__":
    main()
