#!/usr/bin/env python3
# Wazuh Active Response -> UniFi. Criado pelo Hermes (13/12/2026).
# add: poe o IP no grupo "Wazuh - bloqueados" (regras de firewall do UniFi barram o grupo vindo da internet)
# delete: tira o IP quando o timeout do AR vence.
# Protocolo AR 4.x: le 1 JSON do stdin; no "add" manda check_keys e espera continue/abort.
import sys, json, urllib.request, ipaddress, datetime

LOG = "/var/ossec/logs/active-responses.log"
KEY_FILE = "/var/ossec/etc/unifi_key.txt"
GROUP_NAME = "Wazuh - bloqueados"
PLACEHOLDER = "203.0.113.254"   # TEST-NET; o UniFi nao aceita grupo vazio
NUNCA = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
         "127.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/4")]

def log(msg):
    with open(LOG, "a") as f:
        f.write(f"{datetime.datetime.now():%Y/%m/%d %H:%M:%S} unifi-block: {msg}\n")

def api(method, path, body=None):
    key = open(KEY_FILE).read().strip()
    h = {"X-API-KEY": key, "Content-Type": "application/json"}
    if not hasattr(api, "base"):
        with urllib.request.urlopen(urllib.request.Request("https://api.ui.com/v1/hosts", headers=h), timeout=15) as r:
            host = json.load(r)["data"][0]["id"]
        api.base = f"https://api.ui.com/v1/connector/consoles/{host}/proxy/network/api/s/default"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(api.base + path, data=data, headers=h, method=method)
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)

def grupo():
    for g in api("GET", "/rest/firewallgroup")["data"]:
        if g.get("name") == GROUP_NAME:
            return g
    raise RuntimeError(f"grupo '{GROUP_NAME}' nao existe no UniFi")

def main():
    msg = json.loads(sys.stdin.readline())
    cmd = msg.get("command")
    alert = msg.get("parameters", {}).get("alert", {})
    ip = (alert.get("data", {}) or {}).get("srcip")
    rule = alert.get("rule", {}).get("id")
    if not ip:
        log(f"{cmd}: alerta {rule} sem srcip, nada a fazer"); return
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        log(f"{cmd}: srcip invalido '{ip}'"); return
    if any(addr in n for n in NUNCA):
        log(f"{cmd}: {ip} e interno/reservado, nao bloqueia (regra {rule})"); return

    if cmd == "add":
        # handshake: o execd responde continue (novo) ou abort (ja bloqueado)
        print(json.dumps({"version": 1, "origin": {"name": "unifi-block", "module": "active-response"},
                          "command": "check_keys", "parameters": {"keys": [ip]}}), flush=True)
        resp = json.loads(sys.stdin.readline() or "{}")
        if resp.get("command") != "continue":
            log(f"add: {ip} ja estava bloqueado, ignorado"); return

    g = grupo()
    membros = list(g.get("group_members", []))
    if cmd == "add":
        if ip in membros:
            log(f"add: {ip} ja esta no grupo"); return
        membros = [m for m in membros if m != PLACEHOLDER] + [ip]
    elif cmd == "delete":
        if ip not in membros:
            log(f"delete: {ip} nao estava no grupo"); return
        membros = [m for m in membros if m != ip] or [PLACEHOLDER]
    else:
        log(f"comando desconhecido {cmd}"); return
    g["group_members"] = membros
    api("PUT", f"/rest/firewallgroup/{g['_id']}", g)
    log(f"{cmd}: {ip} {'BLOQUEADO' if cmd == 'add' else 'liberado'} no UniFi (regra {rule}); grupo agora: {membros}")

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        log(f"ERRO: {e!r}")
        sys.exit(1)
