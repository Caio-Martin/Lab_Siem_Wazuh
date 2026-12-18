# Passo a passo: SIEM da rede UniFi no Wazuh

Este guia mostra a configuração do lab. O Wazuh 4.14.8 roda em Docker (wazuh-docker single-node), com o compose em `/home/wazuh` e o contêiner do manager chamado `wazuh-wazuh.manager-1`.

IPs de exemplo usados no guia:

| Equipamento | IP |
|---|---|
| Wazuh | `172.16.1.93` |
| Gateway | `172.16.1.1` |
| Controladora | `172.16.1.2` |
| Switch | `172.16.1.3` |

> **Atenção ao `ossec.conf` no Docker:** o arquivo do manager é montado a partir de `config/wazuh_cluster/wazuh_manager.conf`. Edite esse arquivo no host e copie o mesmo conteúdo para dentro do contêiner (`docker cp`). Se você editar só o arquivo de dentro, a mudança se perde no próximo `up`.

---

## 1. Receber syslog da rede UniFi

Adicione um segundo bloco `<remote>` ao `ossec.conf`. O bloco de agentes (1514/tcp) continua como está:

```xml
<remote>
  <connection>syslog</connection>
  <port>514</port>
  <protocol>udp</protocol>
  <allowed-ips>172.16.1.1</allowed-ips>   <!-- gateway -->
  <allowed-ips>172.16.1.2</allowed-ips>   <!-- controladora -->
  <allowed-ips>172.16.1.3</allowed-ips>   <!-- switch -->
</remote>
```

No `docker-compose.yml`, publique a porta `514:514/udp` no serviço `wazuh.manager`.

Reinicie o manager e confira se os pacotes chegam:

```bash
docker exec wazuh-wazuh.manager-1 /var/ossec/bin/wazuh-control restart
tcpdump -ni any udp port 514
```

## 2. Ligar o SIEM Server na UniFi Network

Na UniFi Network, vá em **Settings → Control Plane → Integrations → SIEM Server** (o caminho muda conforme a versão; no lab foi a Network 11.1).

- **Servidor:** `172.16.1.93`, porta `514`.
- **Categorias:** marque todas. No lab foram 11, incluindo eventos do gateway e dos switches.

A partir daí chegam dois formatos:

- **CEF**, da controladora:
  `CEF:0|Ubiquiti|UniFi Network|11.1.61|201|Threat Detected and Blocked|9|UNIFIcategory=Security ...`
- **syslog**, do gateway. O nome do aparelho aparece repetido:
  `GatewayLite GatewayLite kernel: [LAN_IN-D-...] IN=br0 OUT=eth4 SRC=... DST=... PROTO=TCP SPT=... DPT=...`

## 3. Decoders e regras

Copie os arquivos deste repositório para o manager:

```bash
docker cp config/decoders/unifi_decoders.xml wazuh-wazuh.manager-1:/var/ossec/etc/decoders/
docker cp config/rules/unifi_rules.xml       wazuh-wazuh.manager-1:/var/ossec/etc/rules/
docker exec wazuh-wazuh.manager-1 chown wazuh:wazuh /var/ossec/etc/decoders/unifi_decoders.xml /var/ossec/etc/rules/unifi_rules.xml
docker exec wazuh-wazuh.manager-1 /var/ossec/bin/wazuh-analysisd -t   # valida antes de reiniciar
docker exec wazuh-wazuh.manager-1 /var/ossec/bin/wazuh-control restart
```

Para não perder os arquivos ao recriar o contêiner, monte-os também como volume no compose.

Teste com `wazuh-logtest`, colando uma linha real:

```bash
docker exec -it wazuh-wazuh.manager-1 /var/ossec/bin/wazuh-logtest
```

### O que os decoders fazem

| Decoder | Campos |
|---|---|
| `unifi-cef` | `unifi.produto`, `unifi.versao`, `unifi.evento_id`, `unifi.evento`, `unifi.severidade`, `unifi.categoria`, `srcip` |
| `unifi-gw` | Reconhece o gateway pelo nome do aparelho (`GatewayLite`, `UXG*`, `UDM*`, `UCG*`, `USW*`) |
| `unifi-gw-json` | Abre o JSON do DNS (ad-block): `domain`, `category`, `src_ip` |
| `unifi-gw-campos` | Linha do firewall: `unifi.regra`, `unifi.in`, `unifi.out`, `srcip`, `dstip`, `protocol`, `srcport`, `dstport` e o programa |

Pegadinhas que aparecem no lab:

- **Nome do aparelho repetido:** o UniFi OS escreve o nome duas vezes (`GatewayLite GatewayLite prog[pid]: msg`), e o pré-decoder do Wazuh não encontra o `program_name`. Por isso o decoder casa pelo começo da linha.
- **Filhos com o mesmo nome:** decoders filhos com o **mesmo** nome somam campos. Se os nomes forem diferentes, só o primeiro que casar vale.
- **Plugin JSON:** o filho que usa `JSON_Decoder` precisa ter nome próprio. Ele não pode ser irmão de mesmo nome dos outros filhos.

### Regras

| ID | Nível | Quando dispara |
|---|---|---|
| 100500 | 3 | Qualquer evento CEF da controladora |
| 100501 | 7 | Severidade CEF média (5 ou 6) |
| 100502 | 10 | Severidade CEF alta (7 a 10). **Dispara o bloqueio** |
| 100503 | 8 | Categoria de segurança (security, threat, IPS, honeypot). **Dispara o bloqueio** |
| 100504 | 5 | Acesso ou login de administrador |
| 100510 e 100511 | 0 | Mensagens de sistema e telemetria do gateway (descartadas) |
| 100512 | 7 | Gateway sem memória (o earlyoom agiu) |
| 100515 | 2 | Domínio bloqueado pelo ad-block |
| 100516 | 10 | Domínio de malware, phishing, botnet etc. bloqueado |
| 100520 | 3 | Linha do firewall com regra identificada |
| 100521 | 5 | Bloqueio do firewall (drop, reject, deny) |
| 100522 | 10 | 20 ou mais bloqueios do mesmo IP em 60 s: varredura. **Dispara o bloqueio** |

## 4. Preparar o UniFi para o bloqueio automático

1. **Chave de API:** crie no UniFi Site Manager (unifi.ui.com, seção de API). O script usa o *connector* da console em `api.ui.com`, então funciona sem abrir porta.
2. **Grupo de firewall:** crie um grupo de endereços IPv4 chamado **`Wazuh - bloqueados`** com um IP de reserva da faixa TEST-NET, por exemplo `203.0.113.254`. O UniFi não aceita grupo vazio.
3. **Políticas:** crie duas políticas de bloqueio com origem na zona **External** e IPs de origem iguais ao grupo **`Wazuh - bloqueados`**:
   - uma com destino na zona **Internal**;
   - outra com destino na zona **Gateway**.

Guarde a chave **dentro do manager**, nunca no repositório:

```bash
docker exec -it wazuh-wazuh.manager-1 sh -c 'cat > /var/ossec/etc/unifi_key.txt'   # cole a chave e aperte Ctrl+D
docker exec wazuh-wazuh.manager-1 sh -c 'chown root:wazuh /var/ossec/etc/unifi_key.txt; chmod 640 /var/ossec/etc/unifi_key.txt'
```

## 5. Active Response

Instale o script:

```bash
docker cp active-response/unifi-block.py wazuh-wazuh.manager-1:/var/ossec/active-response/bin/
docker exec wazuh-wazuh.manager-1 sh -c 'chown root:wazuh /var/ossec/active-response/bin/unifi-block.py; chmod 750 /var/ossec/active-response/bin/unifi-block.py'
```

Adicione ao `ossec.conf`:

```xml
<command>
  <name>unifi-block</name>
  <executable>unifi-block.py</executable>
  <timeout_allowed>yes</timeout_allowed>
</command>

<active-response>
  <command>unifi-block</command>
  <location>server</location>          <!-- roda no próprio manager -->
  <rules_id>100502,100503,100522</rules_id>
  <timeout>3600</timeout>              <!-- libera o IP depois de 1 h -->
</active-response>
```

### Como o script funciona

- **Protocolo:** segue o protocolo de Active Response do Wazuh 4.x. Lê um JSON do stdin e, no `add`, faz o handshake `check_keys`. Assim o mesmo IP não é bloqueado duas vezes.
- **IPs que nunca bloqueia:** faixas privadas (RFC1918), CGNAT (100.64/10), loopback, link-local e multicast.
- **No `add`:** coloca o IP no grupo e tira o IP de reserva.
- **No `delete`:** tira o IP do grupo e devolve o IP de reserva se o grupo ficar vazio.
- **Registro:** tudo vai para `/var/ossec/logs/active-responses.log`.

## 6. Dashboard

Em **Dashboards Management → Saved objects → Import**, escolha o arquivo `dashboard/unifi-seguranca-rede.ndjson`.

O arquivo usa o index pattern padrão do Wazuh, `wazuh-alerts-*`. Depois de importar, abra **Dashboards → UniFi - Seguranca de rede**.

| Painel | Mostra |
|---|---|
| Alertas (total) e críticos (nível 10+) | Contadores |
| Tipos de alerta | Rosca |
| Alertas ao longo do tempo | Por nível |
| Varreduras e IPs externos bloqueados | Tabelas |
| Portas mais atacadas | Tabela |
| Domínios perigosos e clientes que tentaram acessá-los | Tabelas |
| Lista de eventos | Hora, nível, descrição, IP, porta e domínio |

## 7. Validar ponta a ponta

Mande uma varredura simulada **com IP de documentação** (TEST-NET-3), a partir de uma máquina autorizada em `allowed-ips`:

```bash
for p in $(seq 20 45); do
  echo "<4>$(date '+%b %d %H:%M:%S') GatewayLite GatewayLite kernel: [WAN_IN-D-2147483647] TESTE IN=eth4 OUT=br0 SRC=203.0.113.77 DST=172.16.1.10 LEN=44 PROTO=TCP SPT=40000 DPT=$p" \
    > /dev/udp/172.16.1.93/514
done
```

Esperado:

1. aparecem os alertas `100521` e, em seguida, um `100522`;
2. o log mostra `unifi-block: add: 203.0.113.77 BLOQUEADO no UniFi (regra 100522)`;
3. o IP entra no grupo `Wazuh - bloqueados` e o gateway reprovisiona em cerca de 30 s;
4. depois do `timeout`, o log mostra `delete: 203.0.113.77 liberado`.

Para testar a proteção, repita com um IP interno, como `SRC=172.16.10.99`. O log deve mostrar `e interno/reservado, nao bloqueia`.

> Remova o IP autorizado em `allowed-ips` depois do teste, se ele não fizer parte da rede UniFi.

## 8. Operação

| Para | Comando |
|---|---|
| Listar agentes | `docker exec wazuh-wazuh.manager-1 /var/ossec/bin/agent_control -l` |
| Status dos serviços | `docker exec wazuh-wazuh.manager-1 /var/ossec/bin/wazuh-control status` |
| Ver os bloqueios | `docker exec wazuh-wazuh.manager-1 tail /var/ossec/logs/active-responses.log` |
| Ver o syslog chegando | `tcpdump -ni any udp port 514` |

## 9. Lições do lab

- **Log do firewall:** o gateway só manda linhas de bloqueio quando o *logging* está ligado na política de firewall. Sem isso chegam só DNS (coredns), DHCP e telemetria.
- **IPS sem IP de origem:** os eventos CEF do IPS vêm sem `src`, só com o MAC e o nome do cliente. Para tráfego interno, não bloquear é o comportamento certo.
- **Regra 100503:** ela raramente aparece, porque a 100502 casa antes com os eventos de severidade alta.
- **Índices amarelos:** com indexer de nó único, os índices ficam amarelos porque há réplicas pedidas e nenhum outro nó para elas. Ajuste `number_of_replicas: 0`.
- **Ruído:** filtre eventos como `AppArmor DENIED` (milhares por semana na VM da controladora) com uma regra de nível 0. Senão eles escondem o que importa.
