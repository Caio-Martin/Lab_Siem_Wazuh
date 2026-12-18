# Lab SIEM Wazuh + UniFi

Laboratório de SIEM em homelab: **Wazuh 4.14.8** (Docker) centralizando os logs de servidores Linux e Windows e da **rede UniFi**. Inclui decoders e regras próprias para UniFi, dashboard dedicado e **bloqueio automático** de IPs atacantes no firewall do gateway.

![Fluxo do SIEM UniFi](diagramas/diagrama-2-siem-unifi.png)

## O que tem aqui

- **Coleta de syslog e CEF da rede UniFi:** o gateway e a controladora mandam os eventos para o Wazuh (UDP 514).
- **Decoders próprios** ([`config/decoders/unifi_decoders.xml`](config/decoders/unifi_decoders.xml)) para:
  - CEF da Ubiquiti;
  - syslog do gateway (firewall, DNS em JSON, sistema).
- **Regras 100500 a 100522** ([`config/rules/unifi_rules.xml`](config/rules/unifi_rules.xml)) que detectam:
  - eventos de severidade alta do IPS;
  - acesso de administrador;
  - domínio de malware bloqueado no DNS;
  - falta de memória no gateway;
  - varredura de portas (20 ou mais bloqueios do mesmo IP em 60 s).
- **Active Response** ([`active-response/unifi-block.py`](active-response/unifi-block.py)): põe o IP atacante num grupo de firewall do UniFi pela API e o tira sozinho depois de 1 hora. Nunca bloqueia IP interno.
- **Dashboard** ([`dashboard/unifi-seguranca-rede.ndjson`](dashboard/unifi-seguranca-rede.ndjson)): 10 painéis prontos para importar no Wazuh Dashboard.
- **Diagramas** ([`diagramas/wazuh-homelab.drawio`](diagramas/wazuh-homelab.drawio)): arquitetura e fluxo do SIEM, editáveis no draw.io.

## Arquitetura

![Arquitetura](diagramas/diagrama-1-arquitetura.png)

| Componente | Função |
|---|---|
| `wazuh.manager` | Recebe agentes (1514/tcp) e syslog (514/udp), decodifica, aplica regras e roda o Active Response |
| `wazuh.indexer` | OpenSearch, nó único, com heap de 2 GB. Guarda alertas e vulnerabilidades |
| `wazuh.dashboard` | Interface web publicada por um Cloudflare Tunnel, com WAF que só aceita o IP de casa |
| UniFi Gateway Lite | Firewall, IPS e DNS. Manda syslog |
| UniFi OS Server (VM) | Controladora UniFi Network. Manda CEF pelo recurso *SIEM Server* |
| Proxmox VE (2 nós) | Hospeda o Wazuh e os servidores monitorados |

São 14 agentes: os nós Proxmox, VMs Linux, contêineres LXC, dois Windows Server 2025 (um deles é o controlador de domínio) e estações de trabalho.

## Dashboard

![Dashboard UniFi](imagens/dashboard-unifi.png)

## Passo a passo

O guia completo, do syslog ao bloqueio automático, está em **[docs/passo-a-passo.md](docs/passo-a-passo.md)**.

1. Liberar o syslog UDP 514 no manager, só para os IPs da rede UniFi.
2. Ligar o *SIEM Server* na UniFi Network.
3. Instalar os decoders e as regras e testar com `wazuh-logtest`.
4. Criar a chave de API, o grupo de firewall e as políticas no UniFi.
5. Instalar o `unifi-block.py` e configurar o Active Response.
6. Importar o dashboard.
7. Validar ponta a ponta.

## Resultados do lab

Período de 13 a 18/12/2026:

- **Alertas UniFi:** 198. Desses, 150 vieram da controladora e 48 foram eventos de teste.
- **IPS:** 2 detecções reais, tráfego P2P (eDonkey) de um celular. O gateway bloqueou as duas.
- **Bloqueio automático testado ponta a ponta:**
  - o IP de teste entrou no grupo de firewall e o gateway aplicou o bloqueio em cerca de 30 s;
  - ao fim do tempo, o IP saiu do grupo;
  - IP interno nunca é bloqueado.

Limitação conhecida: o syslog do gateway só manda linhas de firewall quando o *logging* está ligado nas políticas. Sem isso, a regra de varredura (100522) não recebe dados reais.

## Segurança

Este repositório não tem chaves nem senhas. Os IPs, o domínio e os nomes da rede foram trocados por exemplos:

- rede de servidores: `172.16.1.0/24`;
- PCs: `172.16.10.0/24`;
- domínio: `exemplo.dev`.

A chave da API UniFi fica fora do repositório, em `/var/ossec/etc/unifi_key.txt` dentro do manager.
