# 🔒 lockout

![Python](https://img.shields.io/badge/Python-3.8+-3776AB?logo=python&logoColor=white) ![Dependências](https://img.shields.io/badge/depend%C3%AAncias-0-success) ![Blue Team](https://img.shields.io/badge/Blue%20Team-SOC-5ad7ff)

**Detector de ataques de força bruta em logs SSH**, feito em Python, para rodar no terminal.

Ele lê um log de autenticação do Linux (`/var/log/auth.log`), encontra tentativas de login que falharam e mostra quais IPs estão tentando invadir o servidor. Também avisa quando um IP que errou várias vezes **conseguiu entrar**, o que é um sinal claro de invasão.

> Projeto do meu portfólio de Cybersecurity (Blue Team / SOC).

![preview](preview.png)

---

## ✨ O que ele faz

- 🔍 Conta os logins que falharam por IP e por usuário
- 🚨 Classifica o risco de cada IP: **MÉDIO / ALTO / CRÍTICO**
- 💀 Detecta **possível invasão**: o IP errou várias vezes e depois logou
- 📊 Mostra um ranking dos usuários mais atacados (`root`, `admin`, `pi`...)
- 📝 Exporta o relatório em `.txt`
- ⛔ Gera uma **blocklist** com os IPs suspeitos (um por linha)
- 📦 Não precisa instalar nada: só usa a biblioteca padrão do Python

## 🚀 Como usar

### Opção 1: instalar como comando (recomendado)

```bash
pipx install git+https://github.com/lvkio7/lockout.git
lockout -f /var/log/auth.log
```

Depois de instalado, o comando `lockout` funciona em **qualquer pasta**.

> **Não tem o pipx?** Instale uma vez só:
> - Linux / Mac: `python3 -m pip install --user pipx` e depois `python3 -m pipx ensurepath`
> - Windows: `py -m pip install --user pipx` e depois `py -m pipx ensurepath`
>
> Feche e abra o terminal de novo para o comando começar a funcionar.

Atualizar: `pipx upgrade lockout` · Remover: `pipx uninstall lockout`

### Opção 2: clonar e rodar direto

```bash
git clone https://github.com/lvkio7/lockout.git
cd lockout
python3 lockout.py -f samples/auth.log
```

> Instalado com pipx? É só trocar `python3 lockout.py` por `lockout` nos exemplos abaixo.

### Opções

| Opção | O que faz |
|---|---|
| `-f`, `--file` | Caminho do log (obrigatório) |
| `-t`, `--threshold` | Número de falhas para considerar um IP suspeito (padrão: 5) |
| `--top` | Quantos usuários mostrar no ranking (padrão: 5) |
| `-o`, `--output` | Salva o relatório em um arquivo `.txt` |
| `--blocklist` | Salva os IPs suspeitos em um arquivo |

### Exemplos

```bash
# alerta só a partir de 10 falhas
python3 lockout.py -f samples/auth.log -t 10

# salva o relatório e a lista de IPs para bloquear
python3 lockout.py -f samples/auth.log -o relatorio.txt --blocklist bloqueados.txt

# analisando o log real do seu Linux (precisa de sudo)
sudo python3 lockout.py -f /var/log/auth.log
```

## 🧠 Como funciona

O script usa **expressões regulares (regex)** para reconhecer três tipos de linha no log:

```
Failed password for invalid user admin from 203.0.113.45 port 4022 ssh2   -> falha
Invalid user oracle from 198.51.100.23 port 3333                          -> usuário inexistente
Accepted password for ubuntu from 198.51.100.23 port 5050 ssh2            -> login com sucesso
```

Depois ele agrupa tudo por IP com `collections.Counter` e cruza as falhas com os logins que deram certo.

## 📁 Estrutura

```
lockout/
├── lockout.py        # a ferramenta
├── samples/
│   └── auth.log       # log de exemplo para testar
└── README.md
```

> Os IPs do log de exemplo são de faixas reservadas para documentação (RFC 5737), então não são IPs reais.

## 🛣️ Próximos passos

- [ ] Suporte a outros logs (Apache, Nginx)
- [ ] Consultar a reputação do IP em APIs como AbuseIPDB
- [ ] Gerar regras de bloqueio prontas para `iptables` / `ufw`

## ⚠️ Aviso

Ferramenta feita para estudo e para analisar **seus próprios servidores**.

---

Feito por **Caio Santos** · [GitHub @lvkio7](https://github.com/lvkio7) · veja também o [requ1em](https://github.com/lvkio7/requiem), meu framework de recon.
