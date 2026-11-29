#!/usr/bin/env python3
"""
lockout - detector de ataques de força bruta em logs SSH
Autor: Caio Santos (github.com/lvkio7)

Lê um arquivo de log de autenticação (ex: /var/log/auth.log),
encontra tentativas de login que falharam e aponta IPs suspeitos.

Uso:
    python3 lockout.py -f samples/auth.log
    python3 lockout.py -f samples/auth.log -t 10 -o relatorio.txt
"""

import argparse
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime

# Ativa as cores no terminal do Windows
if os.name == "nt":
    os.system("")

# ======================================================================
#  PALETA - tudo em tons de azul + cinzas, para ficar uniforme
# ======================================================================
def cor(r, g, b):
    """Cria uma cor RGB para o terminal (true color)."""
    return f"\033[38;2;{r};{g};{b}m"

FORTE = cor(90, 210, 255)    # ciano principal (destaques, crítico)
MEDIO = cor(105, 150, 255)   # azul médio (alto)
FRACO = cor(125, 115, 230)   # azul-violeta (médio)
TEXTO = cor(225, 225, 232)   # texto normal
SUAVE = cor(130, 132, 148)   # texto secundário
LINHA = cor(72, 74, 88)      # bordas e trilhos
NEGRITO = "\033[1m"
RESET = "\033[0m"

LARGURA = 64  # largura das caixas


def degrade(i, total, inicio=(90, 215, 255), fim=(130, 110, 255)):
    """Retorna uma cor entre 'inicio' e 'fim' conforme a posição i."""
    t = i / max(total - 1, 1)
    r, g, b = (round(a + (z - a) * t) for a, z in zip(inicio, fim))
    return cor(r, g, b)


BANNER_ARTE = [
    "██╗      ██████╗  ██████╗██╗  ██╗ ██████╗ ██╗   ██╗████████╗",
    "██║     ██╔═══██╗██╔════╝██║ ██╔╝██╔═══██╗██║   ██║╚══██╔══╝",
    "██║     ██║   ██║██║     █████╔╝ ██║   ██║██║   ██║   ██║   ",
    "██║     ██║   ██║██║     ██╔═██╗ ██║   ██║██║   ██║   ██║   ",
    "███████╗╚██████╔╝╚██████╗██║  ██╗╚██████╔╝╚██████╔╝   ██║   ",
    "╚══════╝ ╚═════╝  ╚═════╝╚═╝  ╚═╝ ╚═════╝  ╚═════╝    ╚═╝   ",
]


def banner():
    print()
    # degradê da esquerda para a direita, letra por letra
    for linha in BANNER_ARTE:
        colorida = "".join(degrade(i, len(linha)) + c for i, c in enumerate(linha))
        print("  " + colorida + RESET)
    print(f"  {SUAVE}detector de brute force em logs SSH{RESET}  {LINHA}·{RESET}  {FRACO}by lvkio{RESET}\n")


# ======================================================================
#  CAIXAS - desenha painéis com bordas arredondadas
# ======================================================================
def tamanho_visivel(texto):
    """Tamanho do texto sem contar os códigos de cor."""
    return len(re.sub(r"\033\[[0-9;]*m", "", texto))


def caixa(titulo, linhas, borda=LINHA):
    """Imprime um painel: ╭─ titulo ───╮ ... ╰───╯"""
    topo = f"{borda}╭─ {RESET}{NEGRITO}{TEXTO}{titulo}{RESET}{borda} "
    topo += "─" * (LARGURA - len(titulo) - 5) + f"╮{RESET}"
    print("  " + topo)
    for l in linhas:
        espaco = LARGURA - 4 - tamanho_visivel(l)
        print(f"  {borda}│{RESET}  {l}{' ' * max(espaco, 0)}{borda}│{RESET}")
    print(f"  {borda}╰{'─' * (LARGURA - 2)}╯{RESET}\n")


def barra(valor, maximo, largura=24):
    """Barra de progresso em degradê: ━━━━━━────"""
    cheio = round(valor / maximo * largura) if maximo else 0
    partes = [degrade(i, largura) + "━" for i in range(cheio)]
    return "".join(partes) + LINHA + "─" * (largura - cheio) + RESET


# ======================================================================
#  ANÁLISE DO LOG
# ======================================================================
# Ex: "Failed password for invalid user admin from 203.0.113.5 port 4022 ssh2"
FALHA = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)")
# Ex: "Accepted password for deploy from 192.168.0.10 port 5050 ssh2"
SUCESSO = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.]+)")


def analisar(caminho):
    """Lê o log linha por linha e conta falhas e sucessos."""
    falhas_por_ip = Counter()
    falhas_por_user = Counter()
    users_por_ip = defaultdict(set)
    sucessos = []  # lista de (ip, user)
    total_linhas = 0

    try:
        with open(caminho, "r", encoding="utf-8", errors="ignore") as arquivo:
            for linha in arquivo:
                total_linhas += 1

                m = FALHA.search(linha)
                if m:
                    falhas_por_ip[m["ip"]] += 1
                    falhas_por_user[m["user"]] += 1
                    users_por_ip[m["ip"]].add(m["user"])
                    continue

                m = SUCESSO.search(linha)
                if m:
                    sucessos.append((m["ip"], m["user"]))
    except FileNotFoundError:
        print(f"  {FORTE}x{RESET} {TEXTO}Arquivo não encontrado:{RESET} {SUAVE}{caminho}{RESET}\n")
        sys.exit(1)
    except PermissionError:
        print(f"  {FORTE}x{RESET} {TEXTO}Sem permissão para ler {caminho}. Tente com sudo.{RESET}\n")
        sys.exit(1)

    return {
        "total_linhas": total_linhas,
        "falhas_por_ip": falhas_por_ip,
        "falhas_por_user": falhas_por_user,
        "users_por_ip": users_por_ip,
        "sucessos": sucessos,
    }


def nivel_risco(qtd, limite):
    """Classifica o risco de um IP pela quantidade de falhas."""
    if qtd >= limite * 4:
        return "crítico", FORTE
    if qtd >= limite * 2:
        return "alto", MEDIO
    return "médio", FRACO


# ======================================================================
#  RELATÓRIO
# ======================================================================
def mostrar(dados, limite, top):
    falhas = dados["falhas_por_ip"]
    suspeitos = {ip: q for ip, q in falhas.items() if q >= limite}
    invasoes = [(ip, u) for ip, u in dados["sucessos"] if ip in suspeitos]

    # --- Resumo ---
    def item(nome, valor):
        return f"{SUAVE}{nome:<16}{RESET}{TEXTO}{NEGRITO}{valor}{RESET}"

    caixa("resumo", [
        item("linhas lidas", dados["total_linhas"]) + "      " + item("ips únicos", len(falhas)),
        item("logins falhos", sum(falhas.values())) + "       " + item("limite", f"{limite} falhas"),
    ])

    # --- IPs suspeitos ---
    linhas = []
    if not suspeitos:
        linhas.append(f"{TEXTO}• nenhum IP passou do limite{RESET}")
    else:
        linhas.append(f"{SUAVE}{'ip':<17}{'falhas':>6}   {'risco':<10}usuários{RESET}")
        for ip, qtd in sorted(suspeitos.items(), key=lambda x: -x[1]):
            risco, c = nivel_risco(qtd, limite)
            users = sorted(dados["users_por_ip"][ip])
            texto_users = ", ".join(users[:3]) + (" …" if len(users) > 3 else "")
            linhas.append(
                f"{TEXTO}{ip:<17}{RESET}{c}{NEGRITO}{qtd:>6}{RESET}   "
                f"{c}● {risco:<8}{RESET}{SUAVE}{texto_users}{RESET}"
            )
    caixa("ips suspeitos", linhas)

    # --- Possível invasão ---
    if invasoes:
        alerta = [
            f"{FORTE}{NEGRITO}▲ {ip}{RESET}{TEXTO} entrou como {NEGRITO}{u}{RESET}"
            f"{TEXTO} após {falhas[ip]} falhas{RESET}"
            for ip, u in invasoes
        ]
        alerta.append(f"{SUAVE}verifique essa sessão imediatamente{RESET}")
        caixa("possível invasão", alerta, borda=FORTE)

    # --- Usuários mais atacados ---
    ranking = dados["falhas_por_user"].most_common(top)
    maior = ranking[0][1] if ranking else 0
    caixa(f"top {top} usuários atacados", [
        f"{TEXTO}{user:<12}{RESET}{barra(qtd, maior)}  {SUAVE}{qtd:>3}{RESET}"
        for user, qtd in ranking
    ] or [f"{SUAVE}nenhuma falha registrada{RESET}"])

    # --- Logins com sucesso ---
    caixa("logins com sucesso", [
        (f"{FORTE}▲{RESET} {TEXTO}{user:<10}{RESET}{SUAVE}← {RESET}{FORTE}{ip}{RESET}  {FRACO}suspeito{RESET}"
         if ip in suspeitos else
         f"{SUAVE}•{RESET} {TEXTO}{user:<10}{RESET}{SUAVE}← {ip}{RESET}")
        for ip, user in dados["sucessos"]
    ] or [f"{SUAVE}nenhum login com sucesso{RESET}"])

    return suspeitos, invasoes


def salvar_relatorio(caminho, arquivo_log, dados, limite, suspeitos, invasoes):
    """Salva um relatório simples em .txt (sem cores)."""
    agora = datetime.now().strftime("%d/%m/%Y %H:%M")
    falhas = dados["falhas_por_ip"]
    with open(caminho, "w", encoding="utf-8") as f:
        f.write(f"lockout - relatório gerado em {agora}\n")
        f.write(f"arquivo analisado: {arquivo_log}\n")
        f.write(f"linhas: {dados['total_linhas']} | falhas: {sum(falhas.values())} | limite: {limite}\n\n")
        f.write("IPs suspeitos:\n")
        for ip, q in sorted(suspeitos.items(), key=lambda x: -x[1]):
            f.write(f"  {ip:<17}{q:>5} falhas  ({nivel_risco(q, limite)[0]})\n")
        f.write("\nPossível invasão:\n")
        for ip, u in invasoes or [("-", "-")]:
            f.write(f"  {ip} -> {u}\n")


def main():
    parser = argparse.ArgumentParser(description="lockout - detector de brute force em logs SSH")
    parser.add_argument("-f", "--file", required=True, help="caminho do log (ex: /var/log/auth.log)")
    parser.add_argument("-t", "--threshold", type=int, default=5, help="falhas para considerar suspeito (padrão: 5)")
    parser.add_argument("--top", type=int, default=5, help="quantos usuários mostrar no ranking (padrão: 5)")
    parser.add_argument("-o", "--output", help="salvar relatório em um arquivo .txt")
    parser.add_argument("--blocklist", help="salvar IPs suspeitos em um arquivo (um por linha)")
    args = parser.parse_args()

    banner()
    dados = analisar(args.file)
    suspeitos, invasoes = mostrar(dados, args.threshold, args.top)

    if args.output:
        salvar_relatorio(args.output, args.file, dados, args.threshold, suspeitos, invasoes)
        print(f"  {SUAVE}• relatório salvo em{RESET} {TEXTO}{args.output}{RESET}")

    if args.blocklist:
        with open(args.blocklist, "w", encoding="utf-8") as f:
            f.write("\n".join(sorted(suspeitos)) + "\n")
        print(f"  {SUAVE}• {len(suspeitos)} ip(s) salvos em{RESET} {TEXTO}{args.blocklist}{RESET}")

    if args.output or args.blocklist:
        print()


if __name__ == "__main__":
    main()
