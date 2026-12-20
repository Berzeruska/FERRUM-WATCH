# 🦀 FERRUM WATCH

[🇺🇸 Read in English](README.md)
### High-Performance Log Analysis & Security Intelligence

> *Ferrum* = ferro em latim — a base do Rust. *Watch* = vigilância contínua.  
> Um analisador de logs construído para ser rápido, preciso e implacável.

---

## O que é

**Ferrum Watch** é uma pipeline de análise de logs de dois estágios:

- **Rust** — lê, parseia e classifica logs em alta velocidade usando processamento paralelo
- **Python + Plotly** — transforma os dados classificados em um dashboard interativo de segurança

Feito para quem quer entender o que está acontecendo no seu sistema sem depender de ferramentas pagas ou serviços em nuvem.

---

## Arquitetura

```
Arquivo de log (qualquer tamanho)
        │
        ▼  memory-mapped I/O
   parser.rs  ──►  RFC 3164 / RFC 5424 / Access Log
        │
        ▼  Rayon (paralelismo automático)
  classifier.rs  ──►  importance · security · log_type · anomaly_score
        │
        ▼
    logs.json / logs.csv
        │
        ▼  pandas pipeline
   analysis.py  ──►  agregações · detecção de anomalias · CSVs
        │
        ▼  Plotly
  dashboard.py  ──►  dashboard interativo no navegador
```

---

## Estrutura do projeto

```
ferrum-watch/
├── rust-analyser/
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs          ← CLI, orquestração paralela
│       ├── parser.rs        ← parsers regex (RFC 3164, RFC 5424, access log)
│       └── classifier.rs    ← motor de classificação e score de anomalia
├── data/
│   ├── system_sample.log    ← log de exemplo sintético (5000 linhas, gerado)
│   └── logs.json            ← saída do Rust
└── python-analysis/
    ├── analysis.py          ← pipeline pandas + detecção de anomalias
    └── dashboard.py         ← dashboard Plotly
```

---

## Instalação

### Dependências Rust
```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

### Compilar
```bash
cd rust-analyser
cargo build --release
```

### Dependências Python
```bash
pip install pandas plotly --break-system-packages
```

---

## Uso

### 1. Processar logs com o Rust

```bash
cd rust-analyser

# Arquivo de log qualquer
./target/release/log-analyzer \
  --input ../data/system_sample.log \
  --output ../data/logs.json \
  --format json \
  --pretty

# Só entradas suspeitas (anomaly_score >= 0.4)
./target/release/log-analyzer \
  --input /var/log/syslog \
  --output ../data/logs.json \
  --min-anomaly 0.4

# CSV em vez de JSON
./target/release/log-analyzer \
  --input /var/log/auth.log \
  --output ../data/logs.csv \
  --format csv
```

### 2. Gerar o dashboard

```bash
cd python-analysis

# Exportar HTML (recomendado)
python3 dashboard.py \
  --input ../data/logs.json \
  --export-html ../data/dashboard.html

# Abrir no navegador
xdg-open ../data/dashboard.html
```

### 3. Só a análise pandas (sem gráfico)

```bash
python3 analysis.py --input ../data/logs.json --output ./reports
```

---

## Classificações

### Nível de segurança

| Nível | Exemplos |
|-------|---------|
| `attack` | SQL injection, path traversal, brute force, port scan, reverse shell |
| `suspicious` | Failed password, invalid user, connection refused, account locked |
| `informational` | Login bem-sucedido, operações rotineiras |

### Nível de importância

| Nível | Exemplos |
|-------|---------|
| `critical` | Kernel panic, OOM killer, escalada de privilégio, ataque confirmado |
| `high` | Erros de serviço, eventos suspeitos, falhas repetidas |
| `medium` | Avisos, timeouts, alta carga |
| `low` | Operações normais do sistema |

### Tipo de log

`authentication` · `system` · `network` · `error` · `access`

---

## Formatos de log suportados

| Formato | Exemplo |
|---------|---------|
| RFC 3164 (syslog clássico) | `Jan  1 00:00:00 host sshd[123]: message` |
| RFC 5424 (syslog estruturado) | `2024-01-01T00:00:00Z host app - - - message` |
| Access log HTTP (nginx/apache) | `1.2.3.4 - - [01/Jan/2024:00:00:00 +0000] "GET / HTTP/1.1" 200 512` |

---

## Dashboard — painéis

1. **Log Entries by Type** — quantidade por categoria
2. **Importance Distribution** — donut com proporção de severidade
3. **Security Events Over Time** — linha do tempo de eventos suspicious e attack
4. **Anomaly Score Over Time** — scatter plot com linha de alerta em 0.5
5. **Threat Events by Host** — quais máquinas estão sendo mais atacadas
6. **Security Level Breakdown** — proporção geral de segurança

---

## Performance

Medido numa VM de 2 núcleos (build release com LTO):

| Arquivo | Linhas | Tempo | Pico de RAM |
|---------|--------|-------|-------------|
| `system_sample.log` | 5k | ~27 ms (classificação) | — |
| 81 MB | 1M | 2,9 s de ponta a ponta | ~695 MB |

- Leitura com `memmap2`; a memória cresce com o arquivo, porque as linhas são copiadas para um `Vec<String>` antes da passada paralela
- Classificação paralela com `rayon` — usa todos os núcleos disponíveis
- Compilação release com LTO ativado

---

## Stack técnica

| Camada | Tecnologia |
|--------|-----------|
| Parser & Classificador | Rust 2021 |
| Paralelismo | Rayon |
| I/O de arquivos grandes | memmap2 |
| Regex | regex + once_cell |
| Serialização | serde + serde_json + csv |
| CLI | clap v4 |
| Análise de dados | Python + pandas |
| Visualização | Plotly |
| Detecção de anomalias | Z-score por host |

---

## Roadmap

- [ ] Processar em blocos para a RAM ficar constante em arquivos de vários GB
- [ ] Parser para `dpkg.log`, `journald`, `auth.log`
- [ ] Leitura contínua em tempo real (`tail -f` mode)
- [ ] Alertas por e-mail / webhook quando `anomaly_score > 0.8`
- [ ] Interface web com FastAPI + React
- [ ] Modelo de ML para detecção de anomalias (Isolation Forest)
- [ ] Suporte a múltiplos arquivos em paralelo

---

## Licença

MIT — use, modifique e distribua livremente.

---

*Construído com 🦀 Rust + 🐍 Python*
