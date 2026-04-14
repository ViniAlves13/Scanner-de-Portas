# Plano Do Scanner De Portas Em Python

## Resumo

Criar um scanner de portas TCP em Python, iniciado como uma CLI simples para redes autorizadas. A primeira versão deve usar varredura `TCP connect` com tentativa controlada de captura de banners, sem exigir privilégios administrativos. A evolução deve ir de um scanner local e seguro para uma ferramenta mais completa, com relatórios, perfis de scan, detecção básica de serviços, testes fortes e limites anti-abuso.

Assumir como regra central: o scanner só deve ser usado em máquinas, redes e faixas onde há autorização explícita.

## Etapas De Evolução

### Versão 0.1: Base Do Projeto

- Criar estrutura Python com `src/`, `tests/`, `pyproject.toml`, `README.md` e `.gitignore`.
- Configurar ambiente virtual com `venv`.
- Implementar CLI inicial com comandos como:
  - `scan <target> --ports 22,80,443`
  - `scan <target> --ports 1-1024`
  - `--timeout`
  - `--concurrency`
  - `--confirm-authorized`
- Usar `asyncio.open_connection()` para testar portas TCP.
- Resultado inicial no terminal: host, porta, estado e tempo de resposta.

### Versão 0.2: Captura De Banners

- Após detectar porta aberta, tentar ler banner com timeout curto.
- Para serviços que exigem estímulo simples, enviar probes seguros e mínimos, por exemplo:
  - HTTP: `HEAD / HTTP/1.0`
  - SMTP/FTP/SSH: tentar leitura inicial sem autenticação.
- Limitar leitura de banner a poucos bytes, por exemplo `1024` ou `2048`.
- Sanitizar saída para evitar caracteres de controle estranhos no terminal.
- Classificar serviço de forma básica por porta e/ou banner, sem prometer identificação perfeita.

### Versão 0.3: Múltiplos Alvos E Relatórios

- Aceitar IP, hostname e CIDR autorizado.
- Expandir CIDR usando `ipaddress`, com limite máximo padrão de hosts.
- Adicionar saída em JSON e CSV:
  - `--output results.json`
  - `--format json`
  - `--format csv`
- Criar modelo interno de resultado com campos:
  - `target`
  - `resolved_ip`
  - `port`
  - `state`
  - `latency_ms`
  - `banner`
  - `service_guess`
  - `error`
  - `scanned_at`

### Versão 0.4: Qualidade De Scan

- Adicionar presets:
  - `--profile quick`: portas comuns, timeout baixo.
  - `--profile default`: portas comuns ampliadas.
  - `--profile full`: 1-65535, exige confirmação extra.
- Adicionar retries opcionais para reduzir falsos negativos.
- Separar claramente estados:
  - `open`
  - `closed`
  - `filtered_or_timeout`
  - `unreachable`
  - `error`
- Criar resumo final por host: abertas, fechadas, timeout, erros.

### Versão 1.0: Versão Avançada Estável

- Arquitetura modular:
  - camada de CLI
  - camada de validação
  - motor de scan
  - captura de banners
  - renderização de resultados
  - exportação
- Testes automatizados cobrindo validação, parsing de portas, scan em servidor local fake e exportação.
- Documentação de uso seguro.
- Configuração de lint, format, tipagem e CI local.
- Opcionalmente preparar base para uma futura API web, sem construir frontend nesta etapa.

## Ferramentas

- Linguagem: Python 3.14 no ambiente atual, mantendo código compatível com Python 3.12+ quando possível.
- CLI: `Typer` ou `Click`; recomendação: `Typer`, pela ergonomia e tipagem.
- Saída no terminal: `Rich`, para tabelas e mensagens claras.
- Rede: biblioteca padrão com `asyncio`, `socket`, `ipaddress`, `ssl` quando necessário.
- Testes: `pytest`, `pytest-asyncio` e `coverage`.
- Qualidade: `ruff` para lint e format.
- Tipagem: `mypy` ou `pyright`; recomendação inicial: `mypy`.
- Empacotamento: `pyproject.toml`.
- Versionamento: Git.
- Futuro opcional: `FastAPI` para expor API, somente depois da CLI estar estável.

## Regras De Validação

- O usuário deve informar `--confirm-authorized` para executar scans fora de `localhost`.
- Bloquear por padrão faixas amplas demais, como `0.0.0.0/0`.
- Para CIDR, limite inicial recomendado:
  - até 256 hosts por execução sem flag extra.
  - acima disso, exigir `--allow-large-scan`.
- Portas devem estar entre `1` e `65535`.
- Aceitar formatos de portas:
  - porta única: `80`
  - lista: `22,80,443`
  - intervalo: `1-1024`
  - combinação: `22,80,8000-8100`
- Rejeitar intervalos invertidos, duplicados devem ser normalizados.
- Timeout deve ter limites:
  - mínimo: `0.1s`
  - padrão: `1.0s`
  - máximo sem confirmação extra: `10s`
- Concorrência deve ter limites:
  - padrão: `100`
  - máximo inicial: `1000`
  - reduzir automaticamente para scans grandes se necessário.
- Banner grabbing deve:
  - ter timeout próprio menor ou igual ao timeout da conexão.
  - limitar bytes lidos.
  - nunca tentar login, brute force, exploração ou autenticação.
  - sanitizar texto antes de exibir ou salvar.
- Hostnames devem ser resolvidos antes do scan e erros de DNS devem ser reportados sem travar a execução.
- O scanner deve encerrar de forma limpa com `Ctrl+C`, exibindo resultados parciais quando possível.

## Testes E Critérios De Aceite

- Testar parsing de portas com entradas válidas e inválidas.
- Testar validação de IP, hostname e CIDR.
- Testar bloqueio de scans sem `--confirm-authorized`.
- Testar limites de timeout, concorrência e tamanho de CIDR.
- Criar servidores TCP locais fake durante testes para simular:
  - porta aberta com banner.
  - porta aberta sem banner.
  - porta fechada.
  - timeout.
- Testar exportação JSON/CSV quando essa etapa for implementada.
- Critério de aceite da primeira versão:
  - rodar via CLI.
  - escanear `localhost` e alvos autorizados.
  - identificar portas TCP abertas.
  - capturar banners simples quando disponíveis.
  - validar entradas perigosas ou inválidas.
  - ter testes passando com `pytest`.
  - ter lint passando com `ruff`.

## Assumptions

- O projeto começa do zero no diretório atual.
- A primeira entrega será CLI simples, não interface web.
- O método inicial será TCP connect com captura de banners, sem SYN scan/raw packets.
- O uso previsto inclui redes autorizadas, então o projeto terá validações explícitas contra uso acidental ou abusivo.
- Funcionalidades ofensivas, exploração de vulnerabilidades, brute force e bypass de autenticação ficam fora do escopo.
