# Scanner De Portas

Scanner TCP em Python para uso em redes proprias ou explicitamente autorizadas.

> Use somente em hosts, redes e faixas onde voce tem permissao. A ferramenta inclui validacoes para reduzir uso acidental fora desse escopo, mas a responsabilidade de autorizacao continua sendo de quem executa.

## Recursos

- CLI com `Typer`.
- Saida em tabela com `Rich`.
- Varredura TCP connect com `asyncio`.
- Captura controlada de banners.
- Perfis `quick`, `default` e `full`.
- Validacao de portas, timeout, concorrencia, CIDR e confirmacao de autorizacao.
- Exportacao JSON e CSV.
- Testes automatizados com `pytest`.

## Instalacao

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Uso

```powershell
.\.venv\Scripts\scanner-de-portas.exe scan localhost --ports 22,80,443
```

Para alvos fora de `localhost`, confirme que voce tem autorizacao:

```powershell
.\.venv\Scripts\scanner-de-portas.exe scan 192.168.1.10 --ports 1-1024 --confirm-authorized
```

Usando perfis:

```powershell
.\.venv\Scripts\scanner-de-portas.exe scan localhost --profile quick
.\.venv\Scripts\scanner-de-portas.exe scan localhost --profile default
```

O perfil completo precisa de confirmacao extra:

```powershell
.\.venv\Scripts\scanner-de-portas.exe scan 127.0.0.1 --profile full --allow-full-range
```

Exportando resultados:

```powershell
.\.venv\Scripts\scanner-de-portas.exe scan localhost --ports 22,80,443 --output results.json --format json
.\.venv\Scripts\scanner-de-portas.exe scan localhost --ports 22,80,443 --output results.csv --format csv
```

## Validacoes Principais

- Portas aceitas: `80`, `22,80,443`, `1-1024`, `22,80,8000-8100`.
- Portas devem estar entre `1` e `65535`.
- Alvos fora de `localhost` exigem `--confirm-authorized`.
- CIDRs grandes, acima de 256 hosts uteis, exigem `--allow-large-scan`.
- `0.0.0.0/0` e `::/0` sao bloqueados.
- Timeout minimo: `0.1s`.
- Timeout maximo sem confirmacao extra: `10s`.
- Concorrencia maxima: `1000`.
- Banner grabbing nao tenta login, brute force, exploracao ou autenticacao.

## Desenvolvimento

```powershell
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\python.exe -m ruff check src tests
.\.venv\Scripts\python.exe -m ruff format --check src tests
.\.venv\Scripts\python.exe -m mypy src
```
