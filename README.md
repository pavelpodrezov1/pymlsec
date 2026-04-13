# pymlsec

pymlsec — CLI-инструмент для аудита зависимостей, уязвимостей и лицензий при развёртывании ML-моделей.

## Что делает
- Собирает список установленных пакетов (окружение исполнения) и их версии.
- Генерирует SBOM в формате CycloneDX JSON.
- Проверяет уязвимости по:
  - OSV (api.osv.dev)
  - GitHub Advisory Database (через REST /advisories)
  - NVD (обогащение по CVE через NVD CVE API 2.0)
  - БДУ ФСТЭК (через выгрузку vulxml.zip, сопоставление по CVE)
- Проверяет лицензии (метаданные пакетов + fallback PyPI JSON API), нормализует в SPDX.

## Установка (рекомендуется venv)
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -U pip
python -m pip install -e ".[dev]"

