# diploma-devsecops

Дипломный проект по DevSecOps на примере блога Flaskr. Пользователи могут регистрироваться и редактировать свои записи. Приложение хранит данные в SQLite.

Исходный код и тесты взяты из [examples/tutorial проекта Pallets Flask](https://github.com/pallets/flask/tree/main/examples/tutorial). Условия распространения приведены в [LICENSE.txt](LICENSE.txt).

## Локальный запуск в PowerShell

В корне проекта выполните команды для Python 3.11.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[test]"
.\.venv\Scripts\python.exe -m pytest -q
```

При первом запуске создайте базу данных. Повторный запуск `init-db` удаляет существующие записи, поэтому команда ниже проверяет наличие файла.

```powershell
if (!(Test-Path .\instance\flaskr.sqlite)) {
    .\.venv\Scripts\python.exe -m flask --app flaskr init-db
}
.\.venv\Scripts\python.exe -m flask --app flaskr run
```

Откройте [локальную страницу блога](http://127.0.0.1:5000/). Встроенный сервер предназначен для разработки.

## Запуск через Docker Compose

В PowerShell задайте случайный ключ сессии и запустите контейнер с Gunicorn.

```powershell
$env:FLASK_SECRET_KEY = python -c "import secrets; print(secrets.token_hex(32))"
docker compose up --build --wait
```

Блог доступен по адресу [127.0.0.1:8000](http://127.0.0.1:8000/). Команда `docker compose down` останавливает стенд и сохраняет том с базой SQLite. При смене ключа потребуется войти в блог заново.

## Проверки GitHub Actions

При отправке в main, создании или обновлении pull request и ручном запуске workflow выполняет pytest, собирает образ и запускает временный стенд. После регистрации и входа тест создаёт пост, пересоздаёт контейнер и проверяет, что запись по-прежнему отображается. В конце прогона GitHub Actions удаляет тестовый том на своём runner.

## Статический анализ (SAST)

Задание [sast](.github/workflows/ci.yml) выполняется параллельно с тестами. Bandit анализирует синтаксическое дерево Python. Semgrep применяет наборы `p/python` и `p/flask` к прикладному коду, включая работу с запросами SQLite. Версии сканеров закреплены в [security/requirements.txt](security/requirements.txt). Наборы правил из реестра Semgrep могут обновляться между запусками.

[Локальные правила](security/semgrep.yml) ищут отключение экранирования Jinja, подстановки в JavaScript внутри шаблонов и загрузку расширений SQLite в SQL-файлах. Это точечные проверки по тексту. Они не охватывают все варианты синтаксиса и потоки данных между Python и HTML.

[Проверка отчётов](security/summary.py) сравнивает списки просканированных файлов с содержимым `flaskr/` и `wsgi.py`. Пропуск файла, отсутствие отчёта или ошибка анализатора приводят к сбою задания. Количество находок выводится в сводке запуска. Решение о блокировке релиза по уровню риска относится к следующему этапу Security Gateway.

В GitHub откройте **Actions → Проверка Flaskr → нужный запуск → Artifacts → sast-reports**. Архив содержит `bandit.json` и `semgrep.json`. Срок хранения — 30 дней.

При первом локальном анализе Bandit указал на фиксированное значение ключа сессии в `flaskr/__init__.py` (B106). Теперь при локальном запуске приложение генерирует случайный ключ. Контейнер получает постоянный ключ через `FLASK_SECRET_KEY`. После замены повторный запуск Bandit прошёл без находок.
