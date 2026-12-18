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
