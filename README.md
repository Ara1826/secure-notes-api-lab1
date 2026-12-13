# Личные заметки

Учебное REST API на Flask и SQLite. Пользователь получает токен, создаёт заметку и читает свои записи. Каждая заметка принадлежит одной учётной записи.

## Запуск

Нужны Python 3.12 и PowerShell. Команды выполняются из каталога проекта.

~~~powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:JWT_SECRET = & .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"
.\.venv\Scripts\python.exe -m flask --app app create-user student
.\.venv\Scripts\python.exe -m flask --app app run
~~~

При создании пользователя введи пароль длиной от 12 до 256 символов дважды. Сервер слушает на 127.0.0.1:5000. SQLite хранит данные в instance/notes.sqlite. Ключ задаётся один раз для процесса сервера. Смена ключа делает ранее выданные токены недействительными.

## Методы

| Метод | Данные запроса | Успех |
| --- | --- | --- |
| POST /auth/login | JSON с полями login и password | 200, access_token и срок действия |
| POST /api/data | Bearer-токен и JSON с полем text (1–500 символов) | 201, номер и текст заметки |
| GET /api/data | Bearer-токен | 200, массив notes текущего пользователя |

Пример для второго окна PowerShell. Пароль вводится в диалоге Get-Credential. Он должен совпадать с заданным при создании пользователя.

~~~powershell
$base = 'http://127.0.0.1:5000'
$credential = Get-Credential -UserName student -Message 'Пароль учебного пользователя'
$body = @{login=$credential.UserName; password=$credential.GetNetworkCredential().Password} | ConvertTo-Json
$session = Invoke-RestMethod "$base/auth/login" -Method Post -ContentType application/json -Body $body
$headers = @{Authorization="Bearer $($session.access_token)"}
Invoke-RestMethod "$base/api/data" -Method Post -Headers $headers -ContentType application/json -Body '{"text":"A < B & C"}'
Invoke-RestMethod "$base/api/data" -Headers $headers | ConvertTo-Json
curl.exe -i "$base/api/data"
~~~

В последнем запросе заголовок Authorization отсутствует, поэтому ожидается 401. Неверный пароль, просроченный JWT и неверная подпись также дают 401. Пустая заметка или неверный тип поля дают 400.

## Защита

- В SQL-запросах значения передаются отдельно через параметры SQLite. Апостроф в логине остаётся символом строки.
- База хранит соль и хеш пароля scrypt. Проверка при входе использует параметры и соль из сохранённого хеша.
- Сервер выдаёт JWT на 15 минут. Общий обработчик защищённых методов проверяет подпись HS256, срок действия, издателя и получателя. В sub записан идентификатор пользователя. По нему SQL-запрос выбирает только его заметки.
- Исходный текст заметки хранится в базе. При выдаче API экранирует специальные HTML-символы. Ответ имеет тип application/json и заголовок X-Content-Type-Options: nosniff. За пределами локального стенда для передачи пароля и токена нужен HTTPS.

## Автоматические проверки

На каждый push и pull request GitHub Actions запускает четыре теста, Bandit для кода приложения, pip-audit для закреплённых версий пакетов и OWASP Dependency-Check для дистрибутивов Python. Dependency-Check загружает сведения из NVD и завершает шаг ошибкой при CVSS от 9. Отчёты HTML и JSON доступны в артефактах запуска. [История запусков](https://github.com/Ara1826/secure-notes-api-lab1/actions/workflows/ci.yml).

Локальная проверка после активации виртуального окружения:

~~~shell
python -m pip install -r requirements-check.txt
python -m unittest -v
python -m bandit app.py
python -m pip_audit --strict --no-deps --disable-pip -r requirements.txt
~~~

### Результаты CI

Скриншоты итоговых строк журнала из [успешного запуска № 1](https://github.com/Ara1826/secure-notes-api-lab1/actions/runs/49101371737).

![Bandit и pip-audit](evidence/actions-checks.png)

![OWASP Dependency-Check](evidence/actions-odc.png)

Dependency-Check сопоставил PyJWT с CVE-2025-45770. В записи NVD указан проект lcobucci/jwt для PHP, поэтому совпадение для Python-пакета PyJWT ложное. [Запись NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-45770).
