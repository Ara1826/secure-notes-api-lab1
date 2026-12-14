# Личные заметки на Java

Учебное REST API на Java 17 и SQLite. Веб-сервер входит в JDK, сборка выполняется Maven.

## Запуск в cmd

Нужны JDK 17 или новее и Maven. Сгенерируй ключ командой jshell и скопируй напечатанное значение.

~~~text
jshell
byte[] bytes = new byte[32]; new java.security.SecureRandom().nextBytes(bytes); System.out.println(java.util.HexFormat.of().formatHex(bytes));
/exit
~~~

~~~bat
set JWT_SECRET=ТВОЙ_СЛУЧАЙНЫЙ_КЛЮЧ
mvn compile exec:java -Dexec.args="create-user student"
mvn exec:java
~~~

При создании пользователя введи тестовый пароль (от 12 символов, до 72 байт UTF-8). После запуска открой http://127.0.0.1:5000 в браузере. Страница позволяет войти, добавить заметку, обновить список и проверить отказ без токена. Справа видны методы, адреса и коды ответа. База хранится в notes.sqlite.

Для проверки напрямую через API открой ещё одно окно cmd.

~~~bat
curl -i -H "Content-Type: application/json" -d "{\"login\":\"student\",\"password\":\"Test-password-123\"}" http://127.0.0.1:5000/auth/login
set TOKEN=СКОПИРУЙ_ACCESS_TOKEN
curl -i -H "Authorization: Bearer %TOKEN%" -H "Content-Type: application/json" -d "{\"text\":\"A < B & C\"}" http://127.0.0.1:5000/api/data
curl -i -H "Authorization: Bearer %TOKEN%" http://127.0.0.1:5000/api/data
curl -i http://127.0.0.1:5000/api/data
~~~

В примере подставь пароль, который задал при создании пользователя. Ожидаемые коды по порядку — 200, 201, 200 и 401.

## Защита и CI

- SQLite получает данные через параметры JDBC PreparedStatement. Значение логина не может изменить структуру SQL-запроса.
- Пароль хранится как хеш bcrypt со случайной солью. При успешном входе сервер выдаёт подписанный JWT на 15 минут. Общая проверка обоих методов /api/data проверяет подпись, срок, издателя и получателя. Владелец заметки берётся из sub.
- Сервер экранирует HTML-символы в тексте заметок при выдаче. Ответы идут как application/json с nosniff.
- Команда `mvn verify spotbugs:check` запускает тесты и анализ Java-кода. GitHub Actions дополнительно проверяет зависимости OWASP Dependency-Check и сохраняет отчёты в артефакты. [Запуски CI](https://github.com/Ara1826/secure-notes-api-lab1/actions/workflows/ci.yml).
- Первый запуск выявил CVE-2026-54515 в Jackson 2.21.4. Зависимость обновлена до 2.21.10. [Запись NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-54515).


## Результаты проверок

Охват основного кода и библиотек подтверждается отдельным шагом Verify complete analysis coverage. Он сравнивает все скомпилированные классы приложения с ClassStats отчёта SpotBugs. Полное дерево compile/runtime-зависимостей Maven, включая транзитивные, сравнивается с JAR-файлами в отчёте Dependency-Check, а содержимое файлов сверяется по SHA-256. Любое расхождение завершает CI ошибкой. Файлы dependency-tree.txt, dependency-tree.json и coverage.txt доступны в артефактах запуска. В выбранный охват входят код и зависимости работающего приложения. JUnit относится к тестовому окружению.

Четыре HTTP-теста прошли. SpotBugs сообщил total_bugs=0. OWASP Dependency-Check проверил 11 зависимостей и сообщил Vulnerabilities Found=0.

[Успешный запуск с отчётами](https://github.com/Ara1826/secure-notes-api-lab1/actions/runs/49280579921).

![Страница GitHub Actions](evidence/ci-page.png)

![Отчёт SpotBugs из артефактов CI](evidence/sast-report.png)

![Отчёт Dependency-Check из артефактов CI](evidence/sca-report.png)
