# ssh-frps-client

Начальная реализация клиента для управления `ssh-frps` по согласованному SSH-контракту. Исходная [рекомендация клиента](https://github.com/spicicpein/ssh-frps/blob/main/Recomendation%20for%20CLIENT.txt) находится в серверном репозитории; локальная [рекомендация сервера](./Recomendation%20for%20SERVER.txt) — в этом репозитории.

## Текущий этап

Реализованы вывод детерминированного Ed25519 SSH-ключа из control token по HKDF-SHA256, SSH-подключение пользователем `winssh-control`, закрепление host key при первом интерактивном подключении (TOFU), запросы подсистемы `winssh-control` в формате JSON Lines и команды `hello`, `status` и `ports`. Команда `serve` поддерживает TCP port-forward, открытие списка портов из `ports.list` и SOCKS5 CONNECT через SSH `direct-tcpip`. Есть unit-тесты тестовых векторов, проверки адреса Yggdrasil, forwarding и ограничения длины ответа.

Подключение пока использует системную маршрутизацию IPv6 Yggdrasil. Встроенный userspace Yggdrasil, автоматическое переподключение, редактор конфигурации и GUI ещё не реализованы. Серверная реализация управляющего контракта тоже должна быть проверена отдельно; сообщение `unknown_op` означает, что соответствующая операция на сервере пока отсутствует.

## Сборка

Требуется Go 1.26 или новее:

```sh
go test ./...
go build -trimpath -o ssh-frps-client .
```

GitHub Actions запускает тесты и собирает Windows amd64, Linux amd64/arm64 и macOS arm64. CI пока не публикует релизы автоматически.

## Использование

Создайте token-файл с байтами секрета без завершающего перевода строки. Токен не передаётся аргументом командной строки:

```sh
printf %s 'ваш-control-токен' > token.txt
chmod 600 token.txt

./ssh-frps-client keygen --token-file token.txt
./ssh-frps-client hello --address '200:1234::1' --token-file token.txt
./ssh-frps-client status --address '200:1234::1' --token-file token.txt
./ssh-frps-client ports --address '200:1234::1' --token-file token.txt
./ssh-frps-client rpc config.get --address '200:1234::1' --token-file token.txt

# Один локальный TCP-forward: 127.0.0.1:3389 -> сервер 127.0.0.1:3389
./ssh-frps-client serve --address '200:1234::1' --token-file token.txt --forward 3389=127.0.0.1:3389

# Открыть все порты из ports.list и локальный SOCKS5
./ssh-frps-client serve --address '200:1234::1' --token-file token.txt --auto-ports --socks 127.0.0.1:1080
```

Ключи из файла читаются точно как записаны; лишний пробел или `\n` изменит производный SSH-ключ. `keygen` показывает только публичный ключ и fingerprint.

При первом подключении программа отображает fingerprint SSH host key и просит вручную ввести `yes`. После этого ключ сохраняется в пользовательском каталоге конфигурации `ssh-frps-client/known_hosts`. При изменении host key подключение прекращается; не удаляйте закреплённый ключ, пока не проверите причину смены.

Yggdrasil-адрес должен входить в `0200::/7`. Порт по умолчанию — 22. Изменить его можно флагом `--port`; таймаут задаётся `--timeout`.

`serve --forward LOCAL=HOST:PORT` повторяется для нескольких listeners. Локальный listener всегда привязывается к `127.0.0.1`. При `--auto-ports` клиент использует `local_port` сервера, а если он занят — ищет свободный порт в диапазоне 20000–60000. SOCKS5 привязывается только к loopback и не включает UDP ASSOCIATE/BIND. Во время работы команды Ctrl+C завершает соединение. Автоматическое восстановление SSH после сетевого обрыва пока не реализовано.

Для остальных операций control protocol доступна `rpc OP --params-file params.json`. Например, `config.validate` принимает файл вида `{"text":"...TOML..."}`; `config.put` должен получать `text`, `base_version`, `apply` и остальные параметры из JSON-файла. Не кладите секреты в командную строку. Команда вызывает указанную операцию на сервере как есть, поэтому для записи конфигурации сначала изучите `config.validate`, `base_version` и требование подтверждения/автоотката в серверном контракте. Реальная доступность зависит от версии сервера и его `capabilities`.

## GitHub Actions и релизы

Workflow `.github/workflows/ci.yml` имеет только `contents: read`: он тестирует и собирает артефакты, но не может публиковать релизы. Для отдельной публикации релиза нужно добавить отдельный workflow/job с `contents: write` только этому job. Не храните токен frps или control token в CI secrets: сборка бинарника в них не нуждается.
