# Протокол проверок стенда GDPR с Kali Linux

**Дата:** 21.12.2026  
**Стенд:** videoserver `192.168.56.240` (Ubuntu 24.04, Apache 2 + PHP 8.3);
WSL/Windows-хост `192.168.56.1` (проброс `2222/8081/8090/8091`);
Kali `192.168.56.60` (`kali-pentest`, host-only), `eth1` `10.0.3.15` (NAT, интернет).  
**Инструменты:** `nmap 7.95`, `curl`, OpenSSH, `openssl`, `lynis 3.0.9`,
`sec-audit` (через панель), `nikto`/`sslscan`/`whatweb` (попытка).  
**Условия:** проверки выполнялись в лабораторной host-only сети, без DoS и без
перебора паролей; цель — проверить реализованные задачи 1–4 и зафиксировать
остаточные риски.

---

## 0. Статус на 23.12.2026 (после исправлений)

**Важно:** раздел 2 ниже — это историческая фиксация состояния на 21.12.2026.
На 23.12.2026 находки F-01…F-11 закрыты или существенно ограничены; новые
сырые выводы лежат в файлах 13–17. Дополнительно закрыты задачи MFA и
резервирования Vault (F-12, F-13); их выводы — в файлах 20–22.

**Где выполнялись проверки.** Kali-ВМ `192.168.56.60` в момент обновления была
недоступна (нет ARP/SSH на `192.168.56.60`), поэтому итоговые проверки выполнены
с WSL/Windows-хоста (`192.168.56.1`) и с самого сервера `192.168.56.240`.
Это честно указано как ограничение повторного прогона с Kali; сам стенд и
команды проверок при этом те же.

| ID | Было (21.12.2026) | Стало (23.12.2026) | Доказательство |
|---|---|---|---|
| F-01 | HTTP 80 отдавал панель и логин, cookie без Secure | Порт 80 — только `301` на `https://192.168.56.240/` (включая `/ws`), заголовки безопасности на редиректе; HTTPS — HSTS; cookie под HTTPS `Secure` | `13-fixes-server`, `15-fixes-wsl` |
| F-02 | WSL SSH `2222` предлагал `publickey,password` | В WSL `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `PermitRootLogin no`, `X11Forwarding no`, `MaxAuthTries 3`; вход только по ключу. Внешний проброс `192.168.56.1:2222` удалён; для удобства оставлен локальный `127.0.0.1:2222` (только с Windows-хоста); `2222/tcp` с сервера — filtered | `13-fixes-server`, `15-fixes-wsl` |
| F-03 | WS принимал `TOGGLE_MASK`/`KEY:` без сессии, `?unmask=true` не проверялся, сырой 8081 был доступен | `TOGGLE_MASK`/`KEY:` удалены. WS проверяет сессию через `auth.php?action=me`; снятие маски — только по короткоживущему HMAC-grant (120 с), выданному `api.php?action=auth` после проверки доли; grant привязан к логину/роли; сессия перепроверяется каждые 10 с, после logout соединение закрывается. Сырой 8081 привязан к `127.0.0.1` WSL, Windows-проброс 8081 удалён; Apache ходит к WS через reverse-SSH туннель `127.0.0.1:18081` | `14-fixes-ws`, `15-fixes-wsl` |
| F-04 | SAN сертификата без `192.168.56.240` | Перевыпущен сертификат с SAN `videoserver`, `localhost`, `192.168.56.240`, `192.168.56.50`, `127.0.0.1`; проверка `curl --cacert` → 200 | `13-fixes-server`, `15-fixes-wsl` |
| F-05 | Старый `index.php` отдавался с 200 | `index.php`, `index.php.old`, `app.js`, `gdpr_api_body.inc.php` вынесены из web-root в `/home/kate/legacy-web-backup-*`; `/index.php` и `/app.js` → 404 | `17-fixes-web` |
| F-06 | Простые пароли ролей, нет rate limit входа | Пароли ролей заменены на длинные случайные (в `cache/users.json` только bcrypt-хеши); на `auth.php?action=login` — 5 ошибок за 60 с на IP, затем 429 + `Retry-After`; старые пароли → 401 | `16-fixes-auth` |
| F-07 | `key_provider.py` писал обе доли Шамира в `/keys` | Запись долей на диск удалена; том `/keys` убран из compose; существующие доли удалены; ключ восстанавливается из файла sb и Vault (director), при недоступности любого источника — fail closed | `15-fixes-wsl`, `22-vault-split-20261223` |
| F-08 | Публичный туннель не запускался | Временно запущен публичный HTTPS-туннель Pinggy (ссылка живёт 60 мин); Cloudflare Quick Tunnel блокируется провайдером на `api.trycloudflare.com`, `localhost.run` URL не выдал. Публичная эксплуатация не заявляется; для постоянной нужны VPS/домен или именованный туннель | — |
| F-09 | LUKS-том не смонтирован | `/dev/sdb` открыт как `zm_crypt`, смонтирован в `/mnt/zm-encrypted`; добавлены `/etc/crypttab`, `/etc/fstab` и root-only ключ `/etc/luks-zm.key`; проверено после перезагрузки | `13-fixes-server` |
| F-10 | 62+ обновления, 39 security | Установлены обновления, `upgradable=0`, `security=0`; перезагрузка выполнена, ядро `6.8.0-163-generic`; `sec-audit` — 100/100 | `13-fixes-server` |
| F-11 | SSH предлагал legacy `hmac-sha1`/`umac-64` | В `sshd` сервера и WSL заданы только `hmac-sha2-512-etm`, `hmac-sha2-256-etm`, `umac-128-etm` | `13-fixes-server`, `15-fixes-wsl` |
| F-12 | MFA отсутствовал: публичный вход защищён только паролем | Внедрён TOTP (RFC 6238) для всех ролей: без кода сессия не даёт доступа, код действует 30 с, повтор кода запрещён, резервные коды, лимит 5 попыток / 5 мин, аудит; WebAuthn/HSM нет | `20-mfa-20261223` |
| F-13 | Обе доли Шамира в одном Vault; бэкапа и проверки восстановления нет | Доля `sb` вынесена в файл вне Vault (read-only в контейнерах), `director` остаётся в Vault; ключ 32 байта; без источника — fail closed. Vault можно сохранить и проверить восстановление (`vault_backup.sh`). Vault HA нет, доля sb остаётся на том же узле | `21-vault-backup-20261223`, `22-vault-split-20261223` |

**Что остаётся честно указать (не выдавать за исправленное):**
- Kali-ВМ `192.168.56.60` была недоступна; итоговые проверки — с WSL и сервера.
- Внешние пробросы `2222` и `8081` на Windows-хосте удалены; для удобства
  оставлен локальный `127.0.0.1:2222` (SSH к WSL только с этого хоста), а
  `2222/tcp` с сервера — filtered.
- Камера `192.168.100.208:8554` в момент проверки недоступна: WS-тесты
  подтверждают авторизацию/отказы и отсутствие кадров (`no_frame`), но
  визуальную разницу «маска/без маски» на живом кадре в этот прогон не снимали.
- ZM off, YARA off, 30-суточный архив на 20-ГБ диск не помещается, один узел
  Vault (есть бэкап и `restore-check`, но нет HA), доля `sb` вынесена из Vault,
  но остаётся на том же узле; нет HSM и WebAuthn; неполное покрытие моделей
  манифестом, неполная количественная оценка полноты маскирования.
- LUKS-том разблокируется root-only ключом `/etc/luks-zm.key`; это компромисс
  для автомонтирования, а не HSM.
- Публичный доступ сейчас — временный Pinggy (60 мин); Cloudflare Quick Tunnel
  на этом провайдере не работает, постоянная публикация требует VPS/домена.

Сырые выводы этого обновления: `13-fixes-server-20261223.txt`,
`14-fixes-ws-20261223.txt`, `15-fixes-wsl-20261223.txt`,
`16-fixes-auth-20261223.txt`, `17-fixes-web-20261223.txt`,
`18-final-check-20261223.txt`, `19-public-tunnel-20261223.txt`,
`20-mfa-20261223.txt`, `21-vault-backup-20261223.txt`,
`22-vault-split-20261223.txt`, `23-ws-mfa-20261223.txt`,
`24-format-20261223.txt` (проверка параметров оформления записки:
A4, поля, 18/12 пт, подписи и примечания, 32 источника).

Оформление записки приведено к требованиям кафедры: A4, поля 3/1,5/2/2 см,
Times New Roman 14, интервал «точно 18 пт», абзацный отступ 1,25 см,
промежутки 3/2/1 интервала через пустые абзацы 18/12 пт, подписи рисунков
и таблиц 13 пт, примечания 12 пт, таблицы удерживаются на одной странице
(`keep_with_next`); все текущие таблицы помещаются на одну страницу.
После добавления строк/текста в Word нужно проверить, не разорвалась ли
таблица; при разрыве вручную добавить «Продолжение таблицы X» /
«Окончание таблицы X». TOC-поле обновляется в Word (F9 или подтверждение
обновления полей при открытии).

---

## 1. Проверенные требования (задачи 1–4)

| № | Проверка | Результат |
|---|---|---|
| 1 | Периметр сервера `nmap -Pn -sT -p- --min-rate 1000 192.168.56.240` | открыты только `22/tcp ssh`, `80/tcp http`, `443/tcp https`; остальные 65532 — `filtered` |
| 2 | SSH сервера без ключа (`PreferredAuthentications=none`) | `Permission denied (publickey)` — вход по паролю выключен |
| 3 | Анонимный доступ к API | `api.php?action=vault` → 401, `upload.php?action=status` → 401, `unmask.php` → 401 |
| 4 | Прямой HTTP-доступ к `cache/` и старым копиям | `job_token.txt` / `users.json` / `audit.log` → 403; `index.html.bak-*` → 403 |
| 5 | RBAC `operator` | вход 200; `me`: `operator/operator`; `api.php?action=auth` → 403; `upload.php?action=submit` → 403; `unmask.php` → 403 |
| 6 | Просмотр аудита под `operator` | `api.php?action=audit` → 200; `audit_verify` → 200 |
| 7 | Токен job-api | `/health` без токена → 200; `/status` без токена → 401; `/status` с токеном → 200 |
| 8 | Rate limit `/enqueue` (30 запросов с токеном) | 5 × 400 (нет параметров job) + 25 × 429; `Retry-After: 12` |
| 9 | Callback-секрет `advance/finalize` | без секрета → 403; с секретом → 200 (job не найден) |
| 10 | Цепочка аудита | `audit_verify` → `{"ok":true,"count":23,...}` |
| 11 | Подмена аудита: удалить строку 2 | `{"ok":false,"broken_at":2,"error":"prev не совпадает..."}` |
| 12 | Удалить последнюю строку | `{"ok":false,"broken_at":23,"error":"Строка удалена в конце журнала (якорь: 23 записей)"}` |
| 13 | Восстановление аудита | `{"ok":true,"count":23,...}` |
| 14 | Целостность моделей | чистый манифест → 3 × OK; порча байта `yolo11n.pt` → verifier exit 1; `torch_worker.py` и `torch_stream.py` → `RuntimeError: Модель yolo11n.pt повреждена/подменена`; после восстановления → 3 × OK |
| 15 | Vault через панель (operator) | `api.php?action=vault` → `Работает (Unsealed)`, 4 секрета Vault (rtsp, mysql, director torch/paddle); доли sb — в файлах вне Vault |

Сырые выводы: `01-recon-auth.txt`, `02-token-exposure.txt`,
`04-audit-tamper.txt`, `05-model-integrity.txt`, `07-callback-secret.txt`,
`08-system-scans.txt`, `09-lynis-server.txt`, `10-sec-audit.json`,
`11-fail2ban-ban.txt`, `12-tls-openssl.txt`.

---

## 2. Дополнительные наблюдения и находки (состояние на 21.12.2026)

> Ниже — исходная фиксация «до исправлений». Актуальные статусы и проверки —
> в разделе 0.

### F-01. Порт 80 отдаёт панель без редиректа на HTTPS (важно)

`http://192.168.56.240/` отвечает `200 OK`, а не редиректом на `https://`.
Логин по HTTP работает: `http_login=200`, `http_me={"logged_in":true,...}`,
`http_audit=200`. Cookie сессии при этом выдаётся **без** флага `Secure`;
по HTTPS тот же cookie имеет `secure`.

Последствия: пароль и сессионный cookie можно перехватить в открытом виде,
если пользователь откроет HTTP-адрес. В
`/etc/apache2/sites-enabled/gdpr.conf` нет `Redirect`/`RewriteCond` на 443.  
**Рекомендация:** добавить в port-80 vhost постоянный редирект на
`https://192.168.56.240/` (или закрыть 80), проверить `curl -I`.

### F-02. SSH в WSL на `192.168.56.1:2222` разрешает пароль (важно)

`nmap` с Kali: `2222/tcp open`. Проверка методов:
`Permission denied (publickey,password)` — `sshd` в WSL предлагает вход по
паролю. Это старый проброс для SSH-моста; новый job-api работает по HTTP и
через SSH к WSL не ходит.  
**Рекомендация:** убрать проброс `2222` (или закрыть его firewall-ом), а в WSL
выставить `PasswordAuthentication no` / `KbdInteractiveAuthentication no`;
для администрирования оставить локальный `ssh -p 22 kate@127.0.0.1`.

### F-03. Порт `8081` и WebSocket снятия маски не защищены (важно для эфира)

С Kali `8081/tcp open` на `192.168.56.1`. Сейчас контейнер `torch-stream`
остановлен, поэтому HTTP-запрос получает `connection reset`; при запущенном
эфире порт отдаёт сырой WebSocket в обход панели.

Дополнительно по коду `torch_stream.py` (строки ~255–270):

- `handler()` принимает от любого подключившегося сообщение
  `TOGGLE_MASK` и переключает `is_unmasked`;
- сообщение `KEY:` с двумя произвольными base64-строками тоже снимает маску;
- параметр `?unmask=true` в `handler()` вообще не проверяется;
- проверки сессии/роли и `/authcheck` на стороне WS нет.

**Последствия:** любой клиент в host-only сети (и любой, у кого будет
публичная ссылка/туннель) может увидеть поток без масок, не входя в панель.  
**Рекомендация до защиты:** закрыть 8081 для всех, кроме сервера
(`192.168.56.240`), и/или переделать WS: проверять cookie/роль через
`auth.php?action=me`, разрешать `unmask=true` только `security`/`director`,
удалить `TOGGLE_MASK` и `KEY:`. До этого не поднимать эфир на публичной ссылке.

### F-04. Сертификат не содержит `192.168.56.240`

Сертификат `server.crt` подписан локальным **GDPR Lab Root CA**, но в SAN:
`videoserver`, `localhost`, `192.168.56.50`, `127.0.0.1`. Адреса `192.168.56.240`
нет, поэтому браузер предупреждает при открытии `https://192.168.56.240/`
даже после доверия CA.  
Скрипт перевыпуска подготовлен: `/tmp/fix_cert_san.sh`
(локальная копия [server/fix_cert_san.sh](../server/fix_cert_san.sh));
CA для импорта: [server/gdpr-ca.crt](../server/gdpr-ca.crt).  
**Рекомендация:** выполнить перевыпуск через интерактивный `sudo` и импортировать
CA в Windows; для публичной ссылки без предупреждений — Cloudflare Quick Tunnel
(скрипты `/home/kate/tunnel_start.sh` / `tunnel_stop.sh`), но сам туннель ещё не
запускался.

### F-05. Старый `index.php` доступен

`https://192.168.56.240/index.php` → 200. Данные через него без сессии не
получить (API отдают 401), но это старый интерфейс и лишняя поверхность.  
**Рекомендация:** удалить или запретить в `.htaccess` (`Require all denied`
для `index.php`, `index.old`, `app.js` — после проверки, что они не нужны).

### F-06. Пароли ролей простые, rate limit на форме входа нет

У трёх ролей (`operator`/`security`/`director`) простые пароли; в
`cache/users.json` лежат только хеши, сами значения — в отдельной записке,
не в этом протоколе. В `auth.php` нет ограничения попыток. Брутфорс-тест
(hydra) не запускался, но по коду защита от перебора отсутствует.  
**Рекомендация:** длинные случайные пароли + лимит попыток на IP/логин
(и/или fail2ban-фильтр на `auth.php?action=login`).

### F-07. Обе доли Шамира снова лежат рядом на диске WSL

В `~/gdpr-project/keys/` лежат:
`torch_share_sb.key`, `torch_share_director.key`,
`paddle_share_sb.key`, `paddle_share_director.key`.
`key_provider.py` при каждом восстановлении ключа из Vault вызывает
`_write_shamir_shares()` и записывает **обе** доли в `/keys`
(`_write_shamir_shares` в `key_provider.py`, строки 14–33, 79–82).  
**Последствия:** у кого есть доступ к WSL-хосту или тому `/keys`, тот может
собрать ключ в обход dual control. Это старый пункт 8 первоначального отчёта.  
**Рекомендация:** убрать запись долей на диск (или разнести по разным
каталогам/хостам и закрыть правами), проверить, что воркеры продолжают
работать только с Vault.

### F-08. Публичная ссылка

Локальный адрес `192.168.56.240` доступен только с этого ноутбука
(host-only). Для демонстрации с чужих устройств нужен публичный адрес;
подготовлен Cloudflare Quick Tunnel, но он **не запускался**. Перед запуском
стоит закрыть F-03 (WS), сменить пароли (F-06) и не поднимать эфир на
публичной ссылке.

### F-09. Зашифрованный том с архивом не смонтирован (по `sec-audit`)

Root-аудит через панель (`api.php?action=system`, `sec-audit`) показал 92/100
и 2 проваленные проверки. Первая:
«Зашифрованный том смонтирован: не смонтирован (архив пишется в открытый раздел)».
Это старая находка #5 первоначального отчёта: после перезагрузки/размонтирования
том снова не смонтирован, и архив может писаться в открытый раздел.  
**Рекомендация:** смонтировать LUKS-том (`/mnt/zm-encrypted`), прописать
автомонтирование (fstab/systemd) и перепроверить `sec-audit`.

### F-10. 62 pending updates (39 security)

Вторая проваленная проверка `sec-audit`:
«к обновлению: 62 · из них security: 39». На сервере не установлены security-обновления.  
**Рекомендация:** сделать снимок/бэкап VM, затем `sudo apt update && sudo apt upgrade`,
перепроверить `sec-audit`; в отчёте честно указать число обновлений и дату.

### F-11. SSH всё ещё предлагает legacy MAC (`hmac-sha1`, `umac-64`)

`nmap --script ssh2-enum-algos` на `22/tcp`: сервер (OpenSSH 9.6p1) и WSL
(OpenSSH 10.2p1 на `2222`) всё ещё предлагают `hmac-sha1`, `hmac-sha1-etm`,
`umac-64`. Это не прямой взлом, но не лучшая практика hardening. При этом
`sec-audit` подтверждает хорошие настройки сервера:
`PasswordAuthentication no`, `PermitRootLogin no`, `MaxAuthTries 3`,
`X11Forwarding no`, `AllowUsers kate`.  
**Рекомендация:** ограничить `MACs` в `sshd_config` современными `*-etm`
(например, `hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,umac-128-etm@openssh.com`),
проверить после reload.

---

## 3. Доказательства (сырые выводы)

| Файл | Что содержит |
|---|---|
| [01-recon-auth.txt](01-recon-auth.txt) | Kali `ip`, `nmap` сервера и хоста, анонимные web-проверки, job-api без токена, RBAC `operator`, TLS-сертификат |
| [02-token-exposure.txt](02-token-exposure.txt) | методы SSH сервера и WSL, сырой порт 8081, HTTP 80, токен и 30 × `/enqueue` (429) |
| [03-http80.txt](03-http80.txt) | логин по HTTP, cookie без `Secure`, логин по HTTPS и cookie с `Secure`, Vault |
| [04-audit-tamper.txt](04-audit-tamper.txt) | `audit_verify` до/после удаления строки 2 и последней строки, восстановление |
| [05-model-integrity.txt](05-model-integrity.txt) | манифест SHA-256, отказ worker/stream при порче `yolo11n.pt`, восстановление |
| [06-keys.txt](06-keys.txt) | список файлов долей Шамира на WSL |
| [07-callback-secret.txt](07-callback-secret.txt) | `advance`/`finalize` без секрета → 403, с секретом → 200 |
| [08-system-scans.txt](08-system-scans.txt) | `nmap -sV -sC`: OpenSSH 9.6p1, Apache, TLS-сертификат; порты хоста (2222/8081/8090/8091/8200); SSH-алгоритмы; whatweb/sslscan/nikto были заблокированы fail2ban |
| [09-lynis-server.txt](09-lynis-server.txt) | Lynis 3.0.9, запуск без root: hardening index 64/100, 250 тестов, 40 suggestions, часть root-only тестов пропущена (рядом `.log` и `.dat`) |
| [10-sec-audit.json](10-sec-audit.json) | Root-аудит через панель: 92/100, 17 проверок, 2 провала (LUKS и обновления), fail2ban 5 jails, бан `192.168.56.60`, SSH/UFW |
| [11-fail2ban-ban.txt](11-fail2ban-ban.txt) | Лог fail2ban: `apache-overflows` забанил `192.168.56.60` после nmap; причина — `Invalid method EQWC` |
| [12-tls-openssl.txt](12-tls-openssl.txt) | TLS 1.2/1.3 через openssl из WSL: `Verify return code: 0 (ok)` с локальным CA при SNI `videoserver`; сертификат всё ещё без `.240` |
| [13-fixes-server-20261223.txt](13-fixes-server-20261223.txt) | Итог 23.12.2026: HTTP 80 → 301, HSTS/заголовки, SAN `.240`, `sshd -T`, LUKS, nmap, `sec-audit` 100/100, обновления 0, ядро 6.8.0-163 |
| [14-fixes-ws-20261223.txt](14-fixes-ws-20261223.txt) | F-03: WS без cookie/с чужим grant/с битым grant — отказ; operator/security/director; отзыв сессии; raw 8081 недоступен |
| [15-fixes-wsl-20261223.txt](15-fixes-wsl-20261223.txt) | F-02/F-03/F-07 из WSL: пустой `keys`, восстановление ключа из Vault без записи на диск, `sshd -T`, loopback 8081, reverse-туннель, TLS с CA |
| [16-fixes-auth-20261223.txt](16-fixes-auth-20261223.txt) | F-06: новые пароли 200, старые 401, 5 ошибок → 429 + `Retry-After` |
| [17-fixes-web-20261223.txt](17-fixes-web-20261223.txt) | F-05 и контроль доступа: `/index.php` 404, `app.js` 404, `cache/*`/бэкапы 403, анонимные API 401 |
| [18-final-check-20261223.txt](18-final-check-20261223.txt) | Финальная проверка: Apache/MySQL/fail2ban active, HTTP 301, HTTPS 200 + HSTS, 2222/8081 filtered, туннель 18081, `audit_verify` ok |
| [19-public-tunnel-20261223.txt](19-public-tunnel-20261223.txt) | Публичный Pinggy: HTTPS 200, Secure-cookie, WS без cookie 4401, operator/grant — OK; публичный доступ временный, 60 мин |

---

## 4. Что снять на скрины

Скрины удобно сложить в `screenshots/` с такими именами:

1. `01-nmap-server.png` — вывод `nmap` по `192.168.56.240` (22/80/443).
2. `02-nmap-host.png` — вывод `nmap` по `192.168.56.1` (2222/8081/8090/8091, 8200 filtered).
3. `03-401-403.png` — вывод блока «Web without auth» и RBAC `operator`
   (401/403, `me_operator`, `unmask_operator=403`).
4. `04-token-429.png` — job-api без токена 401, с токеном 200 и 30 запросов → 429.
5. `05-audit-panel.png` — панель под `operator`: вкладка «Защита», таблица
   журнала аудита. Кнопка «Проверить целостность» должна показать
   «Целостность подтверждена».
6. `06-audit-tamper.png` — вывод `audit_verify` с `broken_at:2` (или `23`)
   после удаления строки и возврат `ok:true` после восстановления.
7. `07-model-integrity.png` — ошибка `RuntimeError: Модель yolo11n.pt
   повреждена/подменена` и восстановление `OK`.
8. `08-http80.png` — HTTP 80: `301` на HTTPS, HSTS и cookie `Secure` (после
   исправления F-01).
9. `09-host-ports.png` — порты хоста: `2222`/`8081` filtered, SSH WSL только по ключам.
10. `10-nmap-services.png` — `nmap -sV -sC`: OpenSSH, Apache, TLS-сертификат.
11. `11-lynis.png` — итог Lynis: Hardening index 64, Tests performed 250, skipped root-only (21.12.2026).
12. `12-panel-protection.png` — панель «Защита»: 100/100, провалов нет (после исправлений).
13. `13-fail2ban.png` — fail2ban: jail `apache-overflows`, `Ban 192.168.56.60` (история 21.12.2026).
14. `14-tls.png` — TLS 1.2/1.3, SAN `.240` и `Verify return code: 0 (ok)` с локальным CA.
15. `15-ws-auth.png` — (новый) WS: без cookie 4401, operator 403, security/director grant OK.
16. `16-keys-empty.png` — (новый) `~/gdpr-project/keys` пуст, восстановление из Vault.
17. `17-luks-sec-audit.png` — (новый) LUKS смонтирован, `sec-audit` 100/100, обновлений 0.

Подписи к рисункам в записке:

- **Рисунок 1** — Результаты сканирования портов videoserver с Kali.
- **Рисунок 2** — Открытые порты хоста WSL и проверка методов SSH.
- **Рисунок 3** — Проверка анонимного доступа и RBAC роли operator.
- **Рисунок 4** — Токен и rate limit job-api.
- **Рисунок 5** — Журнал аудита на странице «Защита».
- **Рисунок 6** — Обнаружение подмены строки журнала аудита.
- **Рисунок 7** — Отказ воркеров при подмене весов модели.
- **Рисунок 8** — HTTP 80: редирект на HTTPS, HSTS и cookie Secure.
- **Рисунок 9** — Служебные порты WSL: 2222/8081 filtered, SSH только по ключам.
- **Рисунок 10** — Определение версий сервисов и TLS-сертификата через nmap.
- **Рисунок 11** — Аудит Lynis (без root) и пропущенные root-only проверки.
- **Рисунок 12** — Панель «Защита»: root-аудит 100/100, провалов нет.
- **Рисунок 13** — Срабатывание fail2ban на сканер.
- **Рисунок 14** — TLS 1.2/1.3, SAN `.240` и проверка цепочки с локальным CA.

---

## 5. Вывод

Задачи 1–4 на стенде работают и подтверждены с Kali: серверный вход и RBAC,
закрытые `cache/`/бэкапы, токен и rate limit job-api, callback-секрет,
цепочка аудита с обнаружением удаления строки, проверка SHA-256 моделей.
Периметр сервера сокращён до 22/80/443, SSH сервера — только по ключу,
Vault на 8200 снаружи не виден.

На 23.12.2026 закрыты: HTTP 80 (только редирект), парольный SSH WSL,
незащищённый WS/8081, SAN сертификата, legacy `index.php`, простые пароли и
отсутствие rate limit входа, дублирование долей Шамира, LUKS, обновления и
legacy MAC. Подробности и сырые выводы — в разделе 0 и файлах 13–18.

**Остаточные риски:** недоступная на момент проверки Kali-ВМ, выключенная камера
(живой кадр «маска/без маски» не снимали), ZM off, YARA off, отсутствие
30-суточного архива, один Vault, нет MFA/HSM, неполное покрытие моделей
манифестом, неполная оценка полноты маскирования, root-only ключ LUKS на диске.
Внешние пробросы `2222`/`8081` удалены (локальный `127.0.0.1:2222` оставлен);
публичный доступ — временный Pinggy, Cloudflare Quick Tunnel не работает.

Дополнительно: `nmap` подтвердил OpenSSH/Apache и порты хоста; Lynis без
root — 64/100 (по состоянию на 21.12.2026); root-аудит `sec-audit` после
исправлений — **100/100**, обновлений 0, LUKS смонтирован. fail2ban забанил
Kali после nmap (`apache-overflows`), при этом Apache остался доступен с
Windows-хоста. SSH-алгоритмы теперь ограничены современными `*-etm`.

---

## 6. Защищённость системы (nmap / Lynis / sec-audit)

> Приведённые ниже детали 6.1–6.3 — срез на 21.12.2026. Актуальный срез на
> 23.12.2026: `sec-audit` 100/100, обновления 0, LUKS смонтирован, HTTP 80 —
> редирект, 8081 и 2222 с хоста filtered, MACs ограничены; см. раздел 0
> и `13`–`17`.

### 6.1. nmap

- `nmap -Pn -sV -sC -p 22,80,443 192.168.56.240`: OpenSSH 9.6p1 Ubuntu
  3ubuntu13.20, Apache httpd (версия скрыта), TLS-сертификат CN=videoserver
  с SAN `192.168.56.50`, `127.0.0.1`, `videoserver`, `localhost` (но не `.240`).
- Хост `192.168.56.1`: `2222` OpenSSH 10.2p1, `8081` tcpwrapped,
  `8090/8091` BaseHTTPServer 0.6 (Python 3.12.3), `8200` filtered.
- `ssh2-enum-algos`: набор kex/cipher современный; legacy MAC `hmac-sha1`,
  `umac-64` ещё предлагаются (F-11).
- `whatweb`, `sslscan`, `nikto` не завершились: их запросы с `.60` попали
  под fail2ban. TLS-скрипт nmap тоже упёрся в бан; `-sV -sC` успел снять
  сертификат.
- TLS из WSL (Kali под баном): TLS 1.2 — `ECDHE-RSA-AES256-GCM-SHA384`,
  TLS 1.3 — `TLS_AES_256_GCM_SHA384`, `Verify return code: 0 (ok)` при
  `-CAfile gdpr-ca.crt -servername videoserver`. Для адреса `.240` имя
  всё равно не совпадает (F-04).

### 6.2. Lynis

- Lynis 3.0.9, Ubuntu 24.04, kernel 6.8.0, запущен под `kate` **без root**.
- Hardening index: **64/100**, 250 тестов, 40 suggestions,
  Firewall [V], Malware scanner [X]; 18 root-only тестов пропущено
  (AUTH, FIRE, CRYP и др.).
- Это не прямое сравнение с root-аудитом: панельный `sec-audit`
  (запускается через `sudo -n`) даёт **92/100**.
- Для полного root-прогона: `sudo lynis audit system --quick --no-colors`
  (нужен sudo).

### 6.3. sec-audit / fail2ban

- `api.php?action=system` (operator): 92/100, 17 проверок, 2 провала —
  F-09 (LUKS-том не смонтирован) и F-10 (62 обновления, 39 security).
- fail2ban: 5 jails (`apache-auth`, `apache-badbots`, `apache-noscript`,
  `apache-overflows`, `sshd`), `bantime=3600`, `findtime=600`, `maxretry=5`.
- После nmap-скриптов `apache-overflows` забанил `192.168.56.60` на час
  (в логе `Invalid method in request EQWC`). Apache остался активен;
  панель доступна с Windows-хоста, с Kali — нет до конца бана.
- UFW active; SSH: `PasswordAuthentication no`, `PermitRootLogin no`,
  `MaxAuthTries 3`, `X11Forwarding no`, `AllowUsers kate`.
- Снять бан (если нужно):
  `sudo fail2ban-client set apache-overflows unbanip 192.168.56.60`
  или подождать 1 час.

### 6.4. Что ещё можно проверить

- После снятия бана/с другого IP: `nikto`, `sslscan`, `whatweb`,
  `testssl.sh`, `ssh-audit` (на Kali не установлен).
- `OpenSCAP`/`oscap`, `rkhunter`/`chkrootkit`, файловый
  integrity-мониторинг (`auditd`, AIDE), ZAP/Burp.
- Тест перебора входа на `auth.php` (hydra) — не запускался; см. F-06.
- Полный root-Lynis; аудит WSL отдельно (отдельный хост, в `sec-audit`
  сервера не входит).

---

## 7. Подписи

Проверил: ______________________ / ____________________ / «___» __________ 2026 г.

Проверил руководитель: __________ / ____________________ / «___» __________ 2026 г.
