## Данные об авторе

Фамилия, имя, отчество: Калинкова Екатерина Олеговна
Логин (GitHub): kalinkovaeo23
E-mail: kalinkova_eo_23@mf.grsu.by
Группа: КБ-231
Курс / семестр: 4 курс / 7 семестр
Специальность: 6-05-0533-12 «Кибербезопасность»
Вид проекта: курсовой проект

## Название проекта

**Защищённая инфраструктура видеонаблюдения с интеллектуальной обработкой видеоданных**

Курсовой проект: прототип, который маскирует лица, номера и текст в потоковом и файловом
режимах, шифрует области интереса (AES-256-GCM), разделяет ключ 2 из 2 по схеме Шамира
(доля `director` — в Vault, доля `sb` — на видеосервере, выдача по HTTPS + TOTP), разграничивает
роли (RBAC), ведёт журнал аудита с хеш-цепочкой, поддерживает TOTP и WebAuthn, проверяет
целостность моделей по SHA-256, защищает API (Bearer-токен, ограничение частоты, callback-секрет),
резервирует Vault с проверкой восстановления и собирает контур мониторинга и обнаружения атак:
UFW, fail2ban, honeypot Cowrie, ML-детектор аномалий (Isolation Forest) и YARA-сканер.

## Требования

- **Python 3.12+** и `pip` — для узла обработки (в Docker-образах); зависимости: `requirements.txt` в корне, а также `wsl/ai-processor/requirements-torch.txt` и `requirements-paddle.txt`.
- **PHP 8.3+** (расширения `json`, `openssl`, `curl`) и **Apache2** — панель и API.
- **Ubuntu 24.04** — видеосервер; **HashiCorp Vault**, **MySQL**, **ZoneMinder** — секреты и архив.
- **Windows 10/11 + WSL2**, **Docker Desktop**, **NVIDIA GPU** и драйвер CUDA 12.6 — потоковый и файловый конвейеры.
- **nmap, curl, OpenSSL, Lynis** — для проверок безопасности (необязательно для запуска).

## Структура репозитория

```
requirements.txt  Python-зависимости узла обработки
server/    PHP-панель, API, аутентификация/RBAC, журнал аудита, WebAuthn, сервис выдачи доли sb,
           конфигурация Apache, корневой CA и скрипты проверок
wsl/       код узла обработки, docker-compose.yml, .env.example, скрипты развёртывания и проверок
wsl/ai-processor/  Python-код обработки, Dockerfile.torch / Dockerfile.paddle, requirements
kali-evidence/     сырые результаты проверок безопасности
docs/      записка (DOCX/PDF), задание
```

Основные модули Python: `job_api.py` (API заданий, токен, rate limit, callback-секрет, Stage torch/paddle),
`torch_worker.py` и `paddle_worker.py` (файловая обработка), `torch_stream.py` (поток, WebSocket, OSD),
`key_provider.py` (восстановление ключа из долей), `verify_models.py` (SHA-256 весов).

Серверная часть: `api.php` (аудит, целостность, Vault, аутентификация ролей), `auth.php` + `auth_lib.php`
(вход, сессия, TOTP, WebAuthn, RBAC), `webauthn.php` + `webauthn_lib.php` (FIDO2/ES256), `audit_lib.php`
(JSONL-журнал с хеш-цепочкой), `upload.php` (файлы и callback), `sb_share_service.php` (выдача доли `sb`
по TOTP), `unmask.php` (отключённый legacy-эндпоинт).

## Стенд, на котором получены результаты

- **Видеосервер** Ubuntu 24.04: Apache2 + PHP 8.3 (панель и API), HashiCorp Vault (AppRole + TLS),
  MySQL и ZoneMinder, архив на LUKS-томе `/mnt/zm-encrypted` (том `zm_crypt`).
- **Узел обработки** Windows-хост с WSL2 и GPU: Docker-контейнеры `torch-worker`, `paddle-worker`,
  `torch-stream`, `paddle-stream`, `job-api-torch`, `job-api-paddle`; при необходимости — узлы Vault
  профиля `ha`.
- **Камера** — эмулятор Android IP_Cam (RTSP/MJPEG), в целевой конфигурации — ONVIF-камера/регистратор.
- **Публичный доступ** на стенде — Tailscale Funnel: `https://videoserver.tail5b40dc.ts.net`
  (прокси на `127.0.0.1:8088`), требуется вход по логину.

## Как запустить

1. Склонируйте репозиторий и перейдите в него:

   ```bash
   git clone https://github.com/kalinkovaeo23/course_project_4.git
   cd course_project_4
   ```

2. Установите Python-зависимости для локального окружения (основной способ — Docker, см. ниже):

   ```bash
   pip install -r requirements.txt
   ```

3. Разверните компоненты по шагам ниже: видеосервер (PHP, Vault, MySQL/ZoneMinder), затем узел обработки WSL2/Docker.

Полностью воспроизвести стенд можно по шагам ниже. Учтите: адреса `192.168.56.240`,
`192.168.56.1`, имена пользователей и пути `~/gdpr-project` / `/var/www/html/gdpr` — лабораторные;
замените их на свои.

### 1. Сервер

1. Установите Ubuntu 24.04, Apache2, PHP 8.3 (расширения `json`, `openssl`, `curl`), OpenSSL, Vault.
2. Скопируйте содержимое `server/` в `/var/www/html/gdpr/`.
3. Настройте виртуальный хост Apache по `server/gdpr.conf` (HTTP 80 должен только перенаправлять на
   HTTPS 443; на 443 — TLS с сертификатом для вашего хоста/имени). Корневой CA — `server/gdpr-ca.crt`;
   сертификат сервера выпустите заново под свой домен/имя (в репозиторий закрытый ключ не входит).
4. Создайте пользователей панели: отредактируйте пароли в `server/make_users.php` (в репозитории
   пароли заменены на `<REDACTED>`) и выполните
   `php server/make_users.php > server/cache/users.json`; выдайте `www-data` права на `cache/`.
   Включите TOTP/WebAuthn для нужных пользователей через панель.
5. Vault: инициализируйте хранилище (5 долей, порог 3 — для распечатывания), включите TLS,
   создайте KV-путь `secret/gdpr/shares/<service>/director` с долей `director` для `torch` и `paddle`,
   AppRole-роли `torch-policy` и `paddle-policy`, их `role_id`/`secret_id` положите в `.env`.
   Для резервных копий используйте `wsl/vault_backup.sh` (шифрование AES-256-CBC и проверка восстановления).
6. Сервис доли `sb`: разместите в `~/gdpr-admin/`:
   - `sb_secret.json`: `{"job_api_token":"...", "totp_secret_b32":"...", "last_used_step":0}` (права 600);
   - `sb/totp_secret.b32` — тот же TOTP-секрет для офицера СБ (права 600);
   - `sb/sb_share_torch.json`, `sb/sb_share_paddle.json` — доли Шамира для `torch` и `paddle` (права 640).
   Эти файлы содержат секреты и в репозиторий не входят; создаются при развёртывании.
7. MySQL/ZoneMinder и LUKS-том с архивом настраиваются отдельно (аналогично стенду из записки:
   том `zm_crypt` монтируется в `/mnt/zm-encrypted`; ключ LUKS доступен только root). В репозитории
   скрипты подготовки LUKS: `server/setup_luks.sh`, `server/test_luks_mount.sh`.

### 2. Узел обработки (WSL2 + Docker)

1. Установите WSL2, Docker Desktop с поддержкой NVIDIA GPU и драйвер NVIDIA для CUDA.
2. Скопируйте каталог `wsl/` в `~/gdpr-project` (или свой каталог) и создайте `.env` из `wsl/.env.example`,
   заполнив все секреты и адреса.
3. Подготовьте сертификаты и конфигурацию Vault в `wsl/vault/` (`config`, `certs`, при HA — `certs-ha`,
   `config-node-2`, `config-node-wsl`, `raft*`). Закрытые ключи и конфигурация Vault создаются
   на стенде под свою инфраструктуру.
4. Положите веса моделей в `wsl/ai-processor/` (каталог монтируется в `/app`):

   | Файл | Назначение |
   |---|---|
   | `yolov11n-face.pt` | детекция лиц (обучена на WIDER Face) |
   | `license-plate-finetune-v1n.pt` | детекция и локализация номерных знаков |
   | `yolo11n.pt` | детекция объектов/гаджетов (COCO) |

   После размещения файлов сформируйте манифест контрольных сумм:
   `cd wsl/ai-processor && python3 verify_models.py --update`.
   Без `models.sha256` воркеры и потоковый конвейер не запустятся (fail closed).
   Веса моделей в репозиторий не включены из-за размера — перед запуском положите их в этот каталог.
   `InsightFace` (`buffalo_l`) и `PaddleOCR` подгружают свои модели при первом запуске в тома
   `~/.insightface` и `~/.paddlex` (проброшены в compose).
5. Сборка и запуск:

   ```bash
   cd ~/gdpr-project
   docker compose up -d --build
   # при необходимости HA-узлов Vault:
   docker compose --profile ha up -d vault-node-2 vault-node-wsl
   ```

   Dockerfiles `wsl/ai-processor/Dockerfile.torch` и `Dockerfile.paddle` используют базовый образ
   `nvidia/cuda:12.6.3-cudnn-runtime-ubuntu24.04`, PyTorch cu126, PaddlePaddle GPU 3.3.1,
   Ultralytics, InsightFace и PaddleOCR; при необходимости версии пакетов задаются в
   `requirements-*.txt`/Dockerfile.
6. Проверьте:
   - панель: `https://<сервер>/` (вход по логину, TOTP при включённом MFA);
   - API: `curl -k https://<сервер>/api.php?action=me` (без сессии — «Требуется вход»);
   - job-api: `http://<хост-WSL>:8090/status` (без Bearer-токена — 401).

### 3. Проверка целостности и аудит

- `kali-evidence/` — протоколы: периметр (22/80/443), RBAC, журнал с хеш-цепочкой, целостность моделей,
  TLS, fail2ban, WebAuthn, Vault Raft, HSM-заглушка. В записке им соответствует глава 3.
- `server/test_*.sh` и `wsl/test_*.sh` — вспомогательные проверки (нужно подставить свои адреса/секреты).

## Важно про безопасность и секреты

- Действующие пароли, AppRole `secret_id`, Vault-ключи, TOTP-секреты, доли Шамира и закрытые
  ключи TLS в репозиторий не входят; в `server/make_users.php` и примерах конфигурации стоят
  заглушки `<REDACTED>`.
- `wsl/.env` в `.gitignore`; не коммитьте его.
- Пароли панели из `server/make_users.php` перед использованием замените на свои; включите TOTP/WebAuthn.
- Для эксплуатации используйте только доверенные сертификаты (самоподписанный CA стенда — учебный).

## Ограничения прототипа

- Vault развёрнут как Raft-кластер из двух узлов (плюс рабочий file-инстанс WSL); полноценного
  трёхузлового кворума нет.
- Доля `sb` хранится на видеосервере, а не в физическом владении офицера; строгий dual control
  не реализован. Аппаратного HSM нет.
- WebAuthn (ES256) проверен программным юнит-тестом, аппаратный USB-ключ на стенде не испытывался.
- 30-суточный архив не помещается на текущий диск (свободно ~5,6 ГБ при потребности 10–30 ГБ);
  ZoneMinder при этом развёрнут и ведёт запись.
- Количественная полнота маскирования по кадрам не измерялась; остаточный риск реидентификации
  оценивался на Market-1501 (OSNet): Rank-1 91,7 % у оригинала, 90,6 % после размытия,
  88,3 % после Black Box; сходство InsightFace 0,89 → 0,31.
- Публичный доступ на стенде — через Tailscale Funnel; это внешняя зависимость, для промышленной
  эксплуатации нужен собственный домен/сегмент сети.
- Требования Положения № 1135 приведены в действующей редакции: п. 7 — частота не менее 12 кадров/с,
  п. 13 — плотность пикселей 100/250/500 пикс/м.
