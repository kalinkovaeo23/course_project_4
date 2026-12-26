#!/usr/bin/env bash
# Резервное копирование Vault (file storage) и проверка восстановления.
#
#   bash vault_backup.sh backup
#   bash vault_backup.sh restore-check [путь-к-архиву]
#
# Архив шифруется AES-256-CBC (PBKDF2) и кладётся ВНЕ WSL — в каталог
# Windows-хоста. Пароль не хранится рядом с архивом: по умолчанию он
# читается с сервера 192.168.56.240 (~/.vault-backup-pass) по SSH либо
# задаётся файлом через VAULT_BACKUP_PASSPHRASE_FILE.
#
# Для консистентного снимка Vault на время копирования запечатывается,
# затем распечатывается; при ошибке trap возвращает его в рабочее состояние.
set -euo pipefail

PROJECT_DIR="${PROJECT_DIR:-/home/kate/gdpr-project}"
BACKUP_DIR="${BACKUP_DIR:-/mnt/c/Users/256bit.by/gdpr-vault-backups}"
VAULT_CONTAINER="${VAULT_CONTAINER:-gdpr_vault}"
RESTORE_CONTAINER="${RESTORE_CONTAINER:-gdpr_vault_restore}"
RESTORE_PORT="${RESTORE_PORT:-18200}"
VAULT_ADDR="${VAULT_ADDR:-https://127.0.0.1:8200}"
VAULT_CACERT="${VAULT_CACERT:-/vault/certs/vault.crt}"
PASS_LOCAL="${VAULT_BACKUP_PASSPHRASE_FILE:-$HOME/.vault-backup-pass}"
PASS_REMOTE_HOST="${VAULT_BACKUP_PASS_HOST:-kate@192.168.56.240}"
PASS_REMOTE_PATH="${VAULT_BACKUP_PASS_REMOTE:-.vault-backup-pass}"
SSH_KEY="${VAULT_BACKUP_SSH_KEY:-$HOME/.ssh/id_ed25519}"

log() { echo "[vault-backup] $*"; }
die() { echo "[vault-backup] ОШИБКА: $*" >&2; exit 1; }

vault_exec() {
  docker exec -e VAULT_ADDR="$VAULT_ADDR" -e VAULT_CACERT="$VAULT_CACERT" \
    "$VAULT_CONTAINER" "$@"
}

read_pass() {
  if [ -n "$PASS_LOCAL" ] && [ -r "$PASS_LOCAL" ]; then
    cat "$PASS_LOCAL"
  else
    ssh -i "$SSH_KEY" -o BatchMode=yes -o StrictHostKeyChecking=accept-new \
      "$PASS_REMOTE_HOST" "cat ~/$PASS_REMOTE_PATH"
  fi
}

unseal_project_vault() {
  local keys
  keys=$(python3 - "$PROJECT_DIR/vault-init.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print(' '.join(d['unseal_keys_b64'][:3]))
PY
)
  local k
  for k in $keys; do
    vault_exec vault operator unseal "$k" >/dev/null
  done
}

BACKUP_MODE=0
STOPPED_BY_US=0
TMP_DIR=""
cleanup() {
  local rc=$?
  if [ "$STOPPED_BY_US" = "1" ]; then
    log "запускаю Vault и распечатываю"
    docker start "$VAULT_CONTAINER" >/dev/null 2>&1 || true
    for _ in $(seq 1 30); do
      code=$(curl -sk -o /dev/null -w '%{http_code}' "$VAULT_ADDR/v1/sys/health" || true)
      [ "$code" = "503" ] || [ "$code" = "200" ] && break
      sleep 1
    done
    if curl -sk "$VAULT_ADDR/v1/sys/health" | grep -q '"sealed":true'; then
      unseal_project_vault || log "ВНИМАНИЕ: не удалось распечатать Vault — выполните unseal.sh"
    fi
  fi
  if [ "$BACKUP_MODE" = "1" ]; then
    docker rm -f "$RESTORE_CONTAINER" >/dev/null 2>&1 || true
  fi
  if [ -n "$TMP_DIR" ]; then
    # Часть файлов восстановленной копии принадлежит uid 100 — удаляем
    # содержимое через root-контейнер, затем сам каталог.
    docker run --rm -v "$TMP_DIR":/cleanup alpine:latest \
      sh -c 'rm -rf /cleanup/* /cleanup/.[!.]* /cleanup/..?* 2>/dev/null || true' \
      >/dev/null 2>&1 || true
    rm -rf "$TMP_DIR" 2>/dev/null || true
  fi
  exit $rc
}
trap cleanup EXIT

prepare_pass() {
  local p="$TMP_DIR/pass"
  umask 077
  read_pass | tr -d '\r\n' > "$p"
  [ -s "$p" ] || die "пустой пароль резервного копирования"
  chmod 600 "$p"
  echo "$p"
}

do_backup() {
  BACKUP_MODE=1
  TMP_DIR=$(mktemp -d)
  local pass_file
  pass_file=$(prepare_pass)

  mkdir -p "$BACKUP_DIR"
  local ts
  ts=$(date +%Y%m%d-%H%M%S)
  local out="$BACKUP_DIR/vault-backup-$ts.tar.gz.enc"

  # Снимок file-storage консистентен, пока контейнер Vault остановлен.
  if [ "$(docker inspect -f '{{.State.Running}}' "$VAULT_CONTAINER" 2>/dev/null || echo false)" = "true" ]; then
    log "останавливаю Vault на время снимка"
    docker stop "$VAULT_CONTAINER" >/dev/null
    STOPPED_BY_US=1
  else
    log "Vault уже остановлен"
  fi

  log "собираю vault-init.json, config, data, certs, .env"
  docker run --rm \
    -v "$PROJECT_DIR":/proj:ro \
    -v "$TMP_DIR":/out \
    alpine:latest sh -c \
    'cd /proj && tar czf /out/vault-backup.tar.gz \
       vault-init.json unseal.sh .env docker-compose.yml \
       vault/config vault/data vault/certs'

  log "шифрую архив"
  openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt \
    -in "$TMP_DIR/vault-backup.tar.gz" -out "$out" \
    -pass "file:$pass_file"
  chmod 600 "$out"
  sha256sum "$out" > "$out.sha256"

  log "готово: $out"
  ls -lh "$out"
  cat "$out.sha256"
}

do_restore_check() {
  BACKUP_MODE=1
  TMP_DIR=$(mktemp -d)
  local pass_file
  pass_file=$(prepare_pass)
  local archive="${1:-}"
  if [ -z "$archive" ]; then
    archive=$(ls -1t "$BACKUP_DIR"/vault-backup-*.tar.gz.enc 2>/dev/null | head -n 1 || true)
  fi
  [ -n "$archive" ] && [ -r "$archive" ] || die "архив не найден: ${archive:-<нет>}"

  log "проверяю контрольную сумму"
  if [ -f "$archive.sha256" ]; then
    (cd "$(dirname "$archive")" && sha256sum -c "$(basename "$archive.sha256")")
  else
    log "файл .sha256 рядом отсутствует — пропускаю"
  fi

  log "расшифровываю и распаковываю"
  openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 \
    -in "$archive" -out "$TMP_DIR/restore.tar.gz" -pass "file:$pass_file"
  mkdir -p "$TMP_DIR/restore"
  tar xzf "$TMP_DIR/restore.tar.gz" -C "$TMP_DIR/restore"

  for f in vault-init.json vault/data vault/config/config.hcl; do
    [ -e "$TMP_DIR/restore/$f" ] || die "в архиве нет $f"
  done

  # Официальный образ Vault работает от uid 100 (vault). Файлы, распакованные
  # пользователем kate, ему не принадлежат — выставляем владельца через root
  # внутри одноразового контейнера.
  docker run --rm -v "$TMP_DIR":/tmp alpine:latest \
    sh -c 'chown -R 100:1000 /tmp/restore/vault/data'

  docker rm -f "$RESTORE_CONTAINER" >/dev/null 2>&1 || true
  log "поднимаю временный Vault на 127.0.0.1:$RESTORE_PORT"
  docker run -d --name "$RESTORE_CONTAINER" \
    -p "127.0.0.1:$RESTORE_PORT:8200" \
    -v "$TMP_DIR/restore/vault/config":/vault/config:ro \
    -v "$TMP_DIR/restore/vault/data":/vault/data \
    -v "$PROJECT_DIR/vault/certs":/vault/certs:ro \
    hashicorp/vault:latest vault server -config=/vault/config/config.hcl >/dev/null

  local code=""
  for _ in $(seq 1 40); do
    code=$(curl -sk -o /dev/null -w '%{http_code}' \
      "https://127.0.0.1:$RESTORE_PORT/v1/sys/health" || true)
    [ "$code" = "200" ] || [ "$code" = "503" ] || [ "$code" = "472" ] && break
    sleep 1
  done
  [ -n "$code" ] || die "временный Vault не отвечает"
  if [ "$(docker inspect -f '{{.State.Running}}' "$RESTORE_CONTAINER" 2>/dev/null || echo false)" != "true" ]; then
    docker logs "$RESTORE_CONTAINER" 2>&1 | tail -n 20 || true
    die "временный Vault не запустился"
  fi

  log "распечатываю восстановленную копию"
  local keys
  keys=$(python3 - "$TMP_DIR/restore/vault-init.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print(' '.join(d['unseal_keys_b64'][:3]))
PY
)
  local k
  for k in $keys; do
    docker exec -e VAULT_ADDR=https://127.0.0.1:8200 \
      -e VAULT_CACERT=/vault/certs/vault.crt \
      "$RESTORE_CONTAINER" vault operator unseal "$k" >/dev/null
  done

  local root
  root=$(python3 - "$TMP_DIR/restore/vault-init.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1]))['root_token'])
PY
)
  docker exec -e VAULT_ADDR=https://127.0.0.1:8200 \
    -e VAULT_CACERT=/vault/certs/vault.crt \
    -e VAULT_TOKEN="$root" "$RESTORE_CONTAINER" \
    vault kv get -format=json secret/gdpr/shares/torch/director \
    > "$TMP_DIR/restored-secret.json"
  python3 - "$TMP_DIR/restored-secret.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
share = d['data']['data'].get('share')
assert share, 'в восстановленном Vault нет доли director'
print('[vault-backup] восстановленная доля director читается (значение не выводится)')
PY

  log "проверка восстановления прошла"
}

case "${1:-}" in
  backup) do_backup ;;
  restore-check) shift; do_restore_check "${1:-}" ;;
  *) die "использование: $0 backup | restore-check [архив]" ;;
esac
