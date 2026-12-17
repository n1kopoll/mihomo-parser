#!/data/data/com.termux/files/usr/bin/bash
# Авто-тест подписок одной командой. Всё само:
# обновляет скрипт теста, берёт секрет из файла ~/.prober/secret
# (нет файла — спросит один раз и предложит сохранить),
# считает ноды, гоняет тест, пакует результат в архив
# и открывает отправку архива. Ничего нажимать больше не надо,
# только выбрать Muse в окне отправки.
# Использование: bash audit_auto.sh             — мобильная сеть
#                bash audit_auto.sh wifi        — Wi-Fi
#                bash audit_auto.sh fresh       — тест заново, даже если карта свежая
#                bash audit_auto.sh wifi fresh  — Wi-Fi заново
# Свежая готовая карта (меньше суток) не перегоняется: сразу архив и отправка.
set -u
set -o pipefail

MODE="mob"; FORCE=0
for arg in "$@"; do
  case "$arg" in
    mob) MODE="mob" ;;
    wifi) MODE="wifi" ;;
    fresh) FORCE=1 ;;
    *) echo "Не понял: $arg. Пиши mob, wifi или fresh, или ничего — будет мобильная."; exit 2 ;;
  esac
done
case "$MODE" in
  mob)  DIR_NAME="audit-fast-mob3";  MODE_RU="мобильная сеть" ;;
  wifi) DIR_NAME="audit-fast-wifi3"; MODE_RU="Wi-Fi" ;;
esac

BASE="https://raw.githubusercontent.com/n1kopoll/mihomo-parser/main"
PROBER="$HOME/.prober"
AUDIT_DIR="$PROBER/$DIR_NAME"
STAMP="$(date +%Y%m%d-%H%M)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"; unset MIHOMO_SECRET' EXIT

echo "== Авто-тест: $MODE_RU =="
mkdir -p "$PROBER" "$AUDIT_DIR"

# Готовая свежая карта уже есть — тест заново не гоняем, сразу пакуем.
# Карта свежая: файл есть, не пустой, младше суток, внутри есть записи.
MAP="$AUDIT_DIR/exit_map.json"
SKIP_TEST=0
if [ "$FORCE" -eq 0 ] && [ -s "$MAP" ] && [ -n "$(find "$MAP" -mmin -1440 2>/dev/null)" ]; then
  if python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if len(d)>0 else 1)' "$MAP" 2>/dev/null; then
    SKIP_TEST=1
    echo "Готовая свежая карта уже есть, тест заново не гоняю. Заново — добавь fresh в конце команды."
  fi
fi

if [ "$SKIP_TEST" -eq 0 ]; then
echo "Проверь: Bettbox включён, провайдеры обновлены, сеть — $MODE_RU."

# 1. Свежий скрипт теста. Не скачался — берём старый, если есть.
echo "Обновляю скрипт теста..."
if curl -fsSL -o "$PROBER/exitaudit_fast.py.new" "$BASE/exitaudit_fast.py"; then
  mv "$PROBER/exitaudit_fast.py.new" "$PROBER/exitaudit_fast.py"
elif [ -f "$PROBER/exitaudit_fast.py" ]; then
  echo "Не скачался свежий, гоню старый скрипт, какой есть."
else
  echo "ОШИБКА: скрипт теста не скачался и старого нет. Проверь интернет и Bettbox."
  exit 1
fi

# 2. Секрет контроллера. Сначала файл ~/.prober/secret (сохраняется один раз,
#    права 600) — тогда вводить вообще не надо. Файла нет — спросить скрытым
#    вводом и предложить сохранить. Значение в архив и логи не попадает.
SECRET_FILE="$PROBER/secret"
if [ -z "${MIHOMO_SECRET:-}" ] && [ -f "$SECRET_FILE" ]; then
  MIHOMO_SECRET="$(cat "$SECRET_FILE")"
  export MIHOMO_SECRET
fi
if [ -z "${MIHOMO_SECRET:-}" ]; then
  printf "Секрет контроллера Bettbox (ввод не виден): "
  read -rs MIHOMO_SECRET
  echo
  export MIHOMO_SECRET
  if [ -n "${MIHOMO_SECRET:-}" ]; then
    printf "Сохранить секрет в файл, чтобы больше не вводить? [y/N] "
    read -r ANSWER
    case "$ANSWER" in
      y|Y|д|Д)
        ( umask 077; printf '%s' "$MIHOMO_SECRET" > "$SECRET_FILE" )
        chmod 600 "$SECRET_FILE"
        echo "Сохранён в $SECRET_FILE, права 600. Дальше вводить не надо."
        ;;
    esac
  fi
fi
if [ -z "${MIHOMO_SECRET:-}" ]; then
  echo "ОШИБКА: секрет пустой, без него контроллер не пустит."
  exit 1
fi

# 3. Сколько нод видит ядро — в файл, он уедет в архив.
echo "Считаю ноды по провайдерам..."
if ! AUDIT_DIR="$AUDIT_DIR" python3 "$PROBER/exitaudit_fast.py" --dry > "$WORK/dry.txt" 2>&1; then
  cat "$WORK/dry.txt"
  echo "ОШИБКА: ядро не отвечает. Bettbox включён? Секрет верный? Конфиг 13.86 выбран?"
  exit 1
fi
cat "$WORK/dry.txt"

# 4. Сам тест. Папку не чистим: оборвётся — та же команда продолжит с места обрыва.
#    fresh в команде — всё заново (--fresh 0), без него свежие записи не перепроверяются.
echo "Гоню тест, это надолго. Телефон не выключай, Termux не закрывай."
FRESH_ARG=""
[ "$FORCE" -eq 1 ] && FRESH_ARG="--fresh 0"
if ! AUDIT_DIR="$AUDIT_DIR" python3 "$PROBER/exitaudit_fast.py" $FRESH_ARG 2>&1 | tee "$WORK/run.log"; then
  echo "Тест оборвался. Запусти ту же команду ещё раз — продолжит с места обрыва."
  exit 1
fi
fi

# 5. Сводка по готовой карте.
AUDIT_DIR="$AUDIT_DIR" python3 "$PROBER/exitaudit_fast.py" --summary > "$WORK/summary.txt" 2>&1 || true
if [ ! -s "$WORK/summary.txt" ]; then
  python3 -c 'import json,sys; print("нод в карте:", len(json.load(open(sys.argv[1]))))' "$MAP" > "$WORK/summary.txt" 2>/dev/null || true
fi
cat "$WORK/summary.txt"

# 6. Всё в один архив в папку Download телефона.
mkdir -p "$WORK/pack"
for f in dry.txt summary.txt run.log; do cp "$WORK/$f" "$WORK/pack/" 2>/dev/null || true; done
for f in exit_map.json exit_map.csv; do
  [ -f "$AUDIT_DIR/$f" ] && cp "$AUDIT_DIR/$f" "$WORK/pack/"
done
if [ ! -f "$WORK/pack/exit_map.json" ]; then
  echo "ОШИБКА: карты exit_map.json нет, тест не дошёл до конца. Запусти команду ещё раз."
  exit 1
fi

DEST="$HOME/storage/downloads"
[ -d "$DEST" ] || DEST="$HOME"
ARCHIVE="$DEST/audit-$MODE-$STAMP.tar.gz"
if ! tar -czf "$ARCHIVE" -C "$WORK/pack" .; then
  echo "ОШИБКА: архив не собрался."
  exit 1
fi
echo "Готово. Архив: $ARCHIVE"

# 7. Открыть отправку архива: одним тапом выбрать Muse.
if command -v termux-open >/dev/null 2>&1; then
  echo "Открываю отправку — выбери Muse."
  termux-open --send "$ARCHIVE" && exit 0
fi
echo "Отправку открыть не вышло. Файл лежит тут, отправь его в Muse вручную:"
echo "$ARCHIVE"
