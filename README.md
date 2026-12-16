# Мониторинг VPN через bsbord.com

Раз в неделю `monitor.py` проверяет ваши VPN-серверы двумя способами и дописывает результат в `vpn-status.json`.
Страница `vpn-map.html` рисует по этому файлу карту федеральных округов.

| Режим на карте | Ручка API | Что показывает |
|---|---|---|
| Мобильные операторы | `POST /v1/vless` | работает ли туннель у МТС, МегаФона, Билайна, T2, Yota… по округам, в обычном режиме и при белых списках |
| Города | `POST /v1/geo/runs` | из каких городов РФ поднимается туннель (домашний интернет, `network: "res"`) |

Ключ и ссылки на серверы хранятся только в секретах. В публичный JSON попадают оператор, округ, статус, причина отказа и
публичное имя сервера. Адреса, домены, стоимость и ID проверок туда не пишутся.

## 1. Секреты

| Переменная | Что это |
|---|---|
| `BSK_KEY` | ключ `bsk_live_…` из «Кабинет → API» |
| `VPN_LINKS` | ссылки `vless://…#Имя`, `hysteria2://…`, по одной в строке (до 20). Лучше завести отдельного пользователя под мониторинг |
| `VPN_LINKS_FILE` | вместо `VPN_LINKS`: путь к файлу со ссылками (для VPS) |
| `TG_TOKEN`, `TG_CHAT_ID` | по желанию: алерт в Telegram |

На карте сервер подписан именем из ссылки (после `#`). Если там адрес или домен, будет «Сервер 1».
Своё имя можно задать в `config.json → names`.

## 2. Первый запуск вручную (бесплатно)

```bash
cd bsbord-vpn-monitor
cp config.example.json config.json
read -s BSK_KEY && export BSK_KEY
export VPN_LINKS_FILE=~/vpn-links.txt
python3 monitor.py --dry-run
```

`--dry-run` покажет баланс, число проверок у операторов и резерв FULL GEO. Деньги при этом не списываются.
Затем запустите `python3 monitor.py` один раз и посмотрите в логе, сколько реально списано.

## 3. Настройки (`config.json`)

- `mobile.operators`: пусто значит все доступные единицы. Это самый дорогой вариант, каждая единица оплачивается отдельно.
  Сузить можно так: `["mts", "megafon", "beeline", "tele2"]` или `["*|цфо|*", "*|сзфо|*"]`.
- `mobile.dpi`: `"any"` проверяет оба режима, `"off"` только обычный, `"on"` только белые списки.
- `mobile.max_checks`: предохранитель. Если серверов × единиц больше этого числа, тест не запускается или сразу отменяется с полным возвратом.
- `geo.city_limit`: сколько городов проверять (по умолчанию 40). `geo.max_reserve_credits` — предел резерва, в кредитах (1 кр. = 1 коп.).
- `geo.network`: `"res"` — домашний интернет, `"mob"` — мобильный.
- `telegram.only_on_alert`: писать только при падении ниже `alert_min_pct` или если доступность упала на `alert_drop_pct` пунктов за неделю.

## 4а. GitHub: проверка по расписанию + карта на GitHub Pages

1. Создайте **публичный** репозиторий (бесплатный GitHub Pages работает только с публичными; ключ и ссылки при этом
   лежат в секретах и не видны). Загрузите в него `monitor.py`, `config.json`, `README.md`, `vpn-map.html`, `vpn-status.json`
   и файл `.github/workflows/vpn-monitor.yml`.
2. **Settings → Pages → Build and deployment → Source: GitHub Actions.**
3. **Settings → Secrets and variables → Actions → New repository secret**: `BSK_KEY`, `VPN_LINKS`
   (при желании `TG_TOKEN`, `TG_CHAT_ID`).
4. **Actions → vpn-monitor → Run workflow** с галочкой «Только оценка» — бесплатная проба, в логе будут баланс и число проверок.
5. Ещё раз **Run workflow**, уже без галочки — первая настоящая проверка. Карта: `https://<логин>.github.io/<репозиторий>/`.
6. Дальше всё само: по понедельникам в 09:00 МСК проверка → коммит `vpn-status.json` → публикация карты.

## 4б. Расписание на своём VPS

```bash
sudo mkdir -p /opt/vpn-monitor && sudo cp -r monitor.py config.json /opt/vpn-monitor/
sudo install -m 600 /dev/null /opt/vpn-monitor/links.txt   # сюда ссылки, по одной в строке
sudo install -m 600 /dev/null /opt/vpn-monitor/.env        # сюда BSK_KEY=… и VPN_LINKS_FILE=/opt/vpn-monitor/links.txt
```

В `config.json` укажите `"output"` — путь в папку сайта, например `/var/www/vpn-status.json`. Затем `crontab -e`:

```
0 6 * * 1 cd /opt/vpn-monitor && set -a && . ./.env && set +a && python3 monitor.py >> monitor.log 2>&1
```

## 5. Карта на сайте

Карта: `vpn-map.html` рядом с `vpn-status.json`; откройте её отдельной страницей или вставьте через iframe:

```html
<iframe src="/vpn-map.html" style="width:100%;height:1100px;border:0"></iframe>
```

Сейчас в `vpn-status.json` демо-данные, сверху карты висит плашка «демо». Первый настоящий запуск их заменит.
Демо можно пересоздать командой `python3 monitor.py --demo`.

## Как устроены повторы

- Обрыв сети или ответ 524 — повтор **с тем же** `Idempotency-Key`, второго списания не будет.
- Ответы 429, 503, `test_in_progress`, `too_many_active` — пауза и повтор с новым ключом, до 4 попыток.
- Проверки со статусом `modem_unavailable` и `cancelled` не оплачиваются и в проценты не входят. В режиме «Города» вердикты
  `exit_bad`, `unconfirmed`, `no_ru_node` показываются серыми и тоже не считаются.
