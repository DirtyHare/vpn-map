#!/usr/bin/env python3
"""
Еженедельная проверка VPN-серверов через API bsbord.com -> vpn-status.json

Секреты берутся ТОЛЬКО из переменных окружения (в файлы и JSON не попадают):
  BSK_KEY        ключ bsk_live_...
  VPN_LINKS      ссылки vless:// hysteria2:// trojan:// ... по одной в строке
  VPN_LINKS_FILE или путь к файлу с такими ссылками (удобно на VPS, chmod 600)
  ONLY_SERVERS   по желанию: проверить именно эти серверы (части имён через запятую), без ротации
  TG_TOKEN, TG_CHAT_ID   по желанию: сводка/алерт в Telegram

Запуск:
  python3 monitor.py --dry-run   баланс и сколько проверок получится, БЕЗ списаний
  python3 monitor.py             настоящая проверка, дописывает историю
  python3 monitor.py --demo      выдуманные данные, чтобы посмотреть карту

Только стандартная библиотека Python 3.8+.
"""
import argparse
import datetime as dt
import json
import os
import random
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

API = "https://bsbord.com/v1"
UA = "vpn-monitor/1.0"

REGION_CODES = {"cfo": "ЦФО", "szfo": "СЗФО", "yufo": "ЮФО", "skfo": "СКФО", "pfo": "ПФО",
                "urfo": "УФО", "sfo": "СФО", "dfo": "ДФО", "krym": "КРЫМ", "kgd": "KGD"}
# Проверки, которые не состоялись (не оплачиваются) -- в статистику не берём
MOBILE_SKIP = {"cancelled", "modem_unavailable"}


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, file=sys.stderr, flush=True)


# ---------------------------------------------------------------- HTTP

class ApiError(Exception):
    def __init__(self, status, code, message, details):
        super().__init__(f"{status} {code}: {message}")
        self.status, self.code, self.details = status, code, details or {}
        self.retryable = bool(self.details.get("retryable"))
        self.retry_after = self.details.get("retry_after")


def call(method, path, body=None, idem=None, timeout=120):
    data = json.dumps(body, ensure_ascii=False).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, method=method)
    req.add_header("Authorization", "Bearer " + os.environ["BSK_KEY"])
    req.add_header("Accept", "application/json")
    req.add_header("User-Agent", UA)
    if data is not None:
        req.add_header("Content-Type", "application/json; charset=utf-8")
    if idem:
        req.add_header("Idempotency-Key", idem)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        raw = e.read().decode(errors="replace")
        try:
            err = json.loads(raw)["error"]
        except Exception:
            # 524 от Cloudflare и прочие не-JSON ответы
            raise ApiError(e.code, f"http_{e.code}", raw[:200], {"retryable": e.code in (502, 503, 504)})
        raise ApiError(e.code, err.get("code"), err.get("message"), err.get("details"))


def get_safe(path):
    """GET для поллинга: временные сбои не роняют прогон."""
    try:
        return call("GET", path)
    except (ApiError, urllib.error.URLError, TimeoutError, OSError) as e:
        log("  поллинг: временная ошибка", e)
        return None


def paid_post(path, body, attempts=4):
    """Платный POST по правилам контракта:
    - обрыв сети / 524 / request_in_progress -> повтор С ТЕМ ЖЕ Idempotency-Key (второго списания не будет);
    - retryable-ошибка (429, 503, too_many_active, test_in_progress...) -> пауза и НОВЫЙ ключ;
    - остальное -> ошибка наверх."""
    for attempt in range(attempts):
        idem = str(uuid.uuid4())
        for _ in range(6):
            try:
                return call("POST", path, body, idem)
            except ApiError as e:
                if e.code in ("request_in_progress", "http_524"):
                    time.sleep(10)
                    continue
                if e.retryable and attempt < attempts - 1:
                    wait = max(int(e.retry_after or 0), 60 if e.status != 429 else 2)
                    log(f"  {e.code}: повтор через {wait} с")
                    time.sleep(wait)
                    break
                raise
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                log("  сеть:", e, "- повтор с тем же ключом")
                time.sleep(10)
        else:
            raise RuntimeError(f"{path}: не удалось получить ответ")
    raise RuntimeError(f"{path}: попытки кончились")


# ---------------------------------------------------------------- ссылки и имена

def parse_links(raw):
    out = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        scheme = line.split("://", 1)[0].lower() if "://" in line else ""
        name = urllib.parse.unquote(line.rsplit("#", 1)[1]).strip() if (scheme and "#" in line) else ""
        host = ""
        try:
            host = (urllib.parse.urlsplit(line).hostname or "").lower()
        except ValueError:
            pass
        out.append({"link": line, "scheme": scheme, "name": name, "host": host})
    return out


def expand_subscriptions(raw):
    """Строки https://... -- адреса подписок: раскрываем бесплатной ручкой /v1/geo/resolve
    (она отдаёт vless:// и hysteria2:// ссылки). Остальные строки оставляем как есть."""
    out = []
    for line in raw.splitlines():
        s = line.strip()
        if s.lower().startswith(("http://", "https://")):
            try:
                r = call("POST", "/geo/resolve", {"url": s})
            except ApiError as e:
                sys.exit(f"Подписка не раскрылась: {e.code}: {e}")
            got = r.get("vless") or []
            log(f"Подписка: {r.get('count', len(got))} серверов" + (" (список обрезан)" if r.get("truncated") else ""))
            out.extend(got)
        else:
            out.append(line)
    return "\n".join(out)


HOSTLIKE = re.compile(r"^[\d.:\[\]]+$|^[\w.-]+\.[a-z]{2,}(:\d+)?$", re.I)


def public_label(name, idx, names):
    """Имя сервера для ПУБЛИЧНОЙ карты: адреса и домены наружу не отдаём."""
    if name in names:
        return names[name]
    if not name or HOSTLIKE.match(name):
        return f"Сервер {idx}"
    return name


def norm_region(r):
    if not r:
        return None
    return REGION_CODES.get(str(r).lower(), str(r).upper())


# ---------------------------------------------------------------- мобильные операторы (/v1/vless)

def unit_matches(sel, u):
    parts = (sel.split("|") + ["", ""])[:3]
    op, reg, bs = (p.strip().lower() for p in parts)
    if op not in ("", "*") and op != str(u.get("operator", "")).lower():
        return False
    if reg not in ("", "*") and reg not in (str(u.get("region", "")).lower(), str(u.get("region_code", "")).lower()):
        return False
    if bs in ("on", "off") and bs != u.get("dpi"):
        return False
    return True


def estimate_units(mcfg):
    ops = call("GET", "/operators?probeable=true&dpi=any")
    units = ops.get("units") or []
    sel = mcfg.get("operators") or []
    if sel:
        units = [u for u in units if any(unit_matches(s, u) for s in sel)]
    dpi = mcfg.get("dpi", "any")
    if dpi in ("on", "off"):
        units = [u for u in units if u.get("dpi") == dpi]
    return units


def run_mobile(mcfg, links, names):
    supported = [l for l in links if l["scheme"] in ("vless", "vmess", "trojan", "ss", "hysteria2", "hy2") or l["link"].startswith("{")]
    if not supported:
        return {"error": "нет ссылок для теста"}, None
    supported = supported[:20]
    units = estimate_units(mcfg)
    est = len(units) * len(supported)
    log(f"Операторы: {len(units)} единиц x {len(supported)} серверов = {est} проверок")
    if est > mcfg.get("max_checks", 100):
        return {"error": f"оценка {est} проверок больше max_checks"}, None
    if not units:
        return {"error": "нет доступных единиц"}, None

    body = {"raw_input": "\n".join(l["link"] for l in supported), "dpi": mcfg.get("dpi", "any"), "core": ""}
    if mcfg.get("operators"):
        body["operators"] = mcfg["operators"]
    sub = paid_post("/vless", body)
    tid = sub["test_id"]
    n_checks = sub.get("n_servers", 0) * sub.get("n_modems", 0)
    cost = sub.get("cost_credits")
    log(f"  тест {tid}: {n_checks} проверок, списано {cost} кр., в очереди {sub.get('queue_pos')}")
    if n_checks > mcfg.get("max_checks", 100):
        call("POST", f"/vless/{tid}/cancel")
        return {"error": f"сервис раскрыл {n_checks} проверок -- отменено"}, cost

    deadline = time.time() + mcfg.get("timeout_min", 45) * 60
    st = None
    while True:
        time.sleep(15)
        st = get_safe(f"/vless/{tid}") or st
        if st and st.get("state") == "not_found":
            return {"error": "тест не найден"}, cost
        if st and (st.get("result_ready") or st.get("state") == "cancelled"):
            break
        if time.time() > deadline:
            log("  таймаут -- отменяю несделанное")
            try:
                call("POST", f"/vless/{tid}/cancel")
            except ApiError as e:
                log("  отмена:", e)
            time.sleep(20)
            st = get_safe(f"/vless/{tid}") or st
            break

    by_name = {l["name"]: i + 1 for i, l in enumerate(supported) if l["name"]}
    by_host = {l["host"]: i + 1 for i, l in enumerate(supported) if l["host"]}
    results = []
    for r in (st or {}).get("result") or []:
        fr = (r.get("fail_reason") or "").strip()
        if fr in MOBILE_SKIP:
            continue
        sname = r.get("server_name") or ""
        idx = by_name.get(sname) or by_host.get(str(r.get("server_addr", "")).lower())
        cs = r.get("channel_state") or ""
        if not fr and r.get("ok"):
            status = "ok"
        elif fr == "targets_partial":
            status = "partial"
        else:
            status = "fail"
        results.append({
            "server": supported[idx - 1].get("label") or public_label(supported[idx - 1]["name"], idx, names) if idx else public_label(sname, "?", names),
            "operator": r.get("operator"),
            "operator_name": r.get("operator_name") or r.get("operator"),
            "region": norm_region(r.get("region")),
            "dpi": "on" if cs == "DPI_ON" else "off" if cs == "DPI_OFF" else None,
            "status": status,
            "fail_reason": fr or None,
            "tcp_ms": r.get("tcp_latency_ms"),
            "speed_mbps": r.get("speed_mbps"),
        })
    return {"results": results}, cost


# ---------------------------------------------------------------- города (/v1/geo)

def run_geo(gcfg, links, names):
    glinks = [(i + 1, l) for i, l in enumerate(links) if l["scheme"] in ("vless", "hysteria2", "hy2")]
    if not glinks:
        return {"error": "FULL GEO принимает только vless:// и hysteria2:// ссылки"}, 0
    net = gcfg.get("network", "res")
    cmap = {}
    try:
        cat = call("GET", f"/geo/catalog?network={net}&cities_limit=5000")
        for c in cat.get("cities") or []:
            cmap[(c.get("region"), c.get("city"))] = (norm_region(c.get("district")), c.get("city_ru") or c.get("city"))
    except ApiError as e:
        log("каталог GEO недоступен, округа не определятся:", e)

    base = {"network": net, "core": ""}
    if gcfg.get("city_limit"):
        base["city_limit"] = gcfg["city_limit"]
    if gcfg.get("district"):
        base["district"] = gcfg["district"]

    jobs, errors = [], []
    for idx, l in glinks:
        label = l.get("label") or public_label(l["name"], idx, names)
        body = dict(base, targets=[l["link"]])
        try:
            pv = call("POST", "/geo/preview", body)
        except ApiError as e:
            if e.code in GEO_SKIP:          # сервер в принципе не проверить из городов -- не ошибка
                log(f"GEO {label}: пропущен ({e.code})")
            else:
                errors.append(f"{label}: {e.code}")
            continue
        log(f"GEO {label}: {pv.get('n_nodes')} городов, резерв до {pv.get('reserve_credits')} кр., ~{pv.get('estimated_sec')} с")
        if (pv.get("reserve_credits") or 0) > gcfg.get("max_reserve_credits", 2000):
            errors.append(f"{label}: резерв больше max_reserve_credits")
            continue
        jobs.append((label, body))

    rows, charged, active = [], 0, {}
    while jobs or active:
        while jobs and len(active) < 3:          # 3 прогона одновременно на аккаунт
            label, body = jobs.pop(0)
            try:
                sub = paid_post("/geo/runs", body)
                active[sub["run_id"]] = (label, time.time())
                log(f"  прогон {sub['run_id']} ({label}) запущен")
            except (ApiError, RuntimeError) as e:
                errors.append(f"{label}: {e}")
            time.sleep(1.2)                       # 1 платный POST в секунду
        if not active:
            break
        time.sleep(15)
        for rid in list(active):
            label, started = active[rid]
            st = get_safe(f"/geo/runs/{rid}")
            if st and st.get("state") != "running":
                charged += st.get("charged_credits") or 0
                for r in st.get("rows") or []:
                    d, city = cmap.get((r.get("region"), r.get("city")), (None, r.get("city")))
                    rows.append({"server": label, "district": d, "city": city,
                                 "provider": r.get("provider"), "verdict": r.get("verdict")})
                if st.get("error"):
                    errors.append(f"{label}: {st['error']}")
                log(f"  прогон {rid} ({label}): {st.get('state')}, списано {st.get('charged_credits')} кр.")
                del active[rid]
            elif time.time() - started > 15 * 60:   # прогон сам ограничен 10 минутами
                try:
                    call("POST", f"/geo/runs/{rid}/cancel")
                except ApiError as e:
                    log("  отмена:", e)
    out = {"rows": rows}
    if errors:
        out["error"] = "; ".join(errors)
    return out, charged


# ---------------------------------------------------------------- сводка / Telegram

GEO_SKIP = {"port_not_allowed", "udp_not_supported", "cities_not_in_channel"}
GEO_OK = {"ok", "partial"}
GEO_BAD = {"blocked", "throttled", "target_error", "refused"}


def pct(run, part):
    if part == "mobile":
        rs = (run.get("mobile") or {}).get("results") or []
        good, total = sum(r["status"] != "fail" for r in rs), len(rs)
    else:
        rs = [r for r in (run.get("geo") or {}).get("rows") or [] if r["verdict"] in GEO_OK | GEO_BAD]
        good, total = sum(r["verdict"] in GEO_OK for r in rs), len(rs)
    return (round(100 * good / total), good, total) if total else (None, 0, 0)


def notify(run, prev, tcfg, spent):
    token, chat = os.environ.get("TG_TOKEN"), os.environ.get("TG_CHAT_ID")
    if not (token and chat):
        return
    lines, alert = [], False
    for part, title in (("mobile", "Мобильные операторы"), ("geo", "Города (FULL GEO)")):
        p, g, t = pct(run, part)
        if p is None:
            err = (run.get(part) or {}).get("error")
            if err:
                lines.append(f"{title}: ошибка -- {err}")
                alert = True
            continue
        pp = pct(prev, part)[0] if prev else None
        delta = f" ({p - pp:+d} п.)" if pp is not None else ""
        lines.append(f"{title}: {p}% ({g}/{t}){delta}")
        if p < tcfg.get("alert_min_pct", 70) or (pp is not None and pp - p >= tcfg.get("alert_drop_pct", 15)):
            alert = True
    if tcfg.get("only_on_alert", True) and not alert:
        return
    text = ("⚠️ " if alert else "✅ ") + f"VPN-мониторинг, {run['week']}\n" + "\n".join(lines) + f"\nСписано: {spent} кр."
    data = urllib.parse.urlencode({"chat_id": chat, "text": text}).encode()
    try:
        urllib.request.urlopen(f"https://api.telegram.org/bot{token}/sendMessage", data, timeout=20).read()
    except Exception as e:
        log("Telegram:", e)


# ---------------------------------------------------------------- демо-данные

def demo_runs():
    rnd = random.Random(7)
    ops = [("mts", "МТС"), ("megafon", "МегаФон"), ("beeline", "Билайн"), ("tele2", "T2"), ("yota", "Yota")]
    regs = ["ЦФО", "СЗФО", "ЮФО", "СКФО", "ПФО", "УФО", "СФО", "ДФО", "КРЫМ", "KGD"]
    cities = {"ЦФО": ["Москва", "Воронеж", "Тула", "Ярославль"], "СЗФО": ["Санкт-Петербург", "Мурманск", "Калининград"],
              "ЮФО": ["Краснодар", "Ростов-на-Дону", "Симферополь"], "СКФО": ["Махачкала", "Ставрополь"],
              "ПФО": ["Казань", "Нижний Новгород", "Самара", "Уфа"], "УФО": ["Екатеринбург", "Челябинск", "Тюмень"],
              "СФО": ["Новосибирск", "Красноярск", "Омск"], "ДФО": ["Владивосток", "Хабаровск", "Якутск"]}
    isps = ["rostelecom", "beeline", "er-telecom", "mts", "megafon"]
    fails = ["tls_handshake_fail", "dpi_post_tls", "tcp_blocked", "tls_no_answer"]
    all_servers = ["Poland-Warsaw-WL", "Germany-Frankfurt-WL", "USA-NewYork-WL", "France-Paris-WL", "Netherland-Amsterdam-WL", "UK-London-DIRECT"]
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    runs = []
    for w in range(8):
        at = now - dt.timedelta(weeks=w)
        mob, geo = [], []
        k = (7 - w) * 3
        servers = sorted(all_servers[(k + j) % len(all_servers)] for j in range(3))
        for s in servers:
            si = all_servers.index(s) * 0.4 - (7 - w) * 0.15   # серверы со временем улучшаются
            for op, name in ops:
                for reg in regs:
                    for dpi in ("off", "on"):
                        p = (0.95 if dpi == "off" else 0.5) - si * 0.08 - (0.25 if reg in ("СКФО", "КРЫМ") else 0)
                        x = rnd.random()
                        st, fr = ("ok", None) if x < p else ("partial", "targets_partial") if x < p + 0.05 else ("fail", rnd.choice(fails))
                        mob.append({"server": s, "operator": op, "operator_name": name, "region": reg, "dpi": dpi,
                                    "status": st, "fail_reason": fr, "tcp_ms": rnd.randint(30, 160) if st != "fail" else None,
                                    "speed_mbps": round(rnd.uniform(3, 60), 1) if st == "ok" else None})
            for d, cs in cities.items():
                for c in cs:
                    v = rnd.choices(["ok", "partial", "blocked", "throttled", "exit_bad"], [80 - si * 10, 6, max(1, 8 + si * 8), 3, 3])[0]
                    geo.append({"server": s, "district": d, "city": c, "provider": rnd.choice(isps), "verdict": v})
        y, wk, _ = at.isocalendar()
        runs.append({"at": at.isoformat(), "week": f"{y}-W{wk:02d}", "servers": servers,
                     "mobile": {"results": mob}, "geo": {"rows": geo}})
    return runs


# ---------------------------------------------------------------- ротация серверов

def load_history(out_path):
    """Прошлые прогоны из vpn-status.json (демо-данные не в счёт)."""
    if not os.path.exists(out_path):
        return {"schema": 1, "runs": []}
    with open(out_path, encoding="utf-8") as f:
        old = json.load(f)
    return {"schema": 1, "runs": []} if old.get("demo") else old


def pick_rotation(links, names, history, rcfg, cap):
    """Каждую неделю берём per_run серверов, которые дольше всех не проверялись
    (никогда не проверенные -- первыми). always -- проверять каждую неделю."""
    per_run = max(1, int(rcfg.get("per_run", 3)))
    always = [s.lower() for s in rcfg.get("always") or []]
    last = {}                                    # имя на карте -> номер прогона назад (0 = прошлый)
    for age, r in enumerate(history.get("runs") or []):
        for sv in r.get("servers") or []:
            last.setdefault(sv, age)
    labeled = [(public_label(l["name"], i + 1, names), l) for i, l in enumerate(links)]
    fixed = [x for x in labeled if any(a in x[1]["name"].lower() for a in always)]
    rest = [x for x in labeled if x not in fixed]
    # порядок: никогда не проверяли -> проверяли давно -> недавно; при равенстве -- как в подписке
    rest.sort(key=lambda x: -last.get(x[0], 10 ** 6))
    n = min(per_run, cap) if cap else per_run
    chosen = (fixed + rest)[:max(n, len(fixed))]
    for lbl, _ in chosen:
        age = last.get(lbl)
        log(f"  ротация: {lbl} -- " + ("ещё ни разу не проверяли" if age is None else f"последний раз {age + 1} прогон(а) назад"))
    order = {id(l): i for i, (_, l) in enumerate(labeled)}
    return sorted((l for _, l in chosen), key=lambda l: order[id(l)])


def write_archive(base_dir, run):
    """Каждый прогон отдельно и навсегда: archive/2026-12-21.json + archive/index.json."""
    adir = os.path.join(base_dir, "archive")
    fname = run["at"][:10] + ".json"
    if os.path.exists(os.path.join(adir, fname)):      # второй прогон за день не затирает первый
        fname = run["at"][:16].replace("T", "_").replace(":", "-") + ".json"
    save(os.path.join(adir, fname), run)
    ipath = os.path.join(adir, "index.json")
    idx = []
    if os.path.exists(ipath):
        with open(ipath, encoding="utf-8") as f:
            idx = json.load(f)
    entry = {"file": fname, "at": run["at"], "week": run["week"], "servers": run["servers"]}
    for part in ("mobile", "geo"):
        entry[part + "_pct"] = pct(run, part)[0]
    idx = [e for e in idx if e.get("file") != fname] + [entry]
    idx.sort(key=lambda e: e["at"], reverse=True)
    save(ipath, idx)


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json"))
    ap.add_argument("--dry-run", action="store_true", help="без списаний: баланс и оценка")
    ap.add_argument("--demo", action="store_true", help="записать выдуманные данные")
    ap.add_argument("--once-per-week", action="store_true", help="ничего не делать, если на этой неделе уже проверяли")
    a = ap.parse_args()

    cfg = {}
    if os.path.exists(a.config):
        with open(a.config, encoding="utf-8") as f:
            cfg = json.load(f)
    base_dir = os.path.dirname(os.path.abspath(a.config))
    out_path = os.path.join(base_dir, cfg.get("output", "vpn-status.json"))
    names = cfg.get("names") or {}
    mcfg, gcfg = cfg.get("mobile") or {}, cfg.get("geo") or {}

    if a.demo:
        save(out_path, {"schema": 1, "demo": True, "updated_at": dt.datetime.now(dt.timezone.utc).isoformat(), "runs": demo_runs()})
        log("демо-данные записаны в", out_path)
        return 0

    if a.once_per_week:
        y, wk, _ = dt.datetime.now(dt.timezone.utc).isocalendar()
        runs = load_history(out_path).get("runs") or []
        if runs and runs[0].get("week") == f"{y}-W{wk:02d}":
            log(f"На неделе {y}-W{wk:02d} проверка уже была ({runs[0].get('at')}) -- пропускаю")
            return 0

    if not os.environ.get("BSK_KEY"):
        sys.exit("Нет переменной BSK_KEY (ключ bsk_live_...)")
    raw = os.environ.get("VPN_LINKS", "")
    if not raw and os.environ.get("VPN_LINKS_FILE"):
        with open(os.environ["VPN_LINKS_FILE"], encoding="utf-8") as f:
            raw = f.read()
    raw = expand_subscriptions(raw)
    links = parse_links(raw)
    only = [s.lower() for s in cfg.get("only_servers") or []]
    if only:
        links = [l for l in links if any(s in l["name"].lower() for s in only)]
    if not links:
        sys.exit("Нет ссылок: задайте VPN_LINKS / VPN_LINKS_FILE или проверьте only_servers в config.json")
    # Имена на карте считаем по полному списку, чтобы «Сервер N» не менялся от недели к неделе
    for i, l in enumerate(links):
        l["label"] = public_label(l["name"], i + 1, names)
    acc = call("GET", "/account")
    log(f"Тариф {acc.get('tier')}, баланс {acc.get('balance_total')} кр. (1 кр. = 1 коп.)")

    history = load_history(out_path)
    rcfg = cfg.get("rotation") or {}
    units = estimate_units(mcfg) if mcfg.get("enabled", True) else []
    wanted = [w.strip().lower() for w in os.environ.get("ONLY_SERVERS", "").split(",") if w.strip()]
    if wanted:
        # ручная перепроверка: ровно эти серверы, ротация не участвует
        missing = [w for w in wanted if not any(w in l["name"].lower() for l in links)]
        if missing:
            sys.exit(f"Не нашёл серверы: {', '.join(missing)}. Есть: " + ", ".join(l["label"] for l in links))
        links = [l for l in links if any(w in l["name"].lower() for w in wanted)]
        n = len(units) * len(links)
        if n > mcfg.get("max_checks", 100):
            sys.exit(f"Выбрано {len(links)} серверов = {n} проверок, это больше max_checks={mcfg.get('max_checks', 100)}. Ничего не списано.")
        log("Серверы выбраны вручную, ротация не используется")
    elif rcfg.get("enabled"):
        # сколько серверов влезает в max_checks при текущем числе SIM
        cap = mcfg.get("max_checks", 100) // len(units) if units else 0
        if units and cap < 1:
            sys.exit(f"max_checks={mcfg.get('max_checks')} меньше, чем SIM на один сервер ({len(units)})")
        log(f"Ротация: всего {len(links)} серверов, за раз {rcfg.get('per_run', 3)}" + (f" (по max_checks влезает {cap})" if units else ""))
        links = pick_rotation(links, names, history, rcfg, cap)
    log(f"Серверов к проверке: {len(links)}: " + ", ".join(l["label"] for l in links))

    if a.dry_run:
        if mcfg.get("enabled", True):
            n = min(len(links), 20)
            log(f"Операторы: {len(units)} единиц x {n} серверов = {len(units) * n} проверок (лимит max_checks={mcfg.get('max_checks', 100)})")
        if gcfg.get("enabled", True):
            total_geo = 0
            for i, l in enumerate(links):
                if l["scheme"] in ("vless", "hysteria2", "hy2"):
                    body = {"targets": [l["link"]], "network": gcfg.get("network", "res"), "core": ""}
                    if gcfg.get("city_limit"):
                        body["city_limit"] = gcfg["city_limit"]
                    if gcfg.get("district"):
                        body["district"] = gcfg["district"]
                    label = l["label"]
                    try:
                        pv = call("POST", "/geo/preview", body)
                    except ApiError as e:
                        log(f"GEO {label}: пропущен ({e.code}: {e})")
                        continue
                    total_geo += pv.get("reserve_credits") or 0
                    log(f"GEO {label}: {pv.get('n_nodes')} городов, резерв до {pv.get('reserve_credits')} кр.")
            log(f"GEO всего: резерв до {total_geo} кр. (это потолок, списывается факт по трафику)")
        log("dry-run: ничего не списано")
        return 0

    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    y, wk, _ = now.isocalendar()
    run = {"at": now.isoformat(), "week": f"{y}-W{wk:02d}",
           "servers": sorted({l["label"] for l in links})}
    spent = 0
    if mcfg.get("enabled", True):
        try:
            run["mobile"], c = run_mobile(mcfg, links, names)
            spent += c or 0
        except (ApiError, RuntimeError) as e:
            run["mobile"] = {"error": str(e)}
    if gcfg.get("enabled", True):
        try:
            run["geo"], c = run_geo(gcfg, links, names)
            spent += c or 0
        except (ApiError, RuntimeError) as e:
            run["geo"] = {"error": str(e)}

    # Совсем пустой прогон (сервис недоступен и т.п.) в историю не пишем: следующая попытка повторит.
    # Если хоть какие-то данные есть -- сохраняем, чтобы не платить за них второй раз.
    if not ((run.get("mobile") or {}).get("results") or (run.get("geo") or {}).get("rows")):
        for part in ("mobile", "geo"):
            log(f"  {part}: {(run.get(part) or {}).get('error') or 'нет данных'}")
        log(f"Данных нет, прогон не сохранён; списано около {spent} кр.")
        notify(run, None, cfg.get("telegram") or {}, spent)
        return 1

    data = history
    # для сравнения в Telegram -- прошлая проверка ЭТИХ ЖЕ серверов
    prev = next((r for r in data["runs"] if set(r.get("servers") or []) & set(run["servers"])), None)
    data["runs"] = [run] + data["runs"][: cfg.get("keep_runs", 52) - 1]
    data["updated_at"] = now.isoformat()
    save(out_path, data)
    write_archive(base_dir, run)
    log(f"Готово: {out_path}; списано около {spent} кр.")
    for part in ("mobile", "geo"):
        p = pct(run, part)
        if p[0] is not None:
            log(f"  {part}: {p[0]}% ({p[1]}/{p[2]})")
    notify(run, prev, cfg.get("telegram") or {}, spent)
    return 0


def save(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, path)


if __name__ == "__main__":
    sys.exit(main())
