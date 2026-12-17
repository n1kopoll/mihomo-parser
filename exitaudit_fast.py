#!/usr/bin/env python3
# exitaudit_fast.py — быстрый аудит РЕАЛЬНОГО выхода нод mihomo (Termux/ПК, только stdlib).
# Конфиг 13.58 не переделывается: одна группа PROBE, listener 127.0.0.1:7891,
# controller 127.0.0.1:9090.
#
# Этап 1 (отсев ядром, параллельно): delay-тест каждой ноды через API
#   GET /providers/proxies/{provider}/{name}/healthcheck?timeout=5000&url=generate_204
#   (ядро v1.19.34: hub/route/provider.go -> getProxyDelay; провайдерный
#   /healthcheck асинхронный без сигнала завершения, поэтому не он).
#   Мёртвые пишутся в карту DEAD с err='delay-timeout'.
# Этап 2 (выход только живых, по очереди через PROBE 7891): ipinfo/country.is,
#   таймаут 6 с, без пауз, один ретрай.
# Карта exit_map.json — тот же формат, что у exitaudit.py (совместимость с
# чистильщиком: provider, orig, flag, exit, ip, org, ms, err, verdict,
# marked, ts, suggest, server, port, uuid).
# Resume: свежие записи карты не перепроверяются (--fresh дней), результаты
# этапа 1 лежат в audit_state.json рядом с картой и переживают обрыв.
# server:port:id (17.12): API ядра их НЕ отдаёт, карта рождалась без ключа
# и чистильщик не мог сопоставить записи с нодами (301 из 5773). Скрипт сам
# парсит опубликованные подписки (публичный репозиторий, jsdelivr; sub3 там
# урезана до 15 — полная только с AUDIT_GH_TOKEN, тогда приватный raw) и
# подставляет server/port/uuid по (provider, имя без префикса). Имя-дубль с
# разными ключами не подставляется (угадывать нельзя), считается отдельно.
# AUDIT_SUBS=off отключает, AUDIT_SUB_BASE — свой базовый URL файлов.
import os, sys, re, json, csv, time, random, argparse, collections, base64
import urllib.request, urllib.parse, urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed

API     = os.environ.get('MIHOMO_API', 'http://127.0.0.1:9090')
SECRET  = os.environ.get('MIHOMO_SECRET', '')
PROXY   = os.environ.get('PROBE_PROXY', 'http://127.0.0.1:7891')
GROUP   = os.environ.get('PROBE_GROUP', 'PROBE')
OUT     = os.path.expanduser(os.environ.get('AUDIT_DIR', '~/.prober/audit'))
TIMEOUT = float(os.environ.get('AUDIT_TIMEOUT', '6'))          # этап 2, сек
DELAY_MS = int(os.environ.get('AUDIT_DELAY_MS', '5000'))       # этап 1, мс
WORKERS = int(os.environ.get('AUDIT_WORKERS', '48'))           # этап 1, потоков
DELAY_URL = os.environ.get('AUDIT_DELAY_URL', 'https://www.gstatic.com/generate_204')
URLS    = os.environ.get('EXIT_URLS', 'https://ipinfo.io/json,https://api.country.is/').split(',')
# ВНИМАНИЕ: EXIT_URLS делится по запятым — URL с запятыми внутри query развалится.
PROVIDERS = ('sub1', 'sub2', 'sub3', 'sub4', 'sub5', 'sub6', 'sub10', 'sub11', 'sub12')
SUB_FILES = {'sub2': 'sub2_v2_clean.txt', 'sub11': 'inno-sub10_clean.txt'}
GH_TOKEN  = os.environ.get('AUDIT_GH_TOKEN', '')
SUB_BASE  = os.environ.get('AUDIT_SUB_BASE',
    'https://raw.githubusercontent.com/n1kopoll/mihomo-private/main/' if GH_TOKEN
    else 'https://cdn.jsdelivr.net/gh/n1kopoll/mihomo-parser@main/')
PREFIX  = re.compile(r'^\[[^\]]+\]\s*')
FLAG    = re.compile('[\U0001F1E6-\U0001F1FF]{2}')
MARK    = re.compile(r'\[RU>([A-Z]{2})\]')
GARBAGE = {'FM', 'EU'}
_direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_probe  = urllib.request.build_opener(urllib.request.ProxyHandler({'http': PROXY, 'https': PROXY}))

def api(method, path, body=None, timeout=10):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, method=method)
    if SECRET: req.add_header('Authorization', 'Bearer ' + SECRET)
    if data: req.add_header('Content-Type', 'application/json')
    with _direct.open(req, timeout=timeout) as r: raw = r.read()
    return json.loads(raw) if raw else {}

def q(s): return urllib.parse.quote(s, safe='')

def provider_nodes(providers):
    """{имя ноды: (provider, server, port, uuid)} из GET /providers/proxies/{p}.
    Имя может встречаться в нескольких провайдерах — первый выигрывает,
    дубли считаются и печатаются (в PROBE имя одно на всех)."""
    out, dup = {}, 0
    for p in providers:
        try:
            data = api('GET', '/providers/proxies/' + q(p))
        except Exception as e:
            print('  ! провайдер %s: ноды не получены (%s: %s)' % (p, type(e).__name__, e), file=sys.stderr)
            continue
        for node in data.get('proxies') or []:
            if not isinstance(node, dict) or not node.get('name'):
                continue
            name = node['name']
            if name in out:
                dup += 1
                continue
            out[name] = (p, str(node.get('server') or ''),
                         int(node.get('port') or 0),
                         str(node.get('uuid') or node.get('password') or ''))
    if dup:
        print('  дублей имён между провайдерами: %d (взята первая)' % dup)
    return out

def flag_code(name):
    m = FLAG.search(name or '')
    if not m: return None
    code = ''.join(chr(ord(c) - 0x1F1E6 + 65) for c in m.group())
    return None if code in GARBAGE else code

def flag_emoji(cc): return ''.join(chr(0x1F1E6 + ord(c) - 65) for c in cc)

def orig_name(name): return PREFIX.sub('', name)

def _b64(s):
    s = s.strip().translate(str.maketrans('-_', '+/'))
    return base64.b64decode(s + '=' * (-len(s) % 4))

def parse_link(line):
    """(имя, server, port, id) одной ссылки — ключ как node_key() чистильщика:
    vmess id/port из JSON; остальные ident = userinfo как в ссылке (unquote),
    ss без @ — ident из декодированного base64 (method:password)."""
    if '://' not in line: return None
    proto, rest = line.split('://', 1)
    name = urllib.parse.unquote(line.rsplit('#', 1)[-1]) if '#' in line else ''
    try:
        if proto == 'vmess':
            js = json.loads(_b64(rest.split('#')[0]).decode('utf-8', 'replace'))
            return (js.get('ps') or name, str(js.get('add') or ''),
                    int(js.get('port') or 0), str(js.get('id') or ''))
        main = rest.split('?', 1)[0].split('#', 1)[0]
        if '@' in main:
            ident, hp = main.split('@', 1)
            ident = urllib.parse.unquote(ident)
        else:                                   # ss legacy: всё в base64
            dec = _b64(main).decode('utf-8', 'replace')
            if '@' not in dec: return None
            ident, hp = dec.split('@', 1)
        host, _, port = hp.rstrip('/').rpartition(':')
        if not host or not port.isdigit(): return None
        return name, host.strip('[]'), int(port), ident
    except Exception:
        return None

def sub_index(providers):
    """{(provider, имя): (server, port, id)} из опубликованных подписок.
    Дубли имени с разными ключами выбрасываются и считаются."""
    if os.environ.get('AUDIT_SUBS') == 'off': return {}, {}
    index, amb, stats = {}, set(), {}
    for p in providers:
        fname = SUB_FILES.get(p, p + '_clean.txt')
        try:
            req = urllib.request.Request(SUB_BASE + fname,
                                         headers={'User-Agent': 'curl/8.5.0'})
            if GH_TOKEN: req.add_header('Authorization', 'Bearer ' + GH_TOKEN)
            with urllib.request.urlopen(req, timeout=20) as r:
                text = r.read().decode('utf-8', 'replace')
        except Exception as e:
            print('  ! подписка %s не скачалась (%s) — server:port для неё не будет'
                  % (p, type(e).__name__), file=sys.stderr)
            stats[p] = (0, 0); continue
        if '://' not in text:                   # base64-обёртка (sub3/sub12)
            try: text = _b64(text).decode('utf-8', 'replace')
            except Exception: pass
        n = dup = 0
        for line in text.splitlines():
            got = parse_link(line.strip())
            if not got or not got[0] or not got[1]: continue
            n += 1
            key, val = (p, got[0]), got[1:]
            if key in amb: dup += 1; continue
            if key in index and index[key] != val:
                del index[key]; amb.add(key); dup += 1; continue
            index[key] = val
        stats[p] = (n, dup)
    return index, stats

def verdict(flag, exit_cc):
    if not exit_cc: return 'DEAD'
    if not flag: return 'NOFLAG'
    if flag == exit_cc: return 'OK'
    return 'RU_EXIT' if exit_cc == 'RU' else 'MISMATCH'

def suggest(orig, exit_cc):
    base = MARK.sub('', orig).strip()
    base = re.sub('^[\U0001F1E6-\U0001F1FF]{2}\\s*', '', base)
    return (flag_emoji(exit_cc) + ' ' + base).strip()

def delay_one(item):
    """Этап 1 по одной ноде. Возвращает (имя, delay_ms|None, err|None)."""
    name, (prov, _srv, _prt, _uu) = item
    path = ('/providers/proxies/%s/%s/healthcheck?timeout=%d&url=%s'
            % (q(prov), q(name), DELAY_MS, q(DELAY_URL)))
    try:
        r = api('GET', path, timeout=DELAY_MS / 1000 + 5)
        d = r.get('delay')
        if d: return name, int(d), None
        return name, None, 'delay-empty'
    except urllib.error.HTTPError as e:
        # 504 = таймаут ядра, 503 = dial/ответ не тот — оба «мёртвая на этапе 1»
        return name, None, 'delay-timeout' if e.code == 504 else 'delay-http-%d' % e.code
    except Exception as e:
        return name, None, 'delay-%s' % type(e).__name__

def fetch_exit():
    err = None
    for u in URLS:
        try:
            t = time.time()
            req = urllib.request.Request(u, headers={'User-Agent': 'curl/8.5.0', 'Accept-Encoding': 'identity'})
            with _probe.open(req, timeout=TIMEOUT) as r:
                j = json.loads(r.read(8192).decode('utf-8', 'replace'))
            if j.get('status') == 'fail': raise ValueError('status fail')
            ip = j.get('ip') or j.get('query')
            cc = str(j.get('countryCode') or j.get('country') or '').upper()
            if ip and len(cc) == 2:
                return {'ip': ip, 'cc': cc, 'org': j.get('org') or j.get('as') or '',
                        'ms': int((time.time() - t) * 1000)}
            err = 'нет страны в ответе'
        except Exception as e:
            err = '%s: %s' % (type(e).__name__, e)
    return {'err': err}

def load(path):
    try: return json.load(open(path, encoding='utf-8'))
    except Exception: return {}

def save(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + '.tmp'
    json.dump(data, open(tmp, 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
    os.replace(tmp, path)

def record(name, details, ts, exit_cc=None, ip='', org='', ms=None, err=None):
    prov, srv, prt, uu = details[name]
    orig = orig_name(name)
    fl = flag_code(orig)
    v = verdict(fl, exit_cc)
    return {'provider': prov, 'orig': orig, 'flag': fl, 'exit': exit_cc,
            'ip': ip, 'org': org, 'ms': ms, 'err': err, 'verdict': v,
            'marked': bool(MARK.search(orig)), 'ts': ts,
            'suggest': suggest(orig, exit_cc) if exit_cc and v != 'OK' else None,
            'server': srv, 'port': prt, 'uuid': uu}

def summary(res):
    c = collections.Counter(v['verdict'] for v in res.values())
    print('\n== СВОДКА: %d нод ==' % len(res))
    for k in ('OK', 'MISMATCH', 'RU_EXIT', 'NOFLAG', 'DEAD'):
        print('  %-9s %d' % (k, c.get(k, 0)))
    byp = collections.defaultdict(collections.Counter)
    for v in res.values(): byp[v['provider'] or '?'][v['verdict']] += 1
    print('\n  по провайдерам (OK / MISMATCH / RU_EXIT / NOFLAG / DEAD):')
    for p, cc in sorted(byp.items()):
        print('   %-10s %s' % (p, ' / '.join(str(cc.get(k, 0))
              for k in ('OK', 'MISMATCH', 'RU_EXIT', 'NOFLAG', 'DEAD'))))

def main():
    ap = argparse.ArgumentParser(description='Быстрый аудит выхода нод (13.58, PROBE 7891)')
    ap.add_argument('--providers', help='только эти провайдеры, через запятую (напр. sub10,sub11,sub12)')
    ap.add_argument('--only', help='regex по имени ноды')
    ap.add_argument('--fresh', type=float, default=7,
                    help='не перепроверять записи карты моложе N дней (0 = всё заново)')
    ap.add_argument('--limit', type=int, default=0)
    ap.add_argument('--workers', type=int, default=WORKERS, help='потоков этапа 1')
    ap.add_argument('--dry', action='store_true', help='counts по провайдерам, без проверок')
    ap.add_argument('--summary', action='store_true', help='сводка по готовому exit_map.json')
    a = ap.parse_args()

    jpath = os.path.join(OUT, 'exit_map.json')
    cpath = os.path.join(OUT, 'exit_map.csv')
    spath = os.path.join(OUT, 'audit_state.json')
    res = load(jpath)
    if a.summary:
        summary(res); return

    providers = [p.strip() for p in a.providers.split(',') if p.strip()] if a.providers else list(PROVIDERS)
    try:
        names = api('GET', '/proxies/' + q(GROUP)).get('all') or []
    except Exception as e:
        sys.exit('не достучался до группы %s (%s: %s). Проверь: Bettbox запущен, '
                 'конфиг 13.58 активен, controller 127.0.0.1:9090.' % (GROUP, type(e).__name__, e))
    if not names:
        sys.exit('группа %s пуста — синхронизируй провайдеров в Bettbox' % GROUP)

    details = provider_nodes(providers)
    index, sub_stats = sub_index(providers)
    enriched = collections.Counter()
    for n, (p, srv, prt, uu) in list(details.items()):
        if srv and prt and uu: continue
        got = index.get((p, orig_name(n)))
        if got:
            details[n] = (p, got[0], got[1], got[2])
            enriched[p] += 1
    names = [n for n in names if n in details]
    if a.only:
        rx = re.compile(a.only)
        names = [n for n in names if rx.search(n)]

    now = time.time()
    todo = [n for n in names
            if not (a.fresh and n in res and now - res[n].get('ts', 0) < a.fresh * 86400)]
    if a.limit:
        todo = todo[:a.limit]

    counts = collections.Counter(details[n][0] for n in names)
    todo_counts = collections.Counter(details[n][0] for n in todo)
    print('нод в PROBE по провайдерам (всего / к проверке):')
    for p in providers:
        print('  %-8s %5d / %5d' % (p, counts.get(p, 0), todo_counts.get(p, 0)))
    print('итого: %d / %d' % (len(names), len(todo)))
    nodetail = [n for n in todo if not details[n][1]]
    if sub_stats:
        print('server:port:id из подписок (в файле / дублей имени / подставлено):')
        for p in providers:
            n_file, dup = sub_stats.get(p, (0, 0))
            print('  %-8s %5d / %d / %d' % (p, n_file, dup, enriched.get(p, 0)))
    if nodetail:
        print('  ! ВНИМАНИЕ: %d нод без server — карта для них только по имени' % len(nodetail))
    if a.dry:
        est1 = len(todo) * (DELAY_MS / 1000) / max(1, a.workers)
        print('оценка: этап 1 до %.0f мин (все таймауты), этап 2 — только живые' % (est1 / 60))
        return
    if not todo:
        print('все записи свежие, проверять нечего (--fresh 0 = всё заново)')
        summary(res); return

    # --- Этап 1: delay-отсев ядром, параллельно. Resume из audit_state.json.
    state = load(spath)
    alive, dead = [], 0
    pending = []
    for n in todo:
        st = state.get(n)
        if st and now - st.get('ts', 0) < 3600:   # этап 1 моложе часа — не переделываем
            if st.get('delay'):
                alive.append(n)
            else:
                res[n] = record(n, details, st['ts'], err=st.get('err') or 'delay-timeout')
                dead += 1
        else:
            pending.append(n)
    if pending:
        print('\nэтап 1: delay-тест %d нод, %d потоков, таймаут %d мс...'
              % (len(pending), a.workers, DELAY_MS))
        t0, done = time.time(), 0
        try:
            with ThreadPoolExecutor(max_workers=a.workers) as ex:
                futs = {ex.submit(delay_one, (n, details[n])): n for n in pending}
                for fut in as_completed(futs):
                    name, delay, err = fut.result()
                    state[name] = {'delay': delay, 'err': err, 'ts': time.time()}
                    if delay:
                        alive.append(name)
                    else:
                        res[name] = record(name, details, time.time(), err=err)
                        dead += 1
                    done += 1
                    if done % 200 == 0:
                        save(spath, state); save(jpath, res)
                        print('  %d/%d, живых %d, %.0f с' % (done, len(pending), len(alive), time.time() - t0))
        except KeyboardInterrupt:
            save(spath, state); save(jpath, res)
            print('\nпрервано на этапе 1 — состояние сохранено, перезапуск продолжит')
            return
        save(spath, state); save(jpath, res)
        print('этап 1 готов за %.0f с: живых %d, мёртвых %d' % (time.time() - t0, len(alive), dead))

    # --- Этап 2: выход только живых через PROBE, без пауз.
    random.shuffle(alive)
    print('\nэтап 2: выход %d живых через PROBE, таймаут %.0f с, один ретрай...'
          % (len(alive), TIMEOUT))
    t0 = time.time()
    try:
        for i, n in enumerate(alive, 1):
            api('PUT', '/proxies/' + q(GROUP), {'name': n})
            time.sleep(0.1)
            r = fetch_exit()
            if 'err' in r:
                r = fetch_exit()
            res[n] = record(n, details, time.time(), exit_cc=r.get('cc'),
                            ip=r.get('ip', ''), org=r.get('org', ''),
                            ms=r.get('ms'), err=r.get('err'))
            if i % 25 == 0 or i == len(alive):
                save(jpath, res)
                print('  %d/%d, %.0f с' % (i, len(alive), time.time() - t0))
    except KeyboardInterrupt:
        save(jpath, res)
        print('\nпрервано на этапе 2 — карта сохранена, перезапуск продолжит с живых')
        return
    save(jpath, res)
    with open(cpath, 'w', newline='', encoding='utf-8') as f:
        w = csv.writer(f)
        w.writerow(['provider', 'name', 'flag', 'exit', 'ip', 'org', 'verdict',
                    'suggest', 'server', 'port', 'uuid'])
        for v in res.values():
            w.writerow([v['provider'], v['orig'], v['flag'], v['exit'], v['ip'],
                        v['org'], v['verdict'], v['suggest'] or '',
                        v.get('server', ''), v.get('port', ''), v.get('uuid', '')])
    print('этап 2 готов за %.0f с' % (time.time() - t0))
    summary(res)
    print('\nфайлы: %s , %s' % (jpath, cpath))

if __name__ == '__main__':
    main()
