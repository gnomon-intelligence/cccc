"""grlib: shared helpers used by phase 3 (concept IDs, and the optional cover-dialogue render via the xAI chat API). The API key is read from the XAI_API_KEY
environment variable and never printed. Calls are logged locally to results/usage.csv and results/costs.csv."""
import json, urllib.request, urllib.error, http.client, sys, datetime, os, csv, re, hashlib, threading, time, unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
RES = os.path.join(HERE, 'results'); os.makedirs(RES, exist_ok=True)
USAGE = os.path.join(RES, 'usage.csv')
CAP_USD = float(os.environ.get('GR_TOTAL_CAP', 'inf'))   # optional local spend guard (off by default); GR_PHASE_CAP limits one phase
TAG = '[GR-proto]'
_lock = threading.Lock()

RENDER_MODEL = 'grok-4.20-0309-reasoning'     # dialogue renderer

def spent_usd():
    tot = 0
    if os.path.exists(USAGE):
        for r in csv.DictReader(open(USAGE)):
            if (r.get('question_head') or '').startswith(TAG):
                try: tot += int(r['cost_usd_ticks'] or 0)
                except: pass
    return tot / 1e10

def phase_spend():
    """Spend since GR_PHASE_START (env, ISO time) from results/costs.csv."""
    st = os.environ.get('GR_PHASE_START')
    if not st: return 0.0
    cf = os.path.join(RES, 'costs.csv'); tot = 0.0
    if os.path.exists(cf):
        for r in csv.DictReader(open(cf)):
            if r['time'] >= st: tot += float(r['usd'] or 0)
    return tot

def ask(user, system=None, model=RENDER_MODEL, temperature=None, max_tokens=8000, label='', retries=3, stream=False):
    if spent_usd() > CAP_USD - 0.25:
        raise RuntimeError('xAI budget cap reached (%.3f USD spent)' % spent_usd())
    pc = os.environ.get('GR_PHASE_CAP')
    if pc and phase_spend() > float(pc):
        raise RuntimeError('phase budget cap reached (%.3f USD this phase)' % phase_spend())
    key = os.environ['XAI_API_KEY'].strip()
    msgs = ([{'role': 'system', 'content': system}] if system else []) + [{'role': 'user', 'content': user}]
    body = {'model': model, 'messages': msgs, 'max_tokens': max_tokens}
    if temperature is not None: body['temperature'] = temperature
    if stream: body['stream'] = True; body['stream_options'] = {'include_usage': True}
    for attempt in range(retries):
        try:
            t0 = time.time()
            req = urllib.request.Request('https://api.x.ai/v1/chat/completions', data=json.dumps(body).encode(),
                                         headers={'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json'})
            if stream:
                d = _stream(req)
            else:
                d = json.load(urllib.request.urlopen(req, timeout=900))
            dt = time.time() - t0
            break
        except Exception as e:
            # retry with exponential backoff on disconnects, timeouts and transient HTTP errors (429/5xx)
            transient = isinstance(e, (http.client.HTTPException, ConnectionError, TimeoutError, OSError)) or \
                        (isinstance(e, urllib.error.HTTPError) and (e.code == 429 or e.code >= 500))
            if attempt == retries - 1 or not transient: raise
            wait = min(60, 5 * 2 ** attempt)
            print(f'[retry] {label}: {type(e).__name__}: {e}; attempt {attempt + 1}/{retries}, sleeping {wait}s', file=sys.stderr, flush=True)
            time.sleep(wait)
    u = d.get('usage', {})
    ticks = u.get('cost_in_usd_ticks') or 0
    with _lock:
        new = not os.path.exists(USAGE)
        with open(USAGE, 'a', newline='') as fh:
            w = csv.writer(fh)
            if new: w.writerow(['time','model','prompt_tokens','completion_tokens','reasoning_tokens','cost_usd_ticks','question_head'])
            w.writerow([datetime.datetime.now().isoformat(timespec='seconds'), model, u.get('prompt_tokens'), u.get('completion_tokens'),
                        (u.get('completion_tokens_details') or {}).get('reasoning_tokens'), ticks, (TAG + ' ' + label)[:80]])
        cf = os.path.join(RES, 'costs.csv'); new = not os.path.exists(cf)
        with open(cf, 'a', newline='') as fh:
            w = csv.writer(fh)
            if new: w.writerow(['time','label','model','prompt_tokens','completion_tokens','reasoning_tokens','usd','seconds'])
            w.writerow([datetime.datetime.now().isoformat(timespec='seconds'), label, model, u.get('prompt_tokens'), u.get('completion_tokens'),
                        (u.get('completion_tokens_details') or {}).get('reasoning_tokens'), ticks / 1e10, round(dt, 2)])
    return d['choices'][0]['message']['content']

def _stream(req):
    # SSE streaming keeps long reasoning calls alive (non-streamed grok-4.7 calls were being disconnected)
    text, usage = [], {}
    with urllib.request.urlopen(req, timeout=1800) as r:
        for line in r:
            line = line.decode('utf-8', 'ignore').strip()
            if not line.startswith('data:'): continue
            p = line[5:].strip()
            if p == '[DONE]': break
            c = json.loads(p)
            if c.get('usage'): usage = c['usage']
            for ch in c.get('choices', []):
                t = (ch.get('delta') or {}).get('content')
                if t: text.append(t)
    return {'choices': [{'message': {'content': ''.join(text)}}], 'usage': usage}

def parse_json(text):
    m = re.search(r'\x60\x60\x60(?:json)?\s*(.*?)\x60\x60\x60', text, re.S)
    if m: text = m.group(1)
    s = min([i for i in (text.find('['), text.find('{')) if i >= 0], default=0)
    return json.loads(text[s:text.rfind(']' if text[s] == '[' else '}') + 1])

# ---------- canonicalisation ----------
STOP = {'the','a','an','of','and','in','on','to','for','as','with','by','its','their','&'}
IRREG = {'phenomena':'phenomenon','criteria':'criterion','data':'datum','theses':'thesis','analyses':'analysis','hypotheses':'hypothesis','crises':'crisis','deities':'deity','men':'man','women':'woman','people':'people','gods':'god','mice':'mouse','children':'child'}
def lemma(w):
    if w in IRREG: return IRREG[w]
    if len(w) > 4 and w.endswith('ies'): return w[:-3] + 'y'
    if len(w) > 4 and w.endswith(('sses','xes','ches','shes')): return w[:-2]
    if len(w) > 3 and w.endswith('s') and not w.endswith(('ss','us','is','os')): return w[:-1]
    return w
def normalize(label):
    s = unicodedata.normalize('NFKD', label).encode('ascii', 'ignore').decode().lower()
    s = re.sub(r'\(.*?\)', ' ', s)          # drop parentheticals
    s = re.sub(r'[^a-z0-9 ]+', ' ', s.replace('-', ' '))
    toks = [lemma(t) for t in s.split() if t not in STOP]
    return ' '.join(toks)
def cid(label):
    """Stable 128-bit concept ID = SHA-256(normalized label)[:16]."""
    return hashlib.sha256(normalize(label).encode()).hexdigest()[:32]
