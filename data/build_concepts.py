#!/usr/bin/env python3
"""Build data/cccc_concepts_1024.txt: the curated 1,024-concept public list (1-6 words per entry).

Deterministic given the pinned inputs listed in data/README.md (WordNet 3.0 and the NLTK names corpus,
wordfreq, cmudict, and the sentence-transformers model all-MiniLM-L6-v2 at a pinned revision).
Candidates come only from data/concept_candidates.txt, a list of intriguing, public-safe concepts and phrases
(natural phenomena, science and math ideas, inventions, crafts, materials, mythic motifs, sky and earth events)
written for this repository. WordNet, the names corpus, wordfreq and cmudict are used only as filters; the embedding model is
used only to measure similarity. No other concept catalog is read.

Usage:  python data/build_concepts.py [--out data/cccc_concepts_1024.txt] [--report data/concepts_build_report.json]
"""
import argparse, itertools, json, math, os, re, sys, hashlib
import numpy as np

TARGET = 1024
# Entries per word count (must sum to TARGET). This is the only line to change for a different length mix.
MIX = {1: 289, 2: 371, 3: 228, 4: 136}                         # 1-4 words: target length mix
# MIX = {1: 220, 2: 283, 3: 173, 4: 103, 5: 85, 6: 160}       # alternative: full 1-6 word shape
# MIX = {1: 340, 2: 430, 3: 255}                             # alternative: 1-3 words only
assert sum(MIX.values()) == TARGET
MIX_TOLERANCE = 0.02    # if a bucket cannot reach its count, the shortfall goes to other buckets, each kept within
                        # +/- 2 percentage points of its MIX share (the tolerance given with the target shape)
MODEL = 'sentence-transformers/all-MiniLM-L6-v2'
MODEL_REVISION = '1110a243fdf4706b3f48f1d95db1a4f5529b4d41'
SIM_MAX = 0.62          # reject a candidate whose cosine similarity to any accepted entry is >= SIM_MAX
TOKEN_SIM_MAX = 0.70    # also reject if any word in it has cosine >= TOKEN_SIM_MAX to any accepted word (near-synonym words)
ZIPF_SINGLE = 1.8       # single-word entries: wordfreq Zipf frequency >= this (known words; rare-but-vivid allowed)
ZIPF_PART = 1.8         # every word inside a multi-word entry: Zipf >= this
MIN_LEN, MAX_LEN = 3, 15 # letters per content word
MAX_SYLL = {1: 5, 2: 6, 3: 7, 4: 9, 5: 11, 6: 13}   # syllables per entry by word count (CMU dict)
START_PHONES = 4        # opening content words of two entries may not share their first START_PHONES phonemes (puma/pumice); a shorter word may not be a sound-prefix of another
PHON_DIST_MIN = 2       # entries must differ by >= 2 phoneme edits (>= 3 if both are 8+ phonemes)
CONCRETE = {'noun.animal', 'noun.artifact', 'noun.food', 'noun.plant', 'noun.object', 'noun.substance',
            'noun.phenomenon', 'noun.body', 'noun.location', 'noun.shape'}
# Function words (articles, prepositions, conjunctions, determiners, pronouns) are exempt from the shared-word rule.
STOP = set('''a an the of in on and to for at by with from into onto over under through across above below beneath
inside outside upon off up down out around near past along behind beyond between among within without after before
during until toward towards than as like that which who whose its it their his her no not all every each one two three
is are was be''' .split())

# Topic filter: the primary noun sense of the entry, or of one of its words, under one of these synsets is dropped.
BLOCK_SYNSETS = ['weapon.n.01', 'explosive.n.01', 'drug.n.01', 'drug_of_abuse.n.01', 'alcohol.n.01', 'tobacco.n.01',
                 'religion.n.01', 'spiritual_being.n.01', 'place_of_worship.n.01', 'sacred_text.n.01', 'deity.n.01',
                 'political_unit.n.01', 'political_party.n.01', 'military_unit.n.01', 'military_vehicle.n.01', 'war.n.01',
                 'violence.n.01', 'killing.n.02', 'crime.n.01', 'sexual_activity.n.01', 'genitalia.n.01', 'sex_organ.n.01',
                 'instrument_of_execution.n.01', 'instrument_of_punishment.n.01', 'toxin.n.01', 'poison.n.01']
# Checked against EVERY noun sense of every word: sexual terms.
BLOCK_ANY = ['sexual_activity.n.01', 'genitalia.n.01', 'sex_organ.n.01']
# Checked against the primary (most frequent) noun sense only: categories that are fine as a secondary sense
# but not as the main image (people, diseases, waste, bones, money, pests, fire, prisons).
BLOCK_PRIMARY = ['person.n.01', 'social_group.n.01', 'disease.n.01', 'pathology.n.02', 'injury.n.01', 'death.n.01',
                 'corpse.n.01', 'excretion.n.01', 'body_waste.n.01', 'prison.n.01', 'currency.n.01', 'parasite.n.01',
                 'bone.n.01', 'skeleton.n.04', 'religious_person.n.01', 'clergyman.n.01', 'politician.n.01',
                 'criminal.n.01', 'medicine.n.02']
ARTICLES = {'the', 'a', 'an'}   # entries of 4+ words may open with an article (e.g. 'the hum of a sleeping volcano')
PICTURABLE = {'noun.animal', 'noun.plant', 'noun.food', 'noun.artifact', 'noun.object'}
# Word-level blocklist for terms the synset filter misses (charged, ambiguous, slang, or unpleasant senses).
BLOCK_WORDS = set('''
gun shot bullet bomb blade knife sword spear arrow axe dagger cannon rifle pistol missile grenade tank harpoon
war battle army navy soldier fight kill dead death blood skull bone grave tomb coffin casket devil demon hell
heaven angel god church temple mosque cross altar saint priest pope bible prayer holy sin witch spell idol sacred cathedral monastery chapel shrine genie venus zodiac astrology horoscope
sex nude naked strip kiss lover pot weed crack coke smack dope pill joint needle beer wine whisky vodka gin rum
liquor cigar cigarette flag party vote king queen prince throne empire nation state capital
bitch cock pussy ass butt bust breast nipple rump balls nuts screw hooker pimp tramp stripper
virus germ plague cancer wound scar burn poison venom acid trap jail cell slave whip noose gallows
rat roach maggot leech lice tick slug wasp hornet vampire zombie mourning funeral
bank cash money dollar fuel coal master negro chief tribe colony indian gypsy queer pansy faggot dyke
casino lottery poker bet gamble cocktail pub bar saloon tavern brewery winery champagne hangover
'''.split())
# Manual review exclusions (entries judged abstract, unclear, technical, or not vivid enough on review).
MANUAL_EXCLUDE = set()

def load_manual():
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'concepts_manual_exclude.txt')
    if os.path.exists(p):
        for l in open(p, encoding='utf-8'):
            l = l.split('#')[0].strip().lower()
            if l: MANUAL_EXCLUDE.add(l)

def lev(a, b):
    if len(a) < len(b): a, b = b, a
    prev = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        cur = [i]
        for j, y in enumerate(b, 1): cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (x != y)))
        prev = cur
    return prev[-1]

def main():
    ap = argparse.ArgumentParser()
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument('--candidates', default=os.path.join(here, 'concept_candidates.txt'))
    ap.add_argument('--out', default=os.path.join(here, 'cccc_concepts_1024.txt'))
    ap.add_argument('--report', default=os.path.join(here, 'concepts_build_report.json'))
    args = ap.parse_args()
    load_manual()
    from nltk.corpus import wordnet as wn, names as nm
    from wordfreq import zipf_frequency
    import cmudict
    from sentence_transformers import SentenceTransformer
    cmu = cmudict.dict()
    first_names = {n.lower() for n in nm.words()}
    block = [wn.synset(s) for s in BLOCK_SYNSETS]
    block_primary = [wn.synset(s) for s in BLOCK_PRIMARY]
    block_any = [wn.synset(s) for s in BLOCK_ANY]
    def concrete_primary(w):
        ss = wn.synsets(w, 'n')
        return bool(ss) and ss[0].lexname() in CONCRETE
    def under(s, targets):
        hyp = set(s.closure(lambda x: x.hypernyms() + x.instance_hypernyms())) | {s}
        return any(b in hyp for b in targets)
    stats = {}
    debug = {'cur': None, 'log': []}   # optional per-candidate rejection log (env CCCC_BUILD_DEBUG=path); does not affect output
    def drop(reason):
        stats[reason] = stats.get(reason, 0) + 1
        if debug['cur']: debug['log'].append((debug['cur'], reason))

    # homophones: two different spellings with an identical CMU pronunciation, both common
    pron_to_words = {}
    for w, prons in cmu.items():
        if w.isalpha() and zipf_frequency(w, 'en') >= 3.5:
            for p in prons: pron_to_words.setdefault(tuple(re.sub(r'\d', '', x) for x in p), set()).add(w)
    def noun_primary(w):
        nc = sum(l.count() for s in wn.synsets(w, 'n') for l in s.lemmas() if l.name() == w)
        oc = sum(l.count() for p in 'vars' for s in wn.synsets(w, p) for l in s.lemmas() if l.name() == w)
        return bool(wn.synsets(w, 'n')) and nc >= oc
    # a word is dropped if another spelling with the same pronunciation is a common word used mainly as a noun
    homophone = set()
    for ws in pron_to_words.values():
        for w in ws:
            if any(o != w and len(o) >= 3 and wn.synsets(o, 'n') and zipf_frequency(o, 'en') >= 3.5 and noun_primary(o)
                   and not set(wn.synsets(o, 'n')) & set(wn.synsets(w, 'n')) for o in ws): homophone.add(w)   # shared synset = spelling variant

    def pron(w):
        # CMU pronunciation; a closed compound missing from CMU (e.g. 'sandbar') is split into two CMU words
        if cmu.get(w): return cmu[w][0]
        for i in range(3, len(w) - 2):
            if cmu.get(w[:i]) and cmu.get(w[i:]): return cmu[w[:i]][0] + cmu[w[i:]][0]
        return None
    def phones(w):
        p = pron(w)
        return [re.sub(r'\d', '', x) for x in p] if p else None
    def sylls(w):
        p = pron(w)
        return sum(1 for x in p if x[-1].isdigit()) if p else None
    cmu_plural_ok = {'binoculars', 'scissors', 'chopsticks', 'dominoes', 'earmuffs', 'eyeglasses', 'confetti'}
    blocked_cache = {}
    def blocked_synset(s):
        if s not in blocked_cache:
            hyp = set(s.closure(lambda x: x.hypernyms() + x.instance_hypernyms())) | {s}
            blocked_cache[s] = any(b in hyp for b in block)
        return blocked_cache[s]
    def word_blocked(w, single=True):
        ss = wn.synsets(w, 'n')
        # people / groups / etc. as the primary sense only count when the word has no picturable sense at all
        prim_bad = single and bool(ss) and under(ss[0], block_primary) and not any(x.lexname() in PICTURABLE for x in ss)
        return w in BLOCK_WORDS or any(under(s, block_any) for s in ss) or prim_bad or (bool(ss) and blocked_synset(ss[0]))
    def is_name(w):
        # proper noun / brand / place: a capitalized WordNet lemma with this spelling that is used at least as often
        # (SemCor tag counts) as the lowercase noun senses, or a word with no tagged lowercase use at all
        cap = sum(l.count() for s in wn.synsets(w) for l in s.lemmas() if l.name() != l.name().lower() and l.name().lower() == w)
        low = sum(l.count() for s in wn.synsets(w, 'n') for l in s.lemmas() if l.name() == w)
        has_cap = any(l.name() != l.name().lower() and l.name().lower() == w for s in wn.synsets(w) for l in s.lemmas())
        return has_cap and (cap > low or not any(l.name() == w for s in wn.synsets(w, 'n') for l in s.lemmas()))

    # ---- candidates: data/concept_candidates.txt (hand-written for this repository; see data/README.md)
    cands, tier_of, tier = {}, {}, 1
    for l in open(args.candidates, encoding='utf-8'):
        if l.startswith('#@tier'): tier = int(l.split()[1]); continue   # '#@tier 2': following lines rank after tier 1
        l = l.split('#')[0].strip().lower()
        if l and l not in cands: cands[l] = l.split(); tier_of[l] = tier
    # 'needle' (knitting needle) is blocked as a drug term; 'spider web' as a pest; kept blocked deliberately
    stats['candidates (data/concept_candidates.txt)'] = len(cands)

    def transparent_compound(w):
        # a closed compound of two common words (each Zipf >= 3.5) is easy to say and picture even if rare in text
        return any(zipf_frequency(w[:i], 'en') >= 3.5 and zipf_frequency(w[i:], 'en') >= 3.5 and len(w[:i]) >= 3 and len(w[i:]) >= 3
                   for i in range(3, len(w) - 2))
    pool = []
    for phrase, toks in cands.items():
        debug['cur'] = phrase
        content = [t for t in toks if t not in STOP]
        if (not content or len(toks) not in MIX or any(not t.isalpha() for t in toks) or (len(toks) > 1 and toks[-1] in STOP)
                or (len(toks) > 1 and toks[0] in STOP and not (len(toks) >= 4 and toks[0] in ARTICLES))):
            drop('shape (word count outside MIX, non-letters, or starts/ends with a stopword)'); continue
        if any(not (MIN_LEN <= len(t) <= MAX_LEN) for t in content): drop(f'word length outside {MIN_LEN}-{MAX_LEN} letters'); continue
        z = [zipf_frequency(t, 'en') for t in toks]
        if len(toks) == 1 and z[0] < ZIPF_SINGLE and transparent_compound(toks[0]): z = [ZIPF_SINGLE]   # e.g. pinecone, raindrop
        if (len(toks) == 1 and z[0] < ZIPF_SINGLE) or (len(toks) > 1 and min(z) < ZIPF_PART): drop('word not common enough (wordfreq Zipf)'); continue
        if any(phones(t) is None for t in toks): drop('not in CMU pronouncing dictionary'); continue
        if sum(sylls(t) for t in toks) > MAX_SYLL[len(toks)]: drop('too many syllables for its word count'); continue
        if any(is_name(t) for t in content) or (len(toks) == 1 and toks[0] in first_names and not concrete_primary(toks[0])): drop('name, place, or brand'); continue
        if (content[0] in homophone and len(toks) == 1): drop('homophone (single word that sounds like a different common noun)'); continue
        if any(word_blocked(t, len(toks) == 1) for t in content) or any(blocked_synset(s) for s in wn.synsets('_'.join(toks), 'n')[:1]):
            drop('topic filter (religious, political, violent, sexual, drug, disease, people, etc.)'); continue
        if phrase in MANUAL_EXCLUDE: drop('manual review exclusion'); continue
        # one-word entries that are only a plural / inflected form are dropped
        if len(toks) == 1 and wn.morphy(phrase, 'n') not in (None, phrase) and phrase not in cmu_plural_ok: drop('plural or inflected form'); continue
        # rank within each word-count bucket: by the rarest word (common words first)
        score = min(z)
        pool.append((phrase, content, score))
    stats['after per-entry filters'] = len(pool)

    # ---- embeddings
    model = SentenceTransformer(MODEL, revision=MODEL_REVISION, device='cpu')
    phrases = [p for p, _, _ in pool]
    E = model.encode(phrases, batch_size=256, normalize_embeddings=True, show_progress_bar=False)
    words = sorted({t for _, c, _ in pool for t in c})
    W = dict(zip(words, model.encode(words, batch_size=256, normalize_embeddings=True, show_progress_bar=False)))
    idx = {p: i for i, p in enumerate(phrases)}

    # Within a bucket, hand-written phrases (tier 1) go before pattern phrases built from word groups (tier 2);
    # then candidates whose content words occur in few other candidates go first (a greedy
    # independent-set order that keeps scarce vocabulary available), then common words first, then alphabetical.
    def _stem(t): return wn.morphy(t, 'n') or t
    stem_freq = {}
    for _, c, _ in pool:
        for t in set(map(_stem, c)): stem_freq[t] = stem_freq.get(t, 0) + 1
    def conflict(c): return sum(stem_freq[_stem(t)] - 1 for t in c)
    buckets = {n: sorted([x for x in pool if len(x[0].split()) == n], key=lambda x: (tier_of[x[0]], conflict(x[1]), -x[2], x[0])) for n in MIX}
    stats['candidates per word count after filters'] = {n: len(b) for n, b in buckets.items()}

    acc, acc_E, acc_words, acc_W, acc_ph, acc_rel, acc_parts, acc_start = [], [], set(), [], [], set(), set(), set()
    # Leading word = first content word of an entry. No two entries share a leading word (or its stem / compound
    # part), so every entry is identified by its first words; other content words may repeat in non-leading positions.
    lead_words, lead_parts, all_parts, first_two = set(), set(), set(), set()
    def stem(t): return wn.morphy(t, 'n') or wn.morphy(t, 'v') or t
    COMMON = {w for w in cmu if w.isalpha() and len(w) >= 3 and zipf_frequency(w, 'en') >= 3.5}
    def parts(w):
        # a word plus the parts of a transparent closed compound (e.g. hummingbird -> humming, bird)
        out = {w}
        for i in range(4, len(w) - 3):   # both parts at least 4 letters, so 'carpet' is not read as car + pet
            l, r = w[:i], w[i:]
            if l in cmu and r in cmu and (l in COMMON or r in COMMON): out |= {l, r}
        return out
    SUFFIXES = {'s', 'es', 'ed', 'd', 'ing', 'er', 'ers', 'est', 'y', 'ly', 'en', 'ish', 'ness', 'ful', 'less', 'like', 'let', 'lets'}
    def embedded(a, b):
        # one word contains the other as a component: an inflected or derived form (glow/glowing, frost/frosty),
        # or a compound whose other part is a common 3+ letter word (rain/rainbow, cat/catwalk, goose/mongoose).
        # Plain letter overlaps such as rain/train or ring/spring are left to the phoneme-distance check.
        lo, hi = sorted((a, b), key=len)
        if lo == hi or not (hi.startswith(lo) or hi.endswith(lo)): return lo == hi
        rest = hi[len(lo):] if hi.startswith(lo) else hi[:-len(lo)]
        if hi.startswith(lo) and (rest in SUFFIXES or (rest[1:] in SUFFIXES and rest[0] == lo[-1])): return True   # runner, stopped
        return len(lo) >= 3 and len(rest) >= 3 and rest in COMMON
    def word_clash(s, ref_parts, ref_words):
        return (bool(parts(s) & ref_parts) or any(embedded(a, s) for a in ref_parts)
                or any(min(len(a), len(s)) >= 6 and lev(a, s) <= 1 for a in ref_words))
    def try_add(phrase, content):
        debug['cur'] = phrase
        st = [stem(t) for t in content]
        toks = phrase.split()
        if tuple(toks[:2]) in first_two: drop('first two words already open another entry'); return False
        if word_clash(st[0], lead_parts, lead_words) or word_clash(content[0], lead_parts, lead_words):
            drop('leading word (or its stem / compound part) already leads an accepted entry'); return False
        start = tuple(phones(content[0])[:START_PHONES])   # first content word (an entry may open with 'the'/'a')
        if any(a[:len(start)] == start[:len(a)] for a in acc_start): drop(f'opening word shares its first {START_PHONES} phonemes with an accepted entry'); return False
        ph = [x for t in phrase.split() for x in phones(t)]
        for q in acc_ph:
            d = lev(ph, q)
            if d < PHON_DIST_MIN or (d < PHON_DIST_MIN + 1 and len(ph) >= 8 and len(q) >= 8): drop('sounds like an accepted entry (phoneme edit distance)'); return False
        if content[0] in acc_rel: drop('leading word is a WordNet synonym / direct hypernym of an accepted leading word'); return False
        e = E[idx[phrase]]
        if acc_E and float(np.max(np.stack(acc_E) @ e)) >= SIM_MAX: drop(f'entry embedding similarity >= {SIM_MAX} (near-synonym / paraphrase)'); return False
        if acc_W:
            M = np.stack(acc_W)
            if float(np.max(M @ W[content[0]])) >= TOKEN_SIM_MAX: drop(f'leading-word embedding similarity >= {TOKEN_SIM_MAX} (near-synonym leading word)'); return False
        acc.append(phrase); acc_E.append(e); acc_ph.append(ph); acc_start.add(start); first_two.add(tuple(toks[:2]))
        lead_words.add(st[0]); lead_parts.update(parts(st[0]) | parts(content[0])); acc_W.append(W[content[0]])
        for s, t in zip(st, content): acc_words.add(s); all_parts.update(parts(s) | parts(t))
        for s, t in list(zip(st, content))[:1]:
            # words that would be paraphrases of this one: lemmas of its first two noun senses, and of their
            # direct hypernyms and hyponyms (e.g. rain -> shower, drizzle); broad categories (> 12 hyponyms) are skipped
            for syn in wn.synsets(t, 'n')[:2]:
                near = [syn] + [h for h in syn.hypernyms() if len(h.hyponyms()) <= 12] + (syn.hyponyms() if len(syn.hyponyms()) <= 12 else [])
                for x in near:
                    for l in x.lemmas():
                        if l.name().isalpha() and l.name().lower() != t: acc_rel.add(l.name().lower())
        return True

    # Selection order: deterministic. Buckets are filled longest first (long entries use the most content words,
    # so they get first pick of the vocabulary); within a bucket, candidates are tried in ranked order.
    queues = {n: iter(b) for n, b in buckets.items()}
    got = {n: 0 for n in MIX}
    open_b = {n for n in MIX if MIX[n] > 0}
    while open_b:
        n = max(open_b)
        for phrase, content, _ in queues[n]:
            if try_add(phrase, content): got[n] += 1; break
        else:
            open_b.discard(n); continue
        if got[n] >= MIX[n]: open_b.discard(n)
    # Spillover: buckets that ran out leave a shortfall; fill it from buckets that still have candidates, never
    # exceeding MIX share + MIX_TOLERANCE (longest first, as above). Never used when every bucket reaches its count.
    cap = {n: math.floor((MIX[n] / TARGET + MIX_TOLERANCE) * TARGET) for n in MIX}
    exhausted_b = {n for n in MIX if got[n] < MIX[n]}
    open_b = {n for n in MIX if n not in exhausted_b and got[n] < cap[n]}
    while len(acc) < TARGET and open_b:
        n = max(open_b)
        for phrase, content, _ in queues[n]:
            if try_add(phrase, content): got[n] += 1; break
        else:
            open_b.discard(n); continue
        if got[n] >= cap[n]: open_b.discard(n)
    stats['entries per word count'] = dict(got)
    if os.environ.get('CCCC_BUILD_DEBUG'):
        with open(os.environ['CCCC_BUILD_DEBUG'], 'w') as f:
            json.dump({'accepted': acc, 'rejected': debug['log']}, f)
    if len(acc) < TARGET:
        print(json.dumps(stats, indent=1), got, file=sys.stderr); sys.exit(f'only {len(acc)} entries passed; short buckets: ' + str({n: MIX[n] - got[n] for n in MIX if got[n] < MIX[n]}))
    acc = sorted(acc)
    with open(args.out, 'w', encoding='utf-8') as f: f.write('\n'.join(acc) + '\n')

    # ---- report: closest pairs
    Ea = model.encode(acc, normalize_embeddings=True, show_progress_bar=False)
    S = Ea @ Ea.T; np.fill_diagonal(S, -1)
    nn = S.max(axis=1)
    iu = np.triu_indices(len(acc), 1)
    order = np.argsort(-S[iu])[:15]
    nw = [len(a.split()) for a in acc]
    sy = [sum(sylls(t) for t in a.split()) for a in acc]
    rep = {'entries': len(acc), 'entries_per_word_count': {n: nw.count(n) for n in MIX}, 'mix_target': MIX,
           'mean_words_per_five_entry_check': round(5 * sum(nw) / len(acc), 2),
           'mean_syllables_per_five_entry_check': round(5 * sum(sy) / len(acc), 2), 'bits_per_entry': math.log2(len(acc)),
           'bits_five_entries': 5 * math.log2(len(acc)),
           'thresholds': {'SIM_MAX': SIM_MAX, 'TOKEN_SIM_MAX': TOKEN_SIM_MAX, 'ZIPF_SINGLE': ZIPF_SINGLE, 'ZIPF_PART': ZIPF_PART,
                          'MAX_SYLL': MAX_SYLL, 'PHON_DIST_MIN': PHON_DIST_MIN, 'START_PHONES': START_PHONES, 'word_letters': [MIN_LEN, MAX_LEN]},
           'model': MODEL, 'model_revision': MODEL_REVISION,
           'closest_pair_similarity': {'max': float(nn.max()), 'mean_nearest_neighbour': float(nn.mean()),
                                       'median_nearest_neighbour': float(np.median(nn)), 'p95_nearest_neighbour': float(np.percentile(nn, 95)),
                                       'top_pairs': [[acc[iu[0][k]], acc[iu[1][k]], round(float(S[iu][k]), 4)] for k in order]},
           'filter_removals': stats, 'manual_exclusions': len(MANUAL_EXCLUDE),
           'sha256': hashlib.sha256(open(args.out, 'rb').read()).hexdigest()}
    json.dump(rep, open(args.report, 'w'), indent=1)
    print(json.dumps({k: v for k, v in rep.items() if k != 'filter_removals'}, indent=1))

if __name__ == '__main__': main()
