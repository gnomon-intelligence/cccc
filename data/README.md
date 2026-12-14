# Data files

## cccc_concepts_1024.txt: curated 1,024-concept public list (default SAS list)

The default list for the spoken check: exactly 1,024 concepts, one per line, sorted. Entries are intriguing, public-safe
concepts of one to four words: natural phenomena, science and math ideas, inventions, crafts, materials, mythic motifs,
and sky and earth events (for example "orrery", "pillow lava", "camera lucida"). The target length mix is
289 / 371 / 228 / 136 entries of 1 / 2 / 3 / 4 words;
the built list has 309 one-word, 355 two-word, 209 three-word and 151 four-word entries, each bucket
within the ±2-point tolerance of its target. A five-concept check carries 5 × log2(1024) = 50 bits, so a relay attacker
who gets one attempt is caught with probability 1 − 2^−50 (about 1 in 1.1 quadrillion slips through).

Longer entries make the spoken check longer: a five-concept check averages 10.99 words and
19.63 syllables with this list, against 5.9 words and 11.9 syllables for the previous
one- and two-word list (SHA-256 f4208c73…). The bits are the same.

License: Apache License 2.0, like the rest of this repository.

The paper's evaluation used a different, private 555-entry list (5 × log2(555) ≈ 45.58 bits). That list is not published,
and this list is not derived from it. Spoken-check strings from a rerun therefore differ from the paper.

### How it was built

`python data/build_concepts.py` rebuilds the list and `concepts_build_report.json` from the files in this folder:

- `concept_candidates.txt`: 1,423 candidate concepts of 1–4 words written for this
  repository (AI-assisted, then reviewed by hand).
- `concepts_manual_exclude.txt`: 631 entries removed on manual review (mundane, filler animals,
  templated or awkward phrasing, or charged overtones).

The target mix is the `MIX` constant at the top of the script (one line; a commented 1–6 word and a 1–3 word alternative
sit beside it). If a bucket runs out of candidates, the shortfall goes to other buckets, each kept within ±2 percentage
points of its share (`MIX_TOLERANCE`).

Per-entry filters (an entry failing any one is dropped):

1. Shape: 1–4 words, letters only, each content word 3–15 letters; entries of 4 words may open with "the", "a" or "an";
   no entry ends with a function word. Syllable cap by length (CMU Pronouncing Dictionary; a closed compound missing from
   it is split into two dictionary words): 5 / 6 / 7 / 9 syllables for 1 / 2 / 3 / 4 words.
2. Known words: wordfreq Zipf frequency ≥ 1.8 for each word (a closed compound of two words with Zipf ≥ 3.5 also passes).
3. No names, places or brands (NLTK names corpus and capitalized WordNet senses, as before).
4. Topic filter: no word whose main WordNet sense falls under weapons, explosives, drugs, alcohol, tobacco, religion,
   deities, politics, the military, war, violence, crime, sex, poison, execution or punishment; no word with any sexual
   sense; one-word entries whose only meanings are people, groups, diseases, injury, death, waste, prisons, money or
   parasites are dropped; plus a fixed blocklist of charged terms (in the script).
5. No homophones: no one-word entry pronounced like a different common noun.
6. No plural or inflected one-word entries.

Set filters, applied while entries are accepted one by one (buckets filled longest first; within a bucket, candidates
whose words are rarest in the pool go first, then by word frequency):

7. Unique openings: the leading word (first content word) of an entry is never the leading word, stem, compound part or
   one-letter variant of another entry's leading word, and no two entries share their first two words. Every entry is
   therefore identified by how it starts. Other content words may repeat in non-leading positions.
8. No near-start sounds: the leading words of two entries never share their first 4 phonemes, and a short leading word is
   never a sound-prefix of another (the puma/pumice case).
9. No near-synonym leading words (WordNet): a leading word is never a synonym, direct hypernym or hyponym of another
   entry's leading word; very broad categories (more than 12 hyponyms) are skipped.
10. No near-synonyms (embeddings): cosine similarity between whole entries < 0.62, and between leading words < 0.7, using
    sentence-transformers/all-MiniLM-L6-v2 at revision `1110a243fdf4706b3f48f1d95db1a4f5529b4d41`.
11. No sound-alikes: whole entries differ by at least 2 phoneme edits (at least 3 if both are 8 or more phonemes long).

Embeddings alone are a weak synonym test for short phrases. In calibration with this model, couch/sofa scored 0.86,
forest/woods 0.82, carpet/rug 0.75, cup/mug 0.71, but boat/ship 0.60, river/stream 0.52, violin/fiddle 0.48 and
"spring rain"/"April shower" 0.49. That is why rule 9 (WordNet) and the manual review sit alongside rule 10.

### Results

| Filter | Candidates removed |
|---|---|
| candidates (data/concept_candidates.txt) | 1423 |
| shape (word count outside MIX, non-letters, or starts/ends with a stopword) | 7 |
| manual review exclusion | 60 |
| word not common enough (wordfreq Zipf) | 12 |
| name, place, or brand | 9 |
| topic filter (religious, political, violent, sexual, drug, disease, people, etc.) | 19 |
| not in CMU pronouncing dictionary | 17 |
| too many syllables for its word count | 4 |
| plural or inflected form | 1 |
| after per-entry filters | 1294 |
| leading word is a WordNet synonym / direct hypernym of an accepted leading word | 69 |
| leading word (or its stem / compound part) already leads an accepted entry | 143 |
| opening word shares its first 4 phonemes with an accepted entry | 27 |
| leading-word embedding similarity >= 0.7 (near-synonym leading word) | 15 |
| entry embedding similarity >= 0.62 (near-synonym / paraphrase) | 16 |

Closest-pair similarity in the final list (each entry's nearest neighbour, same model): maximum 0.620, mean
0.482, median 0.475, 95th percentile 0.592.
Closest pairs:

| Entry | Entry | Cosine |
|---|---|---|
| pitter patter rain | thimble full of rain | 0.620 |
| dancing with the dunes | dune grass | 0.619 |
| a crab that decorates | fiddler crab | 0.618 |
| pins and needles | rutile needles | 0.618 |
| flame tube | sodium flame | 0.617 |
| sunbeam | sundial | 0.616 |
| a bundle of joy | the pursuit of happiness | 0.614 |
| hot ice sculpture | kinetic sculpture | 0.612 |
| bowline knot | reef knot | 0.612 |
| bears catching salmon | salmon against the current | 0.611 |

SHA-256 of `cccc_concepts_1024.txt`: `2929e0db0ffe70d01853e04056a4e8f6bc75bdd07aecd91b894e6bb3d8d89621`.

### Reproducing

Python 3.13 with the pinned packages in `data/requirements-build.txt`, plus the NLTK `wordnet` and `names` corpora
(`python -m nltk.downloader wordnet names`). The model is fetched from the Hugging Face Hub at the pinned revision. Two runs
give byte-identical output. The list has not yet had human listening or confusability tests.

## Graph nodes
The optional per-pair graph uses 935 opaque node IDs that the code generates deterministically (`graph_node_ids()` in
`ccc_ake*.py`). Only the node count matters for security; the paper's runs used 935 nodes. No concept labels are included.
