"""Embedded SQLite WAL crawl store and O(N) MinHash+LSH near-duplicate detector.

Replaces unbounded in-memory crawl lists and monolithic JSON files with a
thread-safe SQLite store (WAL mode) and provides an O(N) MinHash + LSH banding
replacement for the O(N^2) near-duplicate content comparison in app.py.
"""

import hashlib
import json
import os
import re
import sqlite3
import threading
import time
import zlib
from collections import defaultdict

DEFAULT_DB_PATH = os.path.expanduser('~/.site-crawler-crawls/crawls.db')

_ND_TOKEN_RE = re.compile(r'[a-z0-9]{2,}')
_ND_STOP = frozenset({
    'the', 'and', 'for', 'that', 'this', 'with', 'you', 'your', 'are', 'from',
    'have', 'has', 'was', 'were', 'been', 'will', 'can', 'not', 'but', 'all',
    'our', 'out', 'more', 'about', 'into', 'than', 'then', 'them', 'they',
    'their', 'what', 'when', 'where', 'which', 'who', 'how', 'why', 'its',
    'also', 'just', 'like', 'some', 'such', 'only', 'other', 'very', 'could',
    'would', 'should', 'there', 'here', 'these', 'those', 'any', 'each',
})

# 61-bit Mersenne prime for fast pure-Python MinHash universal hashing
_MERSENNE_61 = (1 << 61) - 1


def _compute_simhash(text):
    """Compute a 64-bit SimHash of normalized text tokens (0 for empty text)."""
    if not text:
        return 0
    tokens = _ND_TOKEN_RE.findall(text.lower())
    if not tokens:
        return 0
    v = [0] * 64
    for tok in tokens:
        h = int.from_bytes(hashlib.blake2b(tok.encode('utf-8'), digest_size=8).digest(), 'little')
        for i in range(64):
            if (h >> i) & 1:
                v[i] += 1
            else:
                v[i] -= 1
    out = 0
    for i in range(64):
        if v[i] > 0:
            out |= (1 << i)
    # Store as signed 64-bit integer for SQLite INTEGER compatibility
    if out >= (1 << 63):
        out -= (1 << 64)
    return out


class CrawlStore:
    """Thread-safe SQLite WAL store for crawl metadata, pages, bodies, and inlinks."""

    def __init__(self, db_path=None):
        self.db_path = os.path.expanduser(db_path) if db_path else DEFAULT_DB_PATH
        parent = os.path.dirname(self.db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._local = threading.local()
        self._write_lock = threading.Lock()
        self._seq_cache = {}
        self._init_schema()

    def _conn(self):
        conn = getattr(self._local, 'conn', None)
        if conn is None:
            conn = sqlite3.connect(self.db_path, timeout=30.0, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute('PRAGMA journal_mode=WAL')
            conn.execute('PRAGMA synchronous=NORMAL')
            conn.execute('PRAGMA busy_timeout=5000')
            conn.execute('PRAGMA foreign_keys=ON')
            self._local.conn = conn
        return conn

    def close(self):
        """Close the current thread's SQLite connection if open."""
        conn = getattr(self._local, 'conn', None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
            self._local.conn = None

    def _init_schema(self):
        with self._write_lock:
            conn = self._conn()
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS crawls (
                    id TEXT PRIMARY KEY,
                    seed_url TEXT NOT NULL DEFAULT '',
                    name TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'running',
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    pages_count INTEGER NOT NULL DEFAULT 0,
                    saved_by TEXT NOT NULL DEFAULT '',
                    summary_json TEXT NOT NULL DEFAULT '{}',
                    reports_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS pages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    crawl_id TEXT NOT NULL,
                    seq INTEGER NOT NULL,
                    url TEXT NOT NULL,
                    data_json TEXT NOT NULL,
                    updated_at REAL NOT NULL,
                    UNIQUE (crawl_id, url),
                    FOREIGN KEY (crawl_id) REFERENCES crawls(id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_pages_crawl_seq ON pages (crawl_id, seq);

                CREATE TABLE IF NOT EXISTS page_bodies (
                    crawl_id TEXT NOT NULL,
                    url TEXT NOT NULL,
                    body_text_zlib BLOB,
                    simhash INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (crawl_id, url),
                    FOREIGN KEY (crawl_id) REFERENCES crawls(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS inlinks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    crawl_id TEXT NOT NULL,
                    target_url TEXT NOT NULL,
                    source_url TEXT NOT NULL,
                    anchor TEXT NOT NULL DEFAULT '',
                    rel TEXT NOT NULL DEFAULT '',
                    UNIQUE (crawl_id, target_url, source_url, anchor, rel),
                    FOREIGN KEY (crawl_id) REFERENCES crawls(id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_inlinks_crawl_target ON inlinks (crawl_id, target_url);
                """
            )
            conn.commit()

    def _next_seq_locked(self, conn, crawl_id):
        cur_seq = self._seq_cache.get(crawl_id)
        if cur_seq is None:
            row = conn.execute(
                'SELECT COALESCE(MAX(seq), 0) AS m FROM pages WHERE crawl_id = ?',
                (crawl_id,),
            ).fetchone()
            cur_seq = int(row['m']) if row else 0
        cur_seq += 1
        self._seq_cache[crawl_id] = cur_seq
        return cur_seq

    def create_crawl(self, crawl_id, seed_url='', name='', status='running', saved_by=''):
        """Create or initialize a crawl record."""
        now = time.time()
        with self._write_lock:
            conn = self._conn()
            conn.execute(
                """
                INSERT INTO crawls (id, seed_url, name, status, created_at, updated_at, saved_by)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    seed_url = COALESCE(NULLIF(excluded.seed_url, ''), crawls.seed_url),
                    name = COALESCE(NULLIF(excluded.name, ''), crawls.name),
                    status = excluded.status,
                    updated_at = excluded.updated_at
                """,
                (crawl_id, seed_url or '', name or '', status or 'running', now, now, saved_by or ''),
            )
            conn.commit()
        return crawl_id

    def append_page(self, crawl_id, page_data):
        """Persist a single crawled page row, storing compressed body_text separately.

        Returns the monotonic per-crawl ``seq`` assigned to this row.
        """
        if not isinstance(page_data, dict):
            raise ValueError('page_data must be a dict')
        url = page_data.get('url') or ''
        body_text = page_data.get('body_text')
        row_copy = dict(page_data)
        row_copy.pop('body_text', None)
        data_json = json.dumps(row_copy, ensure_ascii=False)
        now = time.time()

        body_blob = None
        simhash = 0
        if body_text:
            body_blob = sqlite3.Binary(zlib.compress(body_text.encode('utf-8', errors='replace'), level=6))
            simhash = _compute_simhash(body_text)

        with self._write_lock:
            conn = self._conn()
            # Ensure crawl row exists even if caller did not call create_crawl first
            conn.execute(
                """
                INSERT OR IGNORE INTO crawls (id, seed_url, name, status, created_at, updated_at)
                VALUES (?, ?, ?, 'running', ?, ?)
                """,
                (crawl_id, url, '', now, now),
            )
            seq = self._next_seq_locked(conn, crawl_id)
            existed = conn.execute(
                'SELECT 1 FROM pages WHERE crawl_id = ? AND url = ?',
                (crawl_id, url),
            ).fetchone()
            conn.execute(
                """
                INSERT INTO pages (crawl_id, seq, url, data_json, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(crawl_id, url) DO UPDATE SET
                    seq = excluded.seq,
                    data_json = excluded.data_json,
                    updated_at = excluded.updated_at
                """,
                (crawl_id, seq, url, data_json, now),
            )
            if body_blob is not None:
                conn.execute(
                    """
                    INSERT INTO page_bodies (crawl_id, url, body_text_zlib, simhash)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(crawl_id, url) DO UPDATE SET
                        body_text_zlib = excluded.body_text_zlib,
                        simhash = excluded.simhash
                    """,
                    (crawl_id, url, body_blob, simhash),
                )
            if existed:
                conn.execute(
                    'UPDATE crawls SET updated_at = ? WHERE id = ?',
                    (now, crawl_id),
                )
            else:
                conn.execute(
                    'UPDATE crawls SET pages_count = pages_count + 1, updated_at = ? WHERE id = ?',
                    (now, crawl_id),
                )
            conn.commit()
        return seq

    def append_inlinks(self, crawl_id, target_url_or_entries, entries=None):
        """Insert inlink records for a crawl.

        Accepts either:
          - ``append_inlinks(crawl_id, target_url, [{'source': ..., 'anchor': ..., 'placement': ...}])``
          - ``append_inlinks(crawl_id, [(target_url, source_url, anchor, rel), ...])``
        """
        rows_to_insert = []
        if entries is not None:
            target_url = target_url_or_entries
            for e in entries:
                if isinstance(e, dict):
                    rows_to_insert.append((
                        crawl_id,
                        target_url,
                        e.get('source') or '',
                        e.get('anchor') or '',
                        e.get('rel') or e.get('placement') or '',
                    ))
                elif isinstance(e, (list, tuple)):
                    rows_to_insert.append((
                        crawl_id,
                        target_url,
                        e[0] if len(e) > 0 else '',
                        e[1] if len(e) > 1 else '',
                        e[2] if len(e) > 2 else '',
                    ))
        else:
            for item in (target_url_or_entries or []):
                if isinstance(item, dict):
                    rows_to_insert.append((
                        crawl_id,
                        item.get('target_url') or item.get('target') or '',
                        item.get('source_url') or item.get('source') or '',
                        item.get('anchor') or '',
                        item.get('rel') or item.get('placement') or '',
                    ))
                elif isinstance(item, (list, tuple)) and len(item) >= 2:
                    rows_to_insert.append((
                        crawl_id,
                        item[0],
                        item[1],
                        item[2] if len(item) > 2 else '',
                        item[3] if len(item) > 3 else '',
                    ))
        if not rows_to_insert:
            return 0
        with self._write_lock:
            conn = self._conn()
            conn.executemany(
                """
                INSERT OR IGNORE INTO inlinks (crawl_id, target_url, source_url, anchor, rel)
                VALUES (?, ?, ?, ?, ?)
                """,
                rows_to_insert,
            )
            conn.commit()
        return len(rows_to_insert)

    def update_crawl_meta(self, crawl_id, name=None, status=None, summary=None, reports=None, seed_url=None, saved_by=None):
        """Update crawl metadata, status, summary, or reports."""
        sets = ['updated_at = ?']
        params = [time.time()]
        if name is not None:
            sets.append('name = ?')
            params.append(name)
        if status is not None:
            sets.append('status = ?')
            params.append(status)
        if seed_url is not None:
            sets.append('seed_url = ?')
            params.append(seed_url)
        if saved_by is not None:
            sets.append('saved_by = ?')
            params.append(saved_by)
        if summary is not None:
            sets.append('summary_json = ?')
            params.append(json.dumps(summary, ensure_ascii=False))
        if reports is not None:
            sets.append('reports_json = ?')
            params.append(json.dumps(reports, ensure_ascii=False))
        params.append(crawl_id)
        with self._write_lock:
            conn = self._conn()
            conn.execute(f"UPDATE crawls SET {', '.join(sets)} WHERE id = ?", params)
            conn.commit()

    def get_changes(self, crawl_id, since_seq=0, limit=500):
        """Return incremental page deltas after ``since_seq`` for UI/remote sync."""
        conn = self._conn()
        meta = conn.execute(
            'SELECT id, seed_url, name, status, pages_count, updated_at, summary_json, reports_json FROM crawls WHERE id = ?',
            (crawl_id,),
        ).fetchone()
        if meta is None:
            return None
        rows = conn.execute(
            """
            SELECT seq, url, data_json
            FROM pages
            WHERE crawl_id = ? AND seq > ?
            ORDER BY seq ASC
            LIMIT ?
            """,
            (crawl_id, int(since_seq or 0), int(limit) + 1),
        ).fetchall()
        has_more = len(rows) > int(limit)
        if has_more:
            rows = rows[:int(limit)]
        out_rows = []
        cursor = int(since_seq or 0)
        for r in rows:
            d = json.loads(r['data_json'])
            d['_seq'] = r['seq']
            out_rows.append(d)
            if r['seq'] > cursor:
                cursor = r['seq']
        return {
            'crawl_id': crawl_id,
            'status': meta['status'],
            'pages_count': meta['pages_count'],
            'cursor': cursor,
            'has_more': has_more,
            'rows': out_rows,
            'summary': json.loads(meta['summary_json'] or '{}'),
            'reports': json.loads(meta['reports_json'] or '{}'),
        }

    def get_pages(self, crawl_id, include_body=False, limit=None, offset=0):
        """Return crawled page dicts for ``crawl_id`` ordered by ``seq``."""
        conn = self._conn()
        sql = 'SELECT p.seq, p.url, p.data_json'
        if include_body:
            sql += ', b.body_text_zlib FROM pages p LEFT JOIN page_bodies b ON p.crawl_id = b.crawl_id AND p.url = b.url'
        else:
            sql += ' FROM pages p'
        sql += ' WHERE p.crawl_id = ? ORDER BY p.seq ASC'
        params = [crawl_id]
        if limit is not None:
            sql += ' LIMIT ? OFFSET ?'
            params.extend([int(limit), int(offset or 0)])
        rows = conn.execute(sql, params).fetchall()
        out = []
        for r in rows:
            d = json.loads(r['data_json'])
            if include_body and r['body_text_zlib']:
                try:
                    d['body_text'] = zlib.decompress(r['body_text_zlib']).decode('utf-8', errors='replace')
                except Exception:
                    d['body_text'] = ''
            out.append(d)
        return out

    def get_inlinks(self, crawl_id):
        """Return ``{target_url: [{'source', 'anchor', 'placement'}, ...]}``."""
        conn = self._conn()
        rows = conn.execute(
            'SELECT target_url, source_url, anchor, rel FROM inlinks WHERE crawl_id = ? ORDER BY id ASC',
            (crawl_id,),
        ).fetchall()
        out = defaultdict(list)
        for r in rows:
            out[r['target_url']].append({
                'source': r['source_url'],
                'anchor': r['anchor'],
                'placement': r['rel'],
            })
        return dict(out)

    def get_bodies(self, crawl_id):
        """Return decompressed body_text and simhash for all pages in ``crawl_id``."""
        conn = self._conn()
        rows = conn.execute(
            'SELECT url, body_text_zlib, simhash FROM page_bodies WHERE crawl_id = ?',
            (crawl_id,),
        ).fetchall()
        out = []
        for r in rows:
            text = ''
            if r['body_text_zlib']:
                try:
                    text = zlib.decompress(r['body_text_zlib']).decode('utf-8', errors='replace')
                except Exception:
                    text = ''
            out.append({'url': r['url'], 'body_text': text, 'simhash': r['simhash']})
        return out

    def list_crawls(self, extra_dirs=None, max_age_days=30):
        """List crawls from SQLite plus optional read-only external JSON directories."""
        cutoff = time.time() - max_age_days * 86400 if max_age_days else 0
        conn = self._conn()
        rows = conn.execute(
            """
            SELECT id, seed_url, name, status, created_at, updated_at, pages_count, saved_by
            FROM crawls
            WHERE updated_at >= ?
            ORDER BY updated_at DESC
            """,
            (cutoff,),
        ).fetchall()
        out = []
        for r in rows:
            out.append({
                'file': r['id'],
                'id': r['id'],
                'name': r['name'] or r['id'],
                'saved_at': int(r['updated_at']),
                'created_at': int(r['created_at']),
                'pages': r['pages_count'],
                'seed': r['seed_url'],
                'status': r['status'],
                'saved_by': r['saved_by'] or 'local',
                'source': 'sqlite',
            })

        seen_files = set()
        for folder in (extra_dirs or []):
            if not folder or not os.path.isdir(folder):
                continue
            for fn in sorted(os.listdir(folder), reverse=True):
                if not fn.endswith('.json') or fn in seen_files:
                    continue
                seen_files.add(fn)
                fp = os.path.join(folder, fn)
                try:
                    with open(fp, 'r', encoding='utf-8') as f:
                        d = json.load(f)
                    saved_at = d.get('saved_at') or 0
                    if cutoff and saved_at < cutoff:
                        continue
                    out.append({
                        'file': fn,
                        'id': fn,
                        'name': d.get('name', fn),
                        'saved_at': saved_at,
                        'pages': d.get('pages', 0),
                        'seed': d.get('seed', ''),
                        'status': 'saved',
                        'saved_by': d.get('user_ip') or d.get('saved_by') or 'unknown',
                        'source': 'external',
                    })
                except Exception:
                    continue
        out.sort(key=lambda item: item.get('saved_at') or 0, reverse=True)
        return out

    def load_crawl(self, crawl_id, include_body=False, extra_dirs=None):
        """Load a full crawl payload from SQLite (or read-only ``extra_dirs``)."""
        conn = self._conn()
        meta = conn.execute(
            'SELECT id, seed_url, name, status, created_at, updated_at, pages_count, saved_by, summary_json, reports_json FROM crawls WHERE id = ?',
            (crawl_id,),
        ).fetchone()
        if meta is not None:
            return {
                'id': meta['id'],
                'name': meta['name'] or meta['id'],
                'seed': meta['seed_url'],
                'status': meta['status'],
                'saved_at': int(meta['updated_at']),
                'pages': meta['pages_count'],
                'results': self.get_pages(crawl_id, include_body=include_body),
                'inlinks': self.get_inlinks(crawl_id),
                'reports': json.loads(meta['reports_json'] or '{}'),
                'summary': json.loads(meta['summary_json'] or '{}'),
            }
        if extra_dirs and '/' not in crawl_id and '\\' not in crawl_id:
            for folder in extra_dirs:
                if not folder:
                    continue
                fp = os.path.join(folder, crawl_id)
                if os.path.isfile(fp):
                    with open(fp, 'r', encoding='utf-8') as f:
                        d = json.load(f)
                    return {
                        'id': crawl_id,
                        'name': d.get('name', ''),
                        'seed': d.get('seed', ''),
                        'status': 'saved',
                        'saved_at': d.get('saved_at'),
                        'pages': d.get('pages', len(d.get('results', []))),
                        'results': d.get('results', []),
                        'inlinks': d.get('inlinks', {}),
                        'reports': d.get('reports', {}),
                        'summary': d.get('summary', {}),
                    }
        return None

    def delete_crawl(self, crawl_id):
        """Delete a crawl and all associated pages, bodies, and inlinks."""
        with self._write_lock:
            conn = self._conn()
            cur = conn.execute('DELETE FROM crawls WHERE id = ?', (crawl_id,))
            conn.commit()
            self._seq_cache.pop(crawl_id, None)
            return cur.rowcount > 0


# ── O(N) MinHash + LSH Near-Duplicate Detector ───────────────────────────────

def _minhash_coeffs(num_perm):
    """Deterministic (a, b) universal hash coefficients over GF(_MERSENNE_61)."""
    coeffs = []
    # SplitMix64-style deterministic PRNG so results are reproducible
    state = 0x9E3779B97F4A7C15
    for _ in range(num_perm):
        state = (state + 0x9E3779B97F4A7C15) & ((1 << 64) - 1)
        z = state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & ((1 << 64) - 1)
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & ((1 << 64) - 1)
        a = ((z ^ (z >> 31)) % (_MERSENNE_61 - 1)) + 1
        state = (state + 0x9E3779B97F4A7C15) & ((1 << 64) - 1)
        b = state % _MERSENNE_61
        coeffs.append((a, b))
    return coeffs


def find_near_duplicates_lsh(pages_with_text, threshold=0.8, num_perm=64, bands=16):
    """Find near-duplicate pages in O(N) expected time using MinHash + LSH banding.

    ``pages_with_text`` may be an iterable of dicts (``{'url', 'body_text', ...}``)
    or ``(url, body_text)`` tuples.
    Returns ``{'pairs': [...], 'stats': {...}}``.
    """
    t0 = time.perf_counter()
    threshold = max(0.5, min(0.99, float(threshold)))
    num_perm = max(16, int(num_perm))
    bands = max(1, min(num_perm, int(bands)))
    rows_per_band = max(1, num_perm // bands)
    eff_perm = bands * rows_per_band

    docs = []
    skipped = 0
    for item in (pages_with_text or []):
        if isinstance(item, dict):
            url = (item.get('url') or '').strip()
            body = item.get('body_text') or ''
            canonical = (item.get('canonical') or '').strip()
            if not url or not body or (canonical and canonical != url) or item.get('indexable') is False:
                skipped += 1
                continue
        elif isinstance(item, (list, tuple)) and len(item) >= 2:
            url = (item[0] or '').strip()
            body = item[1] or ''
            if not url or not body:
                skipped += 1
                continue
        else:
            skipped += 1
            continue

        toks = [t for t in _ND_TOKEN_RE.findall(body.lower()) if t not in _ND_STOP and len(t) > 1]
        if len(toks) < 20:
            skipped += 1
            continue
        docs.append({'url': url, 'tokens': toks})

    n_shingle = 5
    coeffs = _minhash_coeffs(eff_perm)
    shingle_sets = []
    signatures = []

    for d in docs:
        toks = d['tokens']
        if len(toks) < n_shingle:
            shingle_sets.append(set())
            signatures.append(None)
            continue
        shingles = {' '.join(toks[i:i + n_shingle]) for i in range(len(toks) - n_shingle + 1)}
        shingle_sets.append(shingles)
        shingle_hashes = [zlib.crc32(s.encode('utf-8')) & 0xFFFFFFFF for s in shingles]
        sig = []
        for a, b in coeffs:
            min_h = _MERSENNE_61
            for h in shingle_hashes:
                mh = (a * h + b) % _MERSENNE_61
                if mh < min_h:
                    min_h = mh
            sig.append(min_h)
        signatures.append(sig)

    # LSH banding: only pairs that collide in >= 1 band become candidates
    buckets = defaultdict(list)
    for idx, sig in enumerate(signatures):
        if sig is None:
            continue
        for b_idx in range(bands):
            start = b_idx * rows_per_band
            band_key = (b_idx, tuple(sig[start:start + rows_per_band]))
            buckets[band_key].append(idx)

    candidates = set()
    for bucket in buckets.values():
        if len(bucket) < 2:
            continue
        # Cap giant buckets from boilerplate/empty templates
        if len(bucket) > 200:
            bucket = bucket[:200]
        for i_pos in range(len(bucket)):
            ia = bucket[i_pos]
            for j_pos in range(i_pos + 1, len(bucket)):
                ib = bucket[j_pos]
                pair = (ia, ib) if ia < ib else (ib, ia)
                candidates.add(pair)

    pairs = []
    for ia, ib in candidates:
        sa = shingle_sets[ia]
        sb = shingle_sets[ib]
        if not sa or not sb:
            continue
        inter_set = sa & sb
        inter = len(inter_set)
        if not inter:
            continue
        union = len(sa) + len(sb) - inter
        sim = inter / union
        if sim >= threshold:
            pairs.append({
                'url_a': docs[ia]['url'],
                'url_b': docs[ib]['url'],
                'similarity': round(sim, 4),
                'shared_phrase_sample': next(iter(inter_set), ''),
            })

    pairs.sort(key=lambda p: -p['similarity'])
    return {
        'pairs': pairs,
        'stats': {
            'docs_analysed': len(docs),
            'docs_skipped': skipped,
            'candidate_pairs': len(candidates),
            'threshold': threshold,
            'took_ms': int((time.perf_counter() - t0) * 1000),
        },
    }
