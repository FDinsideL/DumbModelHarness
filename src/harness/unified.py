"""Opt-in, in-memory, full-file-grant unified-text proposals. No execution or checkout writes."""
from __future__ import annotations

from hashlib import sha1, sha256
import re
from . import workspace as ws
from .contract import Contract

MAX_WIRE = 24_000
MAX_ROWS = 6_000
MAX_LINE = 8_192
MAX_HUNKS = 32
_H = re.compile(r'^@@ -([0-9]{1,5})(?:,([0-9]{1,5}))? \+([0-9]{1,5})(?:,([0-9]{1,5}))?( @@(?: [^\r\n]*)?\n)$')
_INDEX = re.compile(r'^index ([0-9a-f]{7,40})\.\.([0-9a-f]{7,40})(?: (100644|100755))?\n$')
_NO_LF = '\\ No newline at end of file\n'

def _need(condition, reason):
    if not condition:
        raise ws.WorkspaceError(reason)

def _hash(value):
    return sha256(value.encode() if isinstance(value, str) else value).hexdigest()

def _blob_id(data):
    """Git SHA-1 blob-format metadata only; workspace SHA-256 and exact bytes still govern."""
    return sha1(b'blob ' + str(len(data)).encode('ascii') + b'\0' + data, usedforsecurity=False).hexdigest()


def _line_geometry(data, *, record_markers=False):
    # MAX_LINE counts exact bytes before LF (including CR in CRLF).
    # A possible body record has one additional wire marker. File headers
    # also start with '-' or '+', so their cap is checked when parsed.
    return (b'\r' not in data.replace(b'\r\n', b'')
            and all(len(x) <= MAX_LINE + int(record_markers and x.startswith((b' ', b'+', b'-')))
                    for x in data.split(b'\n')))

def supports_path(path, data):
    """Text geometry only; not an authority grant nor assurance a particular edit can match."""
    if type(data) is not bytes or not 0 <= len(data) <= ws.MAX_FILE or not _line_geometry(data):
        return False
    try:
        ws._name(path)
        ws._text(data)
        return True
    except (ValueError, UnicodeError):
        return False

class _Pattern:
    """Linear, overlapping complete physical-line matching. Retain at most two hit positions."""
    def __init__(self, rows):
        self.rows = rows
        self.prefix = [0] * len(rows)
        j = 0
        for i in range(1, len(rows)):
            while j and rows[j] != rows[i]:
                j = self.prefix[j - 1]
            if rows[j] == rows[i]:
                j += 1
            self.prefix[i] = j
        self.j = 0
        self.hits = []

    def feed(self, i, line):
        if len(self.hits) >= 2:
            return
        j = self.j
        while j and self.rows[j] != line:
            j = self.prefix[j - 1]
        if self.rows[j] == line:
            j += 1
        if j == len(self.rows):
            self.hits.append(i + 1 - j)
            j = self.prefix[j - 1]
        self.j = j

def _pair(start, count, old_start, old_count):
    def number(v, s):
        return s if s is not None and int(s) == v else str(v)
    return number(start, old_start) + (',' + number(count, old_count) if count != 1 or old_count is not None else '')

def _assemble(current, allowed_paths, lines, recovery):
    normalized = lines.copy(); i = 0
    entries = dict(current.files); touched = set(); hunks = []; git_index = []
    while i < len(lines):
        git = None; index = None; index_row = None
        if lines[i].startswith('diff --git '):
            git = lines[i]; i += 1
            if i < len(lines) and lines[i].startswith('index '):
                index_row = i + 1
                index = _INDEX.fullmatch(lines[i]); i += 1
                _need(index and len(index[1]) == len(index[2])
                      and any(c != '0' for c in index[1]) and any(c != '0' for c in index[2]),
                      'unsupported Git blob index')
        _need(i + 1 < len(lines) and lines[i].startswith('--- a/'), 'expected standard file header')
        _need(all(len(row.encode()) - 1 <= MAX_LINE for row in lines[i:i+2]),
              'unified input limit or unsupported line geometry')
        path = lines[i][6:-1]
        _need(path in allowed_paths and path not in touched, 'ungranted or repeated file')
        _need(lines[i+1] == '+++ b/' + path + '\n' and git in (None, f'diff --git a/{path} b/{path}\n'), 'unsupported path or metadata')
        touched.add(path); i += 2
        _need(i < len(lines) and lines[i].startswith('@@ '), 'missing hunk')
        entry = current.files[path]; _need(supports_path(path,entry.data), 'unsupported source geometry'); original = ws._lines(ws._text(entry.data)); line_set = set(original)
        if index:
            old_oid = _blob_id(entry.data)
            _need(old_oid.startswith(index[1]), 'Git index old blob mismatch')
            _need(index[3] in (None, '100755' if entry.mode & 0o100 else '100644'), 'Git index mode mismatch')
        cursor = 0; delta = 0; output = []; prior_start = -1
        while i < len(lines) and lines[i].startswith('@@ '):
            header = i; m = _H.fullmatch(lines[i]); i += 1
            _need(m and len(hunks) < MAX_HUNKS, 'invalid hunk header or count')
            old, new = [], []; has_plus = False
            a0,old_count,b0,new_count = map(int,(m[1],m[2] or 1,m[3],m[4] or 1))
            while i < len(lines) and not lines[i].startswith(('@@ ', 'diff --git ')):
                if not recovery and len(old) == old_count and len(new) == new_count:break
                if recovery and lines[i].startswith('--- ') and i+2 < len(lines) and lines[i+1].startswith('+++ ') and lines[i+2].startswith('@@ '):
                    # Those two rows could also be minus/plus data. Never infer a section
                    # boundary if the possible deletion exists in this source at all.
                    _need(lines[i][1:] not in line_set, 'ambiguous file boundary')
                    break
                op, body = lines[i][0], lines[i][1:]; i += 1
                _need(op in ' +-', 'stray unified record')
                if i < len(lines) and lines[i] == _NO_LF:
                    body = body[:-1]; i += 1
                    _need(bool(body), 'empty unterminated line')
                if op != '+':old.append(body)
                if op != '-':new.append(body)
                has_plus |= op == '+'
            _need(old != new, 'unchanged hunk')
            if recovery:
                _need(old, 'empty old-side anchor')
                find_old = _Pattern(old); find_new = _Pattern(new) if has_plus else None
                for idx, line in enumerate(original):
                    find_old.feed(idx, line)
                    if find_new:find_new.feed(idx, line)
                _need(len(find_old.hits) == 1, 'full old-side not uniquely present')
                _need(not find_new or not find_new.hits, 'full new-side already present')
                pos = find_old.hits[0]
            else:
                pos = a0 - bool(old_count)
                _need(0 <= pos <= len(original) and (len(old),len(new)) == (old_count,new_count)
                      and pos + delta == b0 - bool(new_count) and original[pos:pos+len(old)] == old,
                      'declared hunk coordinates, counts or body mismatch')
            _need(pos >= cursor and pos > prior_start, 'overlapping or reordered hunks'); prior_start = pos
            a, b = pos + bool(old), pos + delta + bool(new)
            corrected = '@@ -' + _pair(a, len(old), m[1], m[2]) + ' +' + _pair(b, len(new), m[3], m[4]) + m[5]
            normalized[header] = corrected
            hunks.append({'path':path, 'patch_row':header+1, 'old_first':a, 'old_last':pos+len(old),
                          'declared':[int(m[1]),int(m[2] or 1),int(m[3]),int(m[4] or 1)],
                          'exact':[a,len(old),b,len(new)], 'changed':corrected != lines[header]})
            output.extend(original[cursor:pos]); output.extend(new); cursor = pos + len(old); delta += len(new) - len(old)
        output.extend(original[cursor:]); _need(all(x.endswith('\n') for x in output[:-1]), 'nonterminal missing-LF marker')
        data = ''.join(output).encode(); _need(data != entry.data and len(data) <= ws.MAX_FILE, 'no file change or file too large')
        _need(_line_geometry(data), 'unsupported candidate geometry')
        if index:
            new_oid = _blob_id(data)
            _need(new_oid.startswith(index[2]), 'Git index new blob mismatch')
            git_index.append({'path':path,'patch_row':index_row,
                              'metadata_sha256':_hash(lines[index_row-1]),
                              'declared':[index[1],index[2],index[3]],
                              'computed_blob_sha1':[old_oid,new_oid], 'file_mode':entry.mode})
        entries[path] = ws.FileEntry(data, entry.mode)
    return entries, touched, hunks, normalized, git_index

def propose(base, current, contract, wire: bytes, *, expected_current: str, allowed_paths: frozenset[str]):
    """Host passes only paths wholly disclosed for this proposal; a working snapshot is not a grant.

    Return an isolated candidate, its canonical cumulative patch, and a non-semantic receipt.
    Deliberately strict subset: existing text files, `--- a/…`/`+++ b/…` (optional matching
    diff --git preamble, with optional matching Git SHA-1 index). Index prefixes of equal length
    7..40 are checked against actual old/new raw blobs; this is not a global object
    lookup, authorization, uniqueness or security promise. No quoted names, timestamps, mode/path operations,
    or recursive diff options. Only recovery forbids zero-old or ambiguous hunks. Diff record delimiters are LF; source may include CRLF.
    """
    _need(type(base) is ws.Snapshot and type(current) is ws.Snapshot and type(contract) is Contract, 'invalid trusted inputs')
    base_id, current_id = base.digest, current.digest
    _need(expected_current == current_id, 'stale current snapshot')
    ws.enforce_regions(base,current,contract)
    _need(set(base.files) == set(current.files) == set(contract.read_paths) and base.editable == current.editable == frozenset(contract.edit_paths), 'scope mismatch')
    _need(type(allowed_paths) is frozenset and allowed_paths and allowed_paths <= current.editable, 'no valid full disclosure grant')
    _need(all(base.files[p].mode == v.mode and (p in current.editable or v == base.files[p]) for p, v in current.files.items()), 'protected input changed')
    _need(type(wire) is bytes and 0 < len(wire) <= MAX_WIRE and b'\0' not in wire, 'invalid or oversized unified action')
    lf_added = not wire.endswith(b'\n'); transport = wire + (b'\n' if lf_added else b'')
    _need(len(transport) <= MAX_WIRE and transport.count(b'\n') <= MAX_ROWS and _line_geometry(transport, record_markers=True), 'unified input limit or unsupported line geometry')
    lines = ws._lines(ws._text(transport))
    try:
        entries,touched,hunks,normalized,git_index = _assemble(current,allowed_paths,lines,False)
    except ws.WorkspaceError:
        # No mixture of strict and recovered hunks: start again from the original current bytes.
        entries,touched,hunks,normalized,git_index = _assemble(current,allowed_paths,lines,True)
    candidate = ws.Snapshot(entries, current.editable); cid = candidate.digest
    ws.enforce_regions(base,candidate,contract)
    _need(cid not in (base_id,current_id), 'unchanged or reverted candidate')
    local = ws.patch(current,candidate); cumulative = local if base is current else ws.patch(base,candidate); inverse = ws.patch(candidate,current)
    original_inverse = inverse if base_id==current_id else ws.patch(candidate,base)
    _need(ws.apply_patch(current,local).digest == cid and ws.apply_patch(base,cumulative).digest == cid and
          ws.apply_patch(candidate,inverse).digest == current_id and ws.apply_patch(candidate,original_inverse).digest == base_id, 'native replay mismatch')
    changed = [h for h in hunks if h['changed']]
    return candidate,cumulative,{'mode':'normalized_hunk_headers' if changed else 'exact_coordinates', 'base':base_id, 'current':current_id,
        'attempted_current':expected_current, 'contract':contract.digest, 'candidate':cid, 'raw_sha256':_hash(wire), 'raw_bytes':len(wire),
        'transport_lf_added':lf_added, 'transport_sha256':_hash(transport), 'normalized_sha256':_hash(''.join(normalized)),
        'cumulative_patch_sha256':_hash(cumulative), 'local_patch_sha256':_hash(local), 'inverse_sha256':_hash(inverse),
        'cumulative_inverse_sha256':_hash(original_inverse), 'hunks':hunks, 'changed_headers':changed,
        'file_modes':{p:entries[p].mode for p in sorted(touched)}, 'original_written':False, 'observed_checks':0,
        **({'git_index':git_index} if git_index else {})}
