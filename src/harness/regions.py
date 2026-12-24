"""Join fully issued source windows, never widen read or edit authority."""
from dataclasses import replace


def coalesce(spans, shown, version, *, full_visibility: bool, large_view=False):
    """The trusted caller already verified every byte and a whole-file grant.

    This only represents an existing grant. A subrange or a selection from a
    larger grant must not be passed as an independently complete file. Keep the
    original geometry whenever continuity, visibility or authority is uncertain.
    IDs are local labels in the caller's base/contract/candidate-bound frame.
    """
    if (full_visibility is not True or type(version) is not int or version < 0
            or not 1 <= len(spans) <= (32 if large_view else 16) or set(spans) != shown):
        return spans, shown
    chunks = sorted(spans.values(), key=lambda s: s.start)
    first = chunks[0]
    cursor = 0
    for i, s in enumerate(chunks):
        if (s.path != first.path or s.write is not True or s.start != cursor
                or not cursor < s.stop <= (32768 if large_view else 16384) or type(s.old) is not bytes
                or len(s.old) != s.stop - s.start or s.eof is not (i == len(chunks)-1)):
            return spans, shown
        # A malformed or non-line-aligned issuance is not an ordinary source
        # window. Never combine one to gain access across a partial CRLF.
        if i:
            previous = chunks[i-1].old
            if (not previous.endswith((b"\r", b"\n"))
                    or (previous.endswith(b"\r") and s.old.startswith(b"\n"))):
                return spans, shown
        cursor = s.stop
    key = f"v{version}:r1"
    return {key:replace(first, old=b"".join(s.old for s in chunks), stop=cursor, eof=True)}, {key}
