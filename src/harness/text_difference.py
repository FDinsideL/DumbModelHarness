"""Bounded witness for two complete public UTF-8 streams, not an edit suggestion."""
import json

MAX_STREAM = 8192
RADIUS = 12  # source bytes on either side, before escape rendering


def _printable(raw):
    if type(raw) is not bytes or len(raw) > MAX_STREAM:
        return False
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return all(ch.isprintable() or ch in "\r\n\t" for ch in text)


def _window(raw, i):
    start = max(0, i - RADIUS)
    stop = min(len(raw), i + RADIUS + 1)
    # Expand a clipped boundary to the whole UTF-8 character, max three more bytes.
    while 0 < start < len(raw) and raw[start] & 0xc0 == 0x80:
        start -= 1
    while stop < len(raw) and raw[stop] & 0xc0 == 0x80:
        stop += 1
    # Quoted text, with spaces as visible escapes; no literal terminal escapes.
    quoted = json.dumps(raw[start:stop].decode("utf-8"), ensure_ascii=False).replace(" ", r"\u0020")
    return start, quoted


def first_difference(expected, actual):
    """First different BYTE (zero based); line numbers are one based and count LF.
    For two differing code points sharing a UTF-8 lead byte, the byte offset can
    fall inside a character. Windows never split one. EOF is not a character.
    """
    if not (_printable(expected) and _printable(actual)) or expected == actual:
        return None
    n = min(len(expected), len(actual))
    i = next((k for k in range(n) if expected[k] != actual[k]), n)
    # Both sides have the very same preceding bytes; paired line/byte coordinates
    # thus agree even for a CRLF-vs-LF discrepancy or missing terminal newline.
    line = 1 + expected.count(b"\n", 0, i)
    column = i - (expected.rfind(b"\n", 0, i) + 1)
    e0, e = _window(expected, i)
    a0, a = _window(actual, i)
    return {"byte_offset":i, "line_number":line, "line_byte_offset":column,
            "expected_start_byte":e0,"actual_start_byte":a0,"expected_excerpt":e,"actual_excerpt":a,
            "expected_eof":i == len(expected),"actual_eof":i == len(actual)}
