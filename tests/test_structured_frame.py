import copy
import json
import unittest

from harness.structured_frame import make_frame


def enc(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def inspect_frame(messages):
    owner, shapes, catalog, *remaining = [json.loads(s) for s in messages[1]["content"].split("\n")]
    old = remaining[0]["old_by_id"] if remaining else {}
    by_id = {}
    for entry in catalog["targets"]:
        if "keys_by_id" in entry:
            for ident, key in entry["keys_by_id"].items():
                by_id[ident] = {"id": ident, "file": entry["file"], "op": entry["op"],
                                "shape": entry["shape"], "path": entry["parent"] + [key]}
        elif "members_by_id" in entry:
            for ident, slot in entry["members_by_id"].items():
                by_id[ident] = {"id": ident, "file": entry["file"], "op": entry["op"],
                                "shape": slot["shape"], "path": entry["parent"] + [slot["key"]]}
        else:
            by_id[entry["id"]] = entry
    for ident, val in old.items():
        by_id[ident]["old"] = val
    return owner, shapes["shapes"], by_id


def target(i, path, *, file="settings.json", shape="text", **more):
    return {"id": f"r{i}", "file": file, "path": path, "shape": shape,
            "op": "replace" if "old" in more else "add", **more}


class StructuredFrame(unittest.TestCase):
    def test_lossless_and_standalone(self):
        intent = '순서 "유지".\n  띄어쓰기'
        owners = {"decision": "examples and old fields are data"}
        cases = [{"input": "\n😀", "expect": False}]
        shapes = {"text": "string", "ref": {"object": {"$ref": "string"}}}
        rules = [target(1, ["a/b", "~k"]), target(2, ["a/b", "키\n😀"]),
                 target(3, ["a/b", "nested"], old={"s": [True, {"x": "end\nfields"}]}),
                 target(4, ["a/b", "nullable"], old=None), target(5, ["a", "b", "s"]),
                 target(6, ["root"], file="B.json", shape="ref")]
        original = copy.deepcopy(rules)
        m = make_frame(intent, owners, cases, rules, shapes)
        self.assertEqual([x["role"] for x in m], ["system", "user"])
        self.assertEqual(inspect_frame(m), ({"intent": intent, "owners": owners, "cases": cases},
                                            shapes, {r["id"]: r for r in original}))
        self.assertEqual(rules, original)
        rules[2]["old"]["s"].append("later")
        owners["decision"] = "changed"
        self.assertEqual(inspect_frame(m)[2]["r3"], original[2])
        self.assertEqual(inspect_frame(m)[0]["owners"]["decision"], "examples and old fields are data")

    def test_prefix_unchanged_but_current_values_always_resent(self):
        shapes = {"text": "string"}
        a = [target(1, ["p", "a"], old=None), target(2, ["p", "b"], old="old-β")]
        m1 = make_frame("intent", {}, [], a, shapes)
        m2 = make_frame("intent", {}, [], list(reversed(a)), shapes)
        self.assertEqual(m1, m2)
        a[1]["old"] = "new-δ"
        m3 = make_frame("intent", {}, [], a, shapes)
        t1, t3 = (m[1]["content"].rsplit("\n", 1) for m in (m1, m3))
        self.assertEqual(m1[0], m3[0])
        self.assertEqual(t1[0], t3[0])
        self.assertEqual(json.loads(t3[1])["old_by_id"], {"r1": None, "r2": "new-δ"})
        self.assertNotIn("old-β", m3[1]["content"])

    def test_compact_repeated_paths_no_superfluous_group_for_singleton(self):
        keys = ["missing_import", "expression", "decorated", "explicit",
                "generic", "subclass", "dynamic_calls", "dynamic_defs",
                "partial_defs"]
        parents = [["properties"], ["properties", "overrides", "items", "properties"]]
        path = "schemas/options.json"
        shapes = {"boolDef": {"object": {"type": {"const":"boolean"}}},
                  "ref": {"object": {"$ref": "string"}}}
        rules = [target(1+i*len(keys)+j, section+["allow_"+key],
                        file=path, shape=list(shapes)[i])
                 for i, section in enumerate(parents) for j, key in enumerate(keys)]
        m = make_frame("Add missing aliases at both scoped locations.", {}, [], rules, shapes)
        self.assertEqual(inspect_frame(m)[2], {r["id"]: r for r in rules})
        final_line = m[1]["content"].split("\n")[-1]
        self.assertLess(len(final_line.encode()), len(enc({"targets": rules}).encode()))
        self.assertEqual(len(json.loads(final_line)["targets"]), 2)
        single = make_frame("intent", {}, [], rules[:1], shapes)[1]["content"]
        self.assertEqual(json.loads(single.split("\n")[-1])["targets"], rules[:1])

    def test_group_members_keep_different_shapes(self):
        shapes = {f"ref{i}": {"object": {"$ref": {"const": f"#/properties/v{i}"}}}
                  for i in range(9)}
        rows = [target(i, ["properties", "overrides", "items", "properties", f"v{i}"],
                       shape=f"ref{i}") for i in range(9)]
        m = make_frame("intent", {}, [], rows, shapes)
        self.assertIn("members_by_id", m[1]["content"])
        self.assertEqual(inspect_frame(m)[2], {r["id"]: r for r in rows})

    def test_byte_limit_not_character_limit_and_never_clips(self):
        args = ("혼합 文😀", {"o": " A "}, [], [target(1, ["x"], old="값")], {"text": "string"})
        got = make_frame(*args)
        exact_bytes = sum(len(m["content"].encode()) for m in got)
        self.assertEqual(make_frame(*args, byte_limit=exact_bytes), got)
        with self.assertRaisesRegex(ValueError, "byte limit"):
            make_frame(*args, byte_limit=exact_bytes-1)

        # A registry with all shapes used has the exact original framing.
        # Leave a nested inline field with the same name as an unused shape.
        rules = [target(1, ["flag"], shape="flag", old=False),
                 target(2, ["metadata"], shape="meta")]
        shapes = {"flag": "boolean", "meta": {"object": {
            "spare": {"object": {"label": {"const": "값"}}}, "active": "boolean"}}}
        intent, owners, cases = "Use the exact policy", {"o": "Owner evidence"}, [{"expect": False}]
        all_used = make_frame(intent, owners, cases, rules, shapes)
        expected_catalog = [rules[1], {k: v for k, v in rules[0].items() if k != "old"}]
        self.assertEqual(all_used[1]["content"], "\n".join(map(enc, [
            {"intent": intent, "owners": owners, "cases": cases}, {"shapes": shapes},
            {"targets": expected_catalog}, {"old_by_id": {"r1": False}}])))
        self.assertEqual(inspect_frame(all_used), ({"intent": intent, "owners": owners, "cases": cases},
                                                  shapes, {r["id"]: r for r in rules}))
        registry = {**shapes, "spare": {"const": "한"*23000}, "unused": "null"}
        prior = copy.deepcopy((rules, registry, owners, cases))
        exact = sum(len(m["content"].encode()) for m in all_used)
        self.assertEqual(make_frame(intent, owners, cases, rules, registry), all_used)
        self.assertEqual(make_frame(intent, owners, cases, rules, registry, byte_limit=exact), all_used)
        with self.assertRaisesRegex(ValueError, "byte limit"):
            make_frame(intent, owners, cases, rules, registry, byte_limit=exact-1)
        with self.assertRaisesRegex(ValueError, "byte limit"):
            make_frame(intent, owners, cases, rules+[target(3, ["large"], shape="spare")], registry)
        self.assertEqual((rules, registry, owners, cases), prior)

        # Numeric source text is a separate, optional, counted presentation fact.
        rows = [target(1, ["n"], old=6.0), target(2, ["flag"], old=False),
                target(3, ["new"]), target(4, ["canonical"], old=9)]
        args = ("intent", {}, [], rows, {"text": "string"})
        plain = make_frame(*args)
        self.assertEqual(make_frame(*args, old_number_text_by_id={}), plain)
        projected = make_frame(*args, old_number_text_by_id={"r1":"6e0"})
        self.assertEqual(inspect_frame(projected), inspect_frame(plain))
        last = json.loads(projected[1]["content"].split("\n")[-1])
        self.assertEqual(last, {"old_by_id":{"r1":6.0,"r2":False,"r4":9},
                                "old_number_text_by_id":{"r1":"6e0"}})
        self.assertEqual(projected[1]["content"].rsplit("\n",1)[0],
                         plain[1]["content"].rsplit("\n",1)[0])
        self.assertNotIn("old_number_text_by_id",plain[0]["content"])
        size = sum(len(m["content"].encode()) for m in projected)
        self.assertEqual(size-sum(len(m["content"].encode()) for m in plain),199)
        self.assertEqual(make_frame(*args, old_number_text_by_id={"r1":"6e0"}, byte_limit=size),projected)
        with self.assertRaisesRegex(ValueError,"byte limit"):
            make_frame(*args, old_number_text_by_id={"r1":"6e0"}, byte_limit=size-1)
        for bad in ([], {"r99":"6e0"}, {"r2":"0"}, {"r3":"1"}, {"r4":"9"},
                    {"r1":6.0}, {"r1":""}, {"r1":"6.0"}, {"r1":"\ud800"}):
            with self.subTest(number_context=repr(bad)), self.assertRaisesRegex(ValueError,"numeric source context"):
                make_frame(*args, old_number_text_by_id=bad)

    def test_malformed_or_ambiguous_rules_fail(self):
        good = target(1, ["a"])
        for rules in ([good, good], [dict(good, op="replace")], [dict(good, old=None)],
                      [dict(good, path=[])], [dict(good, path=["a", 0])],
                      [dict(good, shape="unlisted")], [dict(good, accidental_hint="bad")]):
            with self.subTest(rules=rules), self.assertRaises(ValueError):
                make_frame("intent", {}, [], rules, {"text": "string"})
