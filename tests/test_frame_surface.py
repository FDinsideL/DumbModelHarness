import json
import time
import unittest

from harness import anchors, model


class FrameSurfaceTest(unittest.TestCase):
    def test_surface_and_budget(self):
        data = ('빈 줄 유지', [{'kind': 'preserve'}], {'s1': '한\n글\r\n'}, {'actual': 0})
        for anchored in (True, False):
            original = model.compose_frame(*data, anchored=anchored)
            expected_policy = anchors.POLICY if anchored else model._POLICY
            self.assertEqual(original.messages()[0]['content'], expected_policy)
            frame = model.compose_frame(*data, anchored=anchored, proposal_only=True)
            m = frame.messages()
            self.assertEqual(m[1], original.messages()[1])
            self.assertEqual(m[0]['content'].count('"action":'), 1)
            self.assertIn('"action":"propose"', m[0]['content'])
            self.assertIn('"old"' if anchored else '"replacement"', m[0]['content'])
            self.assertNotIn('"read"', m[0]['content'])
            self.assertNotIn('"decline"', m[0]['content'])
            actual = sum(len(row['content'].encode('utf-8')) for row in m)
            self.assertEqual(actual, frame.prompt_bytes)
            self.assertEqual(frame, model.compose_frame(*data, anchored=anchored, proposal_only=True, input_byte_limit=actual))
            with self.assertRaises(model.ModelError):
                model.compose_frame(*data, anchored=anchored, proposal_only=True, input_byte_limit=actual-1)
            self.assertEqual(frame.messages(), model.compose_frame(*data, anchored=anchored, proposal_only=True,
                                                                  allow_span_read=False).messages())
            for find in (False, True):
                with self.subTest(anchored=anchored, find=find):
                    opts = dict(anchored=anchored, allow_find=find, allow_ranges=anchored, unified_paths=('x.py',))
                    available = model.compose_frame(*data, **opts)
                    unavailable = model.compose_frame(*data, allow_span_read=False, **opts)
                    system = unavailable.messages()[0]['content']
                    self.assertEqual(system, available.messages()[0]['content'].replace(
                        '{"action":"read","span":"ID"}; ', '').replace('Read missing source instead of guessing. ', ''))
                    self.assertEqual(unavailable.messages()[1], available.messages()[1])
                    self.assertTrue(available.allow_span_read)
                    self.assertFalse(unavailable.allow_span_read)
                    self.assertNotIn('"action":"read"', system)
                    self.assertIn('"action":"propose"', system)
                    self.assertIn('"action":"decline"', system)
                    self.assertEqual('"action":"find"' in system, find)
                    self.assertEqual('"new_lines"' in system, anchored)
                    self.assertIn('--- a/PATH', system)
                    actual = sum(len(row['content'].encode('utf-8')) for row in unavailable.messages())
                    self.assertEqual(unavailable.prompt_bytes, actual)
                    self.assertEqual(available.prompt_bytes - actual, 31 if anchored else 72)
                    self.assertEqual(unavailable, model.compose_frame(*data, allow_span_read=False,
                                                                     input_byte_limit=actual, **opts))
                    with self.assertRaises(model.ModelError):
                        model.compose_frame(*data, allow_span_read=False, input_byte_limit=actual-1, **opts)
        for kwargs in ({'proposal_only': 1}, {'anchored': 'yes'}, {'allow_span_read': 1}):
            with self.assertRaises(model.ModelError):
                model.compose_frame(*data, **kwargs)

    def test_response_grammar_matches_declared_surface(self):
        for anchored in (True, False):
            for only in (True, False):
                frame = model.compose_frame('task', [], {}, anchored=anchored, proposal_only=only)
                for x in ({'action': 'read', 'span': 's1'}, {'action': 'decline', 'reason': 'no'}):
                    reply = json.dumps(x)
                    def scripted():
                        return model.ScriptedAdapter([reply]).generate(frame, 256, time.monotonic()+2, 'id')
                    payload = {'choices': [{'finish_reason':'stop', 'message':{'role':'assistant','content':reply}}],
                               'usage': {'prompt_tokens':11,'completion_tokens':3}}
                    def provider():
                        return model._decode(payload, anchored=anchored, proposal_only=only)
                    for method in (scripted, provider):
                        if only:
                            with self.assertRaises(model.ModelActionError) as caught:
                                method()
                            self.assertIsNotNone(caught.exception.usage)
                        else:
                            self.assertEqual(method().action, x)
                edit = {'span':'s1','old':'a','new':'b'} if anchored else {'span':'s1','replacement':'b'}
                reply = {'action':'propose','edits':[edit]}
                got = model.ScriptedAdapter([json.dumps(reply)]).generate(frame, 256, time.monotonic()+2, 'id')
                self.assertEqual(got.action, reply)

    def test_typed_anchor_diagnostic_and_usage_survive_adapter(self):
        txt = json.dumps({'action':'propose','edits':[{'span':'unconfirmed-id','old':'do-not-echo','new':'do-not-echo'}]})
        usage = {'prompt_tokens':8,'completion_tokens':2}
        payload = {'choices':[{'finish_reason':'stop','message':{'role':'assistant','content':txt}}], 'usage':usage}
        with self.assertRaises(model.ModelActionError) as err:
            model._decode(payload, anchored=True, proposal_only=True)
        self.assertEqual(err.exception.edit_diagnostic, {'reason':'anchor_no_change','applied':False,'edit':1})
        self.assertEqual(err.exception.usage.output_tokens, 2)
        self.assertNotIn('do-not-echo', str(err.exception))
        payload['choices'][0]['message']['content'] = 'do-not-echo'
        with self.assertRaises(model.ModelActionError) as other:
            model._decode(payload, anchored=True, proposal_only=True)
        self.assertIsNone(other.exception.edit_diagnostic)
        payload['choices'][0]['finish_reason'] = 'length'
        with self.assertRaises(model.ModelError) as cutoff:
            model._decode(payload, anchored=True, proposal_only=True)
        self.assertNotIsInstance(cutoff.exception, model.ModelActionError)
