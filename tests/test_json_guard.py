import unittest

from ai_agent_guardrails.json_guard import extract_json, validate_json


class ExtractJsonTests(unittest.TestCase):
    def test_plain_object(self):
        self.assertEqual(extract_json('{"a": 1}'), {"a": 1})

    def test_fenced_json(self):
        text = 'Here is the result:\n```json\n{"name": "Sara", "score": 9}\n```\nDone.'
        self.assertEqual(extract_json(text), {"name": "Sara", "score": 9})

    def test_json_embedded_in_prose(self):
        text = 'The answer is {"ok": true, "items": [1, 2]} as requested.'
        self.assertEqual(extract_json(text), {"ok": True, "items": [1, 2]})

    def test_top_level_array(self):
        self.assertEqual(extract_json("[1, 2, 3]"), [1, 2, 3])

    def test_braces_inside_strings_do_not_break_parsing(self):
        text = 'prefix {"msg": "use {curly} braces"} suffix'
        self.assertEqual(extract_json(text), {"msg": "use {curly} braces"})

    def test_no_json_raises(self):
        with self.assertRaises(ValueError):
            extract_json("no structured data here")

    def test_broken_json_raises(self):
        with self.assertRaises(ValueError):
            extract_json('{"a": }')

    def test_non_string_rejected(self):
        with self.assertRaises(TypeError):
            extract_json({"a": 1})


class ValidateJsonTests(unittest.TestCase):
    def test_valid_object(self):
        result = validate_json(
            {"name": "Sara", "age": 30}, {"name": str, "age": int}
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.errors, [])

    def test_missing_key(self):
        result = validate_json({"name": "Sara"}, {"name": str, "age": int})
        self.assertFalse(result.ok)
        self.assertTrue(any("age" in e for e in result.errors))

    def test_wrong_type(self):
        result = validate_json({"age": "thirty"}, {"age": int})
        self.assertFalse(result.ok)
        self.assertTrue(any("age" in e for e in result.errors))

    def test_bool_is_not_int(self):
        result = validate_json({"age": True}, {"age": int})
        self.assertFalse(result.ok)

    def test_tuple_of_types(self):
        result = validate_json({"score": 9.5}, {"score": (int, float)})
        self.assertTrue(result.ok)

    def test_extra_keys_rejected_when_not_allowed(self):
        result = validate_json(
            {"name": "Sara", "hack": 1}, {"name": str}, allow_extra=False
        )
        self.assertFalse(result.ok)
        self.assertTrue(any("hack" in e for e in result.errors))

    def test_non_dict_data(self):
        result = validate_json([1, 2], {"name": str})
        self.assertFalse(result.ok)


if __name__ == "__main__":
    unittest.main()
