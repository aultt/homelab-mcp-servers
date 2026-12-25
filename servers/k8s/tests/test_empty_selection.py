import unittest

from k8s_client import explain_empty_selection


class EmptySelectionTests(unittest.TestCase):
    def test_unmatched_selector_is_not_a_bare_empty_list(self):
        result = explain_empty_selection([], "app=web")
        self.assertEqual(result["pods"], [])
        self.assertEqual(result["label_selector"], "app=web")
        self.assertIn("NOT evidence", result["note"])

    def test_every_other_result_keeps_its_list_shape(self):
        pods = [{"name": "web-5d7d8cfbd-abcde"}]
        self.assertIs(explain_empty_selection(pods, "app.kubernetes.io/name=web"), pods)
        self.assertIs(explain_empty_selection(pods, ""), pods)
        # No selector: an empty namespace really is empty.
        self.assertEqual(explain_empty_selection([], ""), [])


if __name__ == "__main__":
    unittest.main()
