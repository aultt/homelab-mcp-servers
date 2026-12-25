"""Repository-wide checks: every server is read-only, and says so truthfully.

Static, standard library only. For every servers/*/server.py:

- no tool has a name that starts with a write verb;
- the instructions do not claim a write action;
- its smoke test expects exactly the tools it registers, and the Dockerfile ships every module;
- it listens on loopback unless MCP_HOST says otherwise.

And for every manifest in deploy/: RBAC grants only get and list, and never Secrets.
"""
import ast
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVERS = sorted(ROOT.glob("servers/*/server.py"))

# Tool-name prefixes that mean the tool changes something.
WRITE_TOOL = re.compile(
    r"^(create|update|delete|set|add|remove|submit|start|stop|restart|reboot|"
    r"apply|sync|trigger|run|patch|put|post|write|approve|merge|close|exec|scale|"
    r"cancel|terminate|signal|rollback|enable|disable)(_|$)"
)
# Words that claim a write action. "write" itself is left out: read-only servers say
# "no write operations", which is the claim we want.
WRITE_CLAIM = re.compile(
    r"\b(manage|start|stop|restart|reboot|create|delete|update|modify|"
    r"apply|trigger|merge|approve)s?\b",
    re.IGNORECASE,
)
# A sentence that denies something ("No sync or delete operations are exposed") is the
# opposite of a claim, so it is not scanned.
NEGATION = re.compile(r"\b(no|not|cannot|can't|never|without)\b", re.IGNORECASE)


def write_claims(text):
    sentences = re.split(r"(?<=[.!?])\s+", text)
    return sorted({
        m.group(0).lower()
        for sentence in sentences
        if not NEGATION.search(sentence)
        for m in WRITE_CLAIM.finditer(sentence)
    })


def text_of(node):
    """The literal parts of a string expression; a computed part becomes a space."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return " ".join(text_of(child) for child in ast.iter_child_nodes(node))


def parse(path):
    """Return (instructions text, [tool names], the host expression)."""
    tree = ast.parse(path.read_text(), filename=str(path))
    constants = {t.id: n.value for n in tree.body if isinstance(n, ast.Assign)
                 for t in n.targets if isinstance(t, ast.Name)}
    instructions = host = None
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "FastMCP":
            for kw in node.keywords:
                value = constants.get(kw.value.id, kw.value) if isinstance(kw.value, ast.Name) else kw.value
                if kw.arg == "instructions":
                    instructions = text_of(value)
                if kw.arg == "host":
                    host = ast.unparse(value)
    tools = [
        fn.name
        for fn in ast.walk(tree)
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
        and any(ast.unparse(d).startswith("mcp.tool") for d in fn.decorator_list)
    ]
    return instructions, tools, host


class ServersAreReadOnly(unittest.TestCase):
    def test_all_servers_are_found(self):
        self.assertEqual(len(SERVERS), 17)

    def test_no_write_tool_and_no_write_claim(self):
        for path in SERVERS:
            instructions, tools, _ = parse(path)
            with self.subTest(server=path.parent.name):
                self.assertTrue(tools)
                self.assertEqual([t for t in tools if WRITE_TOOL.match(t)], [])
                self.assertTrue(instructions, "no instructions found")
                self.assertEqual(write_claims(instructions), [], instructions)

    def test_smoke_test_lists_exactly_these_tools(self):
        for path in SERVERS:
            _, tools, _ = parse(path)
            smoke = (path.parent / "smoke.sh").read_text().replace("\\\n", " ")
            lists = re.findall(r"^mcp_tools 8080 (.*)$", smoke, re.M)
            with self.subTest(server=path.parent.name):
                self.assertTrue(lists)
                for names in lists:
                    self.assertEqual(sorted(names.split()), sorted(tools))

    def test_image_ships_every_module_and_no_tests(self):
        for path in SERVERS:
            dockerfile = (path.parent / "Dockerfile").read_text()
            copied = set(re.search(r"^COPY (server\.py.*) \./$", dockerfile, re.M).group(1).split())
            with self.subTest(server=path.parent.name):
                self.assertEqual(copied, {p.name for p in path.parent.glob("*.py")})
                self.assertIn("--require-hashes", dockerfile)
                self.assertRegex(dockerfile, r"(?m)^FROM \S+@sha256:[0-9a-f]{64}$")
                self.assertIn("USER 1000:1000", dockerfile)

    def test_loopback_is_the_default(self):
        for path in SERVERS:
            with self.subTest(server=path.parent.name):
                self.assertIn(parse(path)[2], ("os.getenv('MCP_HOST', '127.0.0.1')",
                                               "os.environ.get('MCP_HOST', '127.0.0.1')"))

    def test_detector_catches_a_false_claim(self):
        text = "Monitor a cluster. Use these tools to list nodes and start/stop virtual machines."
        self.assertEqual(write_claims(text), ["start", "stop"])
        self.assertEqual(write_claims("Read-only. No sync/rollback/delete operations."), [])


class ManifestsAreReadOnly(unittest.TestCase):
    def test_rbac_verbs_and_resources(self):
        files = sorted((ROOT / "deploy").rglob("*.yaml"))
        self.assertGreaterEqual(len(files), 4)
        for path in files:
            text = "\n".join(line.split("#")[0] for line in path.read_text().splitlines())
            verbs = re.findall(r"verbs:\s*\[([^\]]*)\]", text)
            self.assertEqual(text.count("verbs:"), len(verbs), "write verbs as a [list]")
            with self.subTest(manifest=path.name):
                for group in verbs:
                    self.assertLessEqual({v.strip(' "') for v in group.split(",")}, {"get", "list"})
                if "kind: ClusterRole\n" in text:
                    self.assertNotRegex(text, r'(?m)(-\s+|[\["\s])secrets["\s,\]]')
                    self.assertNotIn('"*"', text)
                    self.assertNotIn("pods/exec", text)


if __name__ == "__main__":
    unittest.main()
