import json
import unittest

from support import example
from wisp_sandbox import ProtocolError
from wisp_sandbox import results as r


class ParsesTheDocumentedExamples(unittest.TestCase):
    def test_run_report(self):
        rep = r.RunReport.from_json(r.decode(example("run-report.json"), "run"))
        self.assertEqual((rep.kind, rep.status, rep.exit_code, rep.signal), ("run", "exited", 0, None))
        self.assertEqual(rep.memory_peak_bytes, 3145728)
        self.assertEqual(rep.network["mode"], "deny")
        self.assertIsNone(rep.commands)
        self.assertIsNone(rep.eval)

    def test_session_summary(self):
        rep = r.RunReport.from_json(r.decode(example("session-summary.json"), "session"))
        self.assertEqual(rep.kind, "session")
        self.assertEqual([c.status for c in rep.commands], ["exited", "denied"])
        self.assertEqual(rep.commands[1].exit_code, 126)
        self.assertTrue(rep.eval.passed)
        self.assertIsNone(rep.cgroup)

    def test_command_results(self):
        ok = r.CommandResult.from_json(r.decode(example("command-result.json"), "command"))
        self.assertTrue(ok.ok)
        self.assertEqual(ok.stdout, "hi\n")
        bad = r.CommandResult.from_json(r.decode(example("command-error.json"), "command"))
        self.assertEqual((bad.status, bad.exit_code), ("error", 2))
        self.assertIn("must not be empty", bad.error)

    def test_import_summary(self):
        res = r.ImportResult.from_json(r.decode(example("import-summary.json"), "import"))
        self.assertEqual((res.status, res.layers, res.dropped_count), ("imported", 3, 1))
        self.assertEqual(res.dropped[0].type, "char device")
        self.assertEqual(res.user_ignored, "nobody")

    def test_version(self):
        info = r.VersionInfo.from_json(r.decode(example("version.json"), "version"))
        self.assertIn("session", info.features)
        for name, supported in r.SUPPORTED_SCHEMAS.items():
            self.assertIn(info.schemas[name], supported, name)


class RejectsWhatTheProtocolForbids(unittest.TestCase):
    def doc(self, name, **changes):
        obj = json.loads(example(name))
        obj.update(changes)
        return json.dumps(obj)

    def test_wrong_kind(self):
        with self.assertRaises(ProtocolError):
            r.decode(example("run-report.json"), "command")

    def test_unknown_schema(self):
        with self.assertRaises(ProtocolError):
            r.decode(self.doc("run-report.json", schema=2), "run")

    def test_missing_kind_or_not_an_object(self):
        with self.assertRaises(ProtocolError):
            r.decode('{"schema":1}', "run")
        with self.assertRaises(ProtocolError):
            r.decode("[1]", "run")
        with self.assertRaises(ProtocolError):
            r.decode("{not json", "run")

    def test_unknown_status_is_an_error(self):
        with self.assertRaises(ProtocolError):
            r.CommandResult.from_json(r.decode(self.doc("command-result.json", status="paused"), "command"))

    def test_booleans_are_not_numbers(self):
        with self.assertRaises(ProtocolError):
            r.CommandResult.from_json(r.decode(self.doc("command-result.json", exit_code=True), "command"))

    def test_unknown_fields_are_ignored(self):
        res = r.CommandResult.from_json(r.decode(self.doc("command-result.json", future_field=[1, 2]), "command"))
        self.assertEqual(res.raw["future_field"], [1, 2])


if __name__ == "__main__":
    unittest.main()
