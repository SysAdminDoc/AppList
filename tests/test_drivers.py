"""Driver rows from the layouts pnputil has printed them in."""

import subprocess
import unittest
from contextlib import redirect_stderr
from io import StringIO
from unittest import mock

from applist.drivers import read_drivers
from applist.models import Application
from applist.scanner import ApplicationScanner

XML = """<?xml version="1.0" encoding="utf-8"?>
<PnpUtil Version="10.0.26300" Command="/enum-drivers /format xml">
    <Driver DriverName="oem7.inf">
        <OriginalName>contoso.inf</OriginalName>
        <ProviderName>Contoso &amp; Söhne</ProviderName>
        <ClassName>Printer</ClassName>
        <ClassGuid>{4d36e979-e325-11ce-bfc1-08002be10318}</ClassGuid>
        <ClassVersion>4.0</ClassVersion>
        <DriverVersion>06/21/2006 10.0.26100.4484</DriverVersion>
        <SignerName>Microsoft Windows</SignerName>
        <WhcpVersion>Unknown</WhcpVersion>
    </Driver>
    <Driver DriverName="oem9.inf">
        <OriginalName>Contoso.inf</OriginalName>
        <ProviderName>Contoso &amp; Söhne</ProviderName>
        <ClassName>Printer</ClassName>
        <DriverVersion>11/02/2025 9.1.0.7</DriverVersion>
    </Driver>
    <Driver DriverName="oem8.inf">
        <OriginalName>fabrikam.inf</OriginalName>
        <ProviderName />
        <ClassName>Extension</ClassName>
        <DriverVersion>01/05/2024</DriverVersion>
    </Driver>
</PnpUtil>
"""
CONTOSO = {"name": "contoso.inf", "publisher": "Contoso", "date": "2023-06-14", "version": "538.0.0.0"}


def text(*lines):
    return "Microsoft PnP Utility\r\n\r\n" + "\r\n".join(("Published Name:     oem7.inf", *lines)) + "\r\n\r\n"


class ReadDriversTests(unittest.TestCase):
    def test_xml_gives_the_newest_package_of_each_driver(self):
        self.assertEqual(read_drivers("\ufeff" + XML), [
            {"name": "Contoso.inf", "publisher": "Contoso & Söhne", "date": "2025-11-02", "version": "9.1.0.7"},
            {"name": "fabrikam.inf", "publisher": "Extension", "date": "2024-01-05", "version": ""},
        ])

    def test_text_layouts(self):
        head = ("Original Name:      contoso.inf", "Provider Name:      Contoso", "Class Name:         Printer")
        guid = "Class GUID:         {4d36e979-e325-11ce-bfc1-08002be10318}"
        for name, output in {
            "combined": text(*head, guid, "Driver Version:     06/14/2023 538.0.0.0", "Signer Name:        Contoso 1.2"),
            "class version first": text(*head, guid, "Class Version:      4.0", "Driver Version:     06/14/2023 538.0.0.0"),
            "date on its own": text(*head, guid, "Driver Date:        06/14/2023", "Driver Version:     538.0.0.0"),
            "German": (
                "Microsoft PnP-Hilfsprogramm\r\n\r\nVeröffentlichter Name: oem7.inf\r\nOriginalname:          contoso.inf\r\n"
                "Anbietername:          Contoso\r\nKlassenname:           Drucker\r\nTreiberversion:        06/14/2023 538.0.0.0\r\n"
            ),
            "wide colons": (
                "oem\uff1aoem7.inf\n\u540d\u524d\uff1acontoso.inf\n\u63d0\u4f9b\uff1aContoso\n\u985e\uff1aPrinter\n"
                "\u7248\uff1a06/14/2023 538.0.0.0\n"
            ),
        }.items():
            with self.subTest(layout=name):
                self.assertEqual(read_drivers(output), [CONTOSO])

    def test_odd_values(self):
        head = ("Original Name:      contoso.inf", "Provider Name:", "Class Name:         Printer")
        for line, day, version in (
            ("Driver Version:     02/30/2023 1.2.3.4", "", "1.2.3.4"),
            ("Driver Version:     06/14/2023 ", "2023-06-14", ""),
            ("Driver Version:     538.0.0.0", "", "538.0.0.0"),
            ("Driver Version:", "", ""),
        ):
            with self.subTest(line=line):
                self.assertEqual(
                    read_drivers(text(*head, line)),
                    [{"name": "contoso.inf", "publisher": "Printer", "date": day, "version": version}],
                )

    def test_newest_goes_by_date_and_then_by_number(self):
        def package(version):
            return text("Original Name: contoso.inf", "Provider Name: Contoso", "Class Name: Net", f"Driver Version: {version}")

        for first, second, newest in (
            ("06/14/2023 9.0.0.0", "05/01/2024 10.0.0.0", "10.0.0.0"),
            ("05/01/2024 1.0.0.0", "12/14/2023 2.0.0.0", "1.0.0.0"),
            ("06/14/2023 9.0.0.0", "06/14/2023 10.0.0.0", "10.0.0.0"),
            ("06/14/2023 10.0.0.0", "06/14/2023 9.0.0.0", "10.0.0.0"),
        ):
            with self.subTest(first=first, second=second):
                self.assertEqual([d["version"] for d in read_drivers(package(first) + package(second))], [newest])

    def test_nothing_to_list_is_not_the_same_as_nothing_understood(self):
        for output in ("", "Microsoft PnP Utility\r\n\r\nNo published driver packages were found on the system.\r\n",
                       '<?xml version="1.0" encoding="utf-8"?>\r\n<PnpUtil Version="10.0.26300"></PnpUtil>'):
            self.assertEqual(read_drivers(output), [], output)
        for output in (XML[:900], "oem7.inf contoso.inf Contoso", "Published Name: oem7.inf\nSomething: else\n"):
            self.assertIsNone(read_drivers(output), output)


class DriverScanTests(unittest.TestCase):
    def scan(self, *answers):
        scanner = ApplicationScanner()
        answers = [answer if isinstance(answer, Exception) else mock.Mock(returncode=answer[0], stdout=answer[1], stderr="")
                   for answer in answers]
        with redirect_stderr(StringIO()), mock.patch.object(scanner, "_run_command", side_effect=answers) as run:
            rows = scanner._run_diagnostic_step("drivers", scanner.scan_drivers)
        return rows, [call.args[0][2:] for call in run.call_args_list], scanner.scan_diagnostics[0]

    def test_rows_have_a_version_and_an_iso_date(self):
        rows, asked, diagnostic = self.scan((0, XML))
        self.assertEqual([(r.name, r.version, r.install_date, r.publisher, r.app_type, r.source) for r in rows], [
            ("Contoso.inf", "9.1.0.7", "2025-11-02", "Contoso & Söhne", "Driver", "Driver"),
            ("fabrikam.inf", "", "2024-01-05", "Extension", "Driver", "Driver"),
        ])
        self.assertEqual((asked, diagnostic.status), ([["/format", "xml"]], "ok"))

    def test_text_is_the_second_way(self):
        plain = text("Original Name: contoso.inf", "Provider Name: Contoso", "Class Name: Net", "Driver Version: 06/14/2023 1.0.0.0")
        for first in ((1, "PNPUTIL [/add-driver <...> |"), (0, XML[:900])):
            rows, asked, diagnostic = self.scan(first, (0, plain))
            self.assertEqual([row.name for row in rows], ["contoso.inf"])
            self.assertEqual((asked, diagnostic.warnings), ([["/format", "xml"], []], []))

    def test_what_cannot_be_read_is_a_gap(self):
        for answers, words in (
            (((0, "oem7.inf"), (0, "oem7.inf")), "couldn't read what pnputil printed"),
            (((0, ""),), "empty answer"),
            ((subprocess.SubprocessError("It broke"),), "It broke"),
        ):
            with self.subTest(words=words):
                rows, _asked, diagnostic = self.scan(*answers)
                self.assertEqual((rows, len(diagnostic.warnings)), ([], 1))
                self.assertIn(words, diagnostic.warnings[0])
                self.assertTrue(diagnostic.incomplete)

    def test_only_programs_can_be_bloatware(self):
        scanner = ApplicationScanner()
        kinds = ("Desktop", "Store App", "Provisioned Package", "Driver", "Service", "Scheduled Task", "Startup")
        scanner.applications = [Application(name="Dell Audio", publisher="Dell Inc.", app_type=kind) for kind in kinds]
        scanner._apply_bloatware_flags()
        self.assertEqual([app.app_type for app in scanner.applications if app.bloatware], list(kinds[:3]))


if __name__ == "__main__":
    unittest.main()
