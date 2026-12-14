"""Verify the analysis scope against compiled classes and Maven's resolved tree."""
import hashlib
import json
from pathlib import Path
import xml.etree.ElementTree as ET


def main():
    reports = Path("reports")
    reports.mkdir(exist_ok=True)
    lines = []
    failures = []

    classes = {
        ".".join(path.relative_to("target/classes").with_suffix("").parts)
        for path in Path("target/classes").rglob("*.class")
        if path.name != "module-info.class"
    }
    spotbugs = ET.parse("target/spotbugsXml.xml").getroot()
    analyzed = {item.attrib["class"] for item in spotbugs.findall(".//ClassStats")}
    lines.append("SpotBugs scope: all compiled classes from src/main/java")
    for name in sorted(classes):
        state = "OK" if name in analyzed else "MISSING"
        lines.append(f"{state}: {name}")
    if not classes or classes != analyzed:
        failures.append("SpotBugs class inventory differs from target/classes")
    lines.append(f"Compiled classes: {len(classes)}; analyzed classes: {len(analyzed)}")
    lines.append("Source files: " + ", ".join(str(p) for p in sorted(Path("src/main/java").rglob("*.java"))))
    lines.append("")

    tree = json.loads((reports / "dependency-tree.json").read_text())
    expected = {}

    def collect(node):
        for child in node.get("children", []):
            artifact_type = child["type"]
            if artifact_type != "jar":
                failures.append("Unexpected runtime artifact type: " + artifact_type)
            classifier = child.get("classifier")
            suffix = "-" + classifier if classifier else ""
            filename = f"{child['artifactId']}-{child['version']}{suffix}.jar"
            expected[filename] = f"{child['groupId']}:{child['artifactId']}:{child['version']}"
            collect(child)

    collect(tree)
    copied = {p.name: p for p in Path("target/dependency").glob("*.jar")}
    scan = json.loads((reports / "dependency-check-report.json").read_text())
    scanned = {
        dep["fileName"]: dep for dep in scan["dependencies"]
        if dep["fileName"].endswith(".jar")
    }
    lines.append("Dependency-Check scope: resolved compile/runtime dependencies, including transitives")
    lines.append("JUnit and Maven build plugins are outside this application runtime scope.")
    for filename, coordinate in sorted(expected.items()):
        file = copied.get(filename)
        result = scanned.get(filename)
        valid = file is not None and result is not None
        if valid:
            valid = hashlib.sha256(file.read_bytes()).hexdigest().lower() == result.get("sha256", "").lower()
        lines.append(f"{'OK' if valid else 'MISSING OR CHANGED'}: {coordinate}")
        if not valid:
            failures.append("Runtime artifact missing or hash differs: " + filename)
    if not expected or set(expected) != set(copied) or set(expected) != set(scanned):
        failures.append("Maven tree, copied JARs and scanned JARs differ")
    lines.append(f"Maven tree JARs: {len(expected)}; copied JARs: {len(copied)}; scanned JARs: {len(scanned)}")
    lines.append(f"Additional nested artifacts: {len(scan['dependencies']) - len(scanned)}")
    lines.append("")
    lines.append("Coverage verification: " + ("FAILED" if failures else "PASSED"))
    lines.extend(failures)
    report = "\n".join(lines) + "\n"
    (reports / "coverage.txt").write_text(report, encoding="utf-8")
    print(report)
    if failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
