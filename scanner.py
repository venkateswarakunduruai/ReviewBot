"""Java-only static review. Heuristic rules; never runs reviewed code."""
import json
import pathlib
import re
import subprocess
import sys
import tempfile


def scan(root):
    root = pathlib.Path(root).resolve()
    files = [p for p in root.rglob("*.java")
             if not any(part.startswith(".") or part in {"target", "build", "node_modules", "venv"}
                        for part in p.relative_to(root).parts)]
    findings = []

    def add(p, line, issue, severity, reason, fix):
        findings.append(dict(language="Java", file=str(p.relative_to(root)),
                             line=line, issue=issue, severity=severity,
                             reason=reason, fix=fix))

    for p in files:
        try:
            source = p.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as e:
            add(p, 1, "Read error", "Medium", str(e), "Check file encoding and permissions.")
            continue
        # Mask comments and string literals for simple code-pattern checks.
        token = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
        code = token.sub(lambda m: re.sub(r'[^\n]', ' ', m.group()), source)
        def line_at(pos):
            return code.count("\n", 0, pos) + 1

        # Detect a null assignment followed by a dereference, unless reassigned.
        for m in re.finditer(r'\b(?:String|Object|Integer|Long|Double|Boolean|[A-Z]\w*)\s+(\w+)\s*=\s*null\s*;', code):
            name = m.group(1)
            tail = code[m.end():]
            use = re.search(r'\b' + re.escape(name) + r'\s*\.', tail)
            if not use:
                continue
            before = tail[:use.start()]
            if re.search(r'\b' + re.escape(name) + r'\s*=(?!=)', before):
                continue
            # Skip when a possible null guard or early return is present.
            if re.search(r'\b(?:if|return|throw|while|for|switch|try)\b|[{}]', before):
                continue
            add(p, line_at(m.end() + use.start()), "Potential NullPointerException", "High",
                f"{name} is initialized to null before a method or field access.",
                f"Check {name} for null before accessing it, or initialize it to a valid value.")

        for m in re.finditer(r'\bcatch\s*\([^)]*\)\s*\{\s*\}', code):
            add(p, line_at(m.start()), "Empty catch block", "Medium",
                "The exception is silently ignored.",
                "Handle or log the exception appropriately; avoid exposing sensitive data.")

        for m in re.finditer(r'\b(?:String\s+)?(?:password|passwd|apiKey|secret)\s*=\s*"[^"\n]+"', source, re.I):
            # Require the assignment to start in actual code, not a comment.
            if code[m.start():m.start()+1].strip():
                add(p, source.count("\n", 0, m.start()) + 1, "Possible hardcoded secret", "High",
                    "A credential-like variable contains a string literal.",
                    "Load secrets from a secure environment or secret manager; rotate exposed credentials.")

        for m in re.finditer(r'\b(?:executeQuery|executeUpdate|execute)\s*\([^;\n]*\+', source):
            if code[m.start():m.start()+1].strip():
                add(p, source.count("\n", 0, m.start()) + 1, "Possible SQL injection", "High",
                    "A database execution call appears to concatenate a string.",
                    "Use PreparedStatement with parameter placeholders for untrusted values.")

    # Compile without annotation processing; compiler diagnostics may include missing dependencies.
    if files:
        with tempfile.TemporaryDirectory() as out:
            try:
                proc = subprocess.run(["javac", "-proc:none", "-d", out, "-Xdiags:compact",
                                       *[str(p) for p in files]], capture_output=True, text=True, timeout=60)
                pattern = r'(?m)^(.+?\.java):(\d+): error: (.+)$'
                for m in re.finditer(pattern, proc.stderr):
                    p = pathlib.Path(m.group(1))
                    if p.is_relative_to(root):
                        add(p, int(m.group(2)), "Java compiler error", "High", m.group(3),
                            "Fix the compiler diagnostic; missing dependencies may require a project build classpath.")
                if proc.returncode and not re.search(pattern, proc.stderr):
                    print(proc.stderr, file=sys.stderr)
            except FileNotFoundError:
                print("javac not found; compiler checks skipped.", file=sys.stderr)
            except subprocess.TimeoutExpired:
                print("javac timed out; compiler checks incomplete.", file=sys.stderr)
    return findings


if __name__ == "__main__":
    results = scan(sys.argv[1] if len(sys.argv) > 1 else ".")
    pathlib.Path("report.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(json.dumps(results, indent=2))
