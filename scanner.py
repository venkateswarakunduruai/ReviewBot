"""Static review of Python files. Never executes reviewed code."""
import ast, json, pathlib, sys

def scan(root):
    findings = []
    for p in pathlib.Path(root).rglob("*.py"):
        if any(x.startswith(".") or x in {"venv", "node_modules"} for x in p.parts):
            continue
        try:
            tree = ast.parse(p.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeError) as e:
            findings.append(dict(file=str(p), line=getattr(e, "lineno", 1), issue="Parse error", fix=str(e)))
            continue
        for n in ast.walk(tree):
            if not isinstance(n, ast.Call):
                continue
            name = ast.unparse(n.func)
            rules = {
                "eval": ("Dynamic code execution", "Avoid eval; use a safe parser."),
                "exec": ("Dynamic code execution", "Avoid executing untrusted input."),
                "pickle.loads": ("Unsafe deserialization", "Use JSON for untrusted data."),
                "pickle.load": ("Unsafe deserialization", "Use a safe serialization format."),
                "os.system": ("Shell command execution", "Use subprocess with an argument list and shell=False."),
            }
            if name in rules:
                issue, fix = rules[name]
                findings.append(dict(file=str(p), line=n.lineno, issue=issue, fix=fix))
    return findings

if __name__ == "__main__":
    results = scan(sys.argv[1] if len(sys.argv)>1 else ".")
    pathlib.Path("report.json").write_text(json.dumps(results, indent=2))
    print(json.dumps(results, indent=2))
