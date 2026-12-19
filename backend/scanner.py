"""Heuristic Java review; does not execute submitted code."""
import re

def scan(path, source):
    findings = []
    # Preserve line positions while masking comments and string literals.
    tokens = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
    code = tokens.sub(lambda m: re.sub(r'[^\n]', ' ', m.group()), source)
    def add(pos, issue, severity, reason, fix):
        findings.append(dict(language="Java", file=path, line=code.count("\n", 0, pos)+1,
                             issue=issue, severity=severity, reason=reason, fix=fix))
    for m in re.finditer(r'\bcatch\s*\([^)]*\)\s*\{\s*\}', code):
        add(m.start(), "Empty catch block", "Medium", "Exception is ignored.", "Handle or safely log the exception.")
    for m in re.finditer(r'\b(?:password|passwd|apiKey|secret)\s*=\s*"[^"\n]+"', source, re.I):
        if code[m.start():m.start()+1].strip():
            add(m.start(), "Possible hardcoded secret", "High", "Credential-like variable contains a literal.", "Use a secret manager and rotate exposed credentials.")
    for m in re.finditer(r'\b(?:executeQuery|executeUpdate|execute)\s*\([^;\n]*\+', source):
        if code[m.start():m.start()+1].strip():
            add(m.start(), "Possible SQL injection", "High", "A database call concatenates values.", "Use parameterized queries with PreparedStatement.")
    for m in re.finditer(r'\b(?:String|Object|[A-Z]\w*)\s+(\w+)\s*=\s*null\s*;', code):
        name=m.group(1)
        tail=code[m.end():]
        use=re.search(r'\b'+re.escape(name)+r'\s*\.',tail)
        if use and not re.search(r'[{}]|\b(?:if|return|throw|while|for)\b|\b'+re.escape(name)+r'\s*=(?!=)',tail[:use.start()]):
            add(m.end()+use.start(), "Potential NullPointerException", "High", name+" is null before access.", "Initialize the value or check for null.")
    return findings
