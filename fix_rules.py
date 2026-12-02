from pathlib import Path

p = Path("sandbox_broker/security_rules.json")
s = p.read_text(encoding="utf-8")
target = chr(34) + "yaml.load(" + chr(34)
replacement = chr(34) + "yaml" + chr(92) + chr(92) + "." + "load" + chr(92) + chr(92) + "(" + chr(34)
if target not in s:
    raise SystemExit("TARGET_NOT_FOUND")
s = s.replace(target, replacement)
p.write_text(s, encoding="utf-8")
print("REPLACED", s.count(replacement))
