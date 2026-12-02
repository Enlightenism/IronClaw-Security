from pathlib import Path

p = Path("app/services/rules.py")
s = p.read_text(encoding="utf-8")
changes = [
    ('"pattern": "downloadstring("', '"pattern": "downloadstring\\\\("'),
    ('"pattern": "yaml.load("', '"pattern": "yaml\\\\.load\\\\("'),
]
for old, new in changes:
    if old not in s:
        raise SystemExit(f"TARGET_NOT_FOUND: {old}")
    s = s.replace(old, new)
p.write_text(s, encoding="utf-8")
print("SOURCE_RULES_FIXED")
