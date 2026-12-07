"""A small Sigma rule engine for JSON (Sysmon-style) events.

Rules stay standard Sigma YAML, so they can also be converted to Elastic, Splunk, Sentinel and others with
sigma-cli (see docs/sigma_and_coverage.md). This engine runs a documented SUBSET of Sigma locally, with no
SIEM and almost no memory, so it fits a 2 GB machine.

Supported: selections (map = AND, list of maps = OR), field modifiers contains / startswith / endswith / all /
re / cased, wildcards (* and ?), null, and conditions with and / or / not / parentheses /
"1 of x*" / "all of x*" / "1 of them" / "all of them". Logsource categories map to Sysmon EventIDs.
Not supported (rejected loudly, never silently ignored): aggregations (count, near), keyword-only selections,
base64 / windash and other modifiers.

Usage:
    python3 sigma_engine.py events.jsonl [--rules rules/sigma] [--json]
"""
import argparse
import fnmatch
import json
import re
import sys
from pathlib import Path

import yaml

CATEGORY_EVENT_IDS = {
    "process_creation": [1],
    "network_connection": [3],
    "image_load": [7],
    "process_access": [10],
    "file_event": [11],
    "registry_add": [12],
    "registry_set": [13],
    "registry_event": [12, 13, 14],
}
FIELD_MODS = {"contains", "startswith", "endswith", "all", "re", "cased"}
LEVELS = ("informational", "low", "medium", "high", "critical")


class UnsupportedRule(ValueError):
    pass


# ---------- value matching ----------

def _wildcard_regex(value):
    out, i = [], 0
    while i < len(value):
        c = value[i]
        if c == "\\" and i + 1 < len(value) and value[i + 1] in "*?":
            out.append(re.escape(value[i + 1]))
            i += 2
            continue
        out.append(".*" if c == "*" else "." if c == "?" else re.escape(c))
        i += 1
    return "".join(out)


class FieldMatcher:
    def __init__(self, key, expected):
        parts = key.split("|")
        self.field, self.mods = parts[0], parts[1:]
        bad = [m for m in self.mods if m not in FIELD_MODS]
        if bad:
            raise UnsupportedRule(f"unsupported modifier(s) {bad} on field {self.field!r}")
        if not self.field:
            raise UnsupportedRule("keyword-only selections are not supported")
        self.require_all = "all" in self.mods
        self.cased = "cased" in self.mods
        self.kind = next((m for m in ("contains", "startswith", "endswith", "re") if m in self.mods), "exact")
        values = expected if isinstance(expected, list) else [expected]
        self.values = values
        flags = 0 if self.cased else re.IGNORECASE
        self.patterns = []
        for v in values:
            if v is None:
                self.patterns.append(None)
                continue
            s = str(v)
            if self.kind == "re":
                self.patterns.append(re.compile(s))
            else:
                core = _wildcard_regex(s)
                core = {"contains": f".*{core}.*", "startswith": f"{core}.*", "endswith": f".*{core}"}.get(self.kind, core)
                self.patterns.append(re.compile(core, flags | re.DOTALL))

    def _one(self, event_value, pattern):
        if pattern is None:
            return event_value is None or event_value == ""
        if event_value is None:
            return False
        text = str(event_value)
        return bool(pattern.search(text) if self.kind == "re" else pattern.fullmatch(text))

    def matches(self, event):
        actual = event.get(self.field)
        results = (self._one(actual, p) for p in self.patterns)
        return all(results) if self.require_all else any(results)


class Selection:
    def __init__(self, name, spec):
        self.name = name
        maps = spec if isinstance(spec, list) else [spec]
        if not all(isinstance(m, dict) for m in maps):
            raise UnsupportedRule(f"selection {name!r}: keyword-only selections are not supported")
        self.alternatives = [[FieldMatcher(k, v) for k, v in m.items()] for m in maps]

    def matches(self, event):
        return any(all(f.matches(event) for f in alt) for alt in self.alternatives)


# ---------- condition parser ----------

TOKEN = re.compile(r"\(|\)|[^\s()]+")


class Condition:
    def __init__(self, text, selections):
        if "|" in text:
            raise UnsupportedRule("aggregation conditions (count, near, ...) are not supported")
        self.selections = selections
        self.tokens = TOKEN.findall(text)
        self.pos = 0
        self.tree = self._or()
        if self.pos != len(self.tokens):
            raise UnsupportedRule(f"cannot parse condition near {self.tokens[self.pos]!r}")

    def _peek(self):
        return self.tokens[self.pos].lower() if self.pos < len(self.tokens) else None

    def _take(self):
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def _or(self):
        node = self._and()
        while self._peek() == "or":
            self._take()
            node = ("or", node, self._and())
        return node

    def _and(self):
        node = self._not()
        while self._peek() == "and":
            self._take()
            node = ("and", node, self._not())
        return node

    def _not(self):
        if self._peek() == "not":
            self._take()
            return ("not", self._not())
        return self._atom()

    def _atom(self):
        tok = self._peek()
        if tok is None:
            raise UnsupportedRule("condition ends unexpectedly")
        if tok == "(":
            self._take()
            node = self._or()
            if self._peek() != ")":
                raise UnsupportedRule("missing closing parenthesis")
            self._take()
            return node
        if tok in ("1", "all") and self.pos + 2 < len(self.tokens) and self.tokens[self.pos + 1].lower() == "of":
            quant = self._take().lower()
            self._take()
            pattern = self._take()
            names = list(self.selections) if pattern.lower() == "them" else fnmatch.filter(self.selections, pattern)
            if not names:
                raise UnsupportedRule(f"'{quant} of {pattern}' matches no selection")
            return ("any" if quant == "1" else "allof", names)
        name = self._take()
        if name not in self.selections:
            raise UnsupportedRule(f"condition refers to unknown selection {name!r}")
        return ("sel", name)

    def evaluate(self, event, node=None):
        node = node or self.tree
        kind = node[0]
        if kind == "sel":
            return self.selections[node[1]].matches(event)
        if kind == "not":
            return not self.evaluate(event, node[1])
        if kind == "and":
            return self.evaluate(event, node[1]) and self.evaluate(event, node[2])
        if kind == "or":
            return self.evaluate(event, node[1]) or self.evaluate(event, node[2])
        results = (self.selections[n].matches(event) for n in node[1])
        return any(results) if kind == "any" else all(results)


# ---------- rules ----------

def mitre_from_tags(tags):
    found = []
    for tag in tags or []:
        m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", str(tag).lower())
        if m:
            found.append(m.group(1).upper())
    return found


class Rule:
    def __init__(self, data, source="<memory>"):
        self.source = source
        self.data = data
        for key in ("title", "id", "logsource", "detection", "level"):
            if key not in data:
                raise UnsupportedRule(f"{source}: missing required field {key!r}")
        self.id, self.title, self.level = data["id"], data["title"], data["level"]
        self.tags = data.get("tags", [])
        self.mitre = mitre_from_tags(self.tags)
        category = data["logsource"].get("category")
        if category and category not in CATEGORY_EVENT_IDS:
            raise UnsupportedRule(f"{source}: unsupported logsource category {category!r}")
        self.event_ids = CATEGORY_EVENT_IDS.get(category)
        det = dict(data["detection"])
        cond = det.pop("condition", None)
        det.pop("timeframe", None)
        if not isinstance(cond, str):
            raise UnsupportedRule(f"{source}: condition must be a single string")
        selections = {name: Selection(name, spec) for name, spec in det.items()}
        self.condition = Condition(cond, selections)

    def matches(self, event):
        if self.event_ids is not None:
            try:
                if int(event.get("EventID", -1)) not in self.event_ids:
                    return False
            except (TypeError, ValueError):
                return False
        return self.condition.evaluate(event)


def load_rules(path="rules/sigma"):
    p = Path(path)
    files = sorted(p.glob("*.y*ml")) if p.is_dir() else [p]
    rules = []
    for f in files:
        try:
            data = yaml.safe_load(f.read_text())
        except yaml.YAMLError as e:
            raise UnsupportedRule(f"{f}: invalid YAML: {e}")
        rules.append(Rule(data, str(f)))
    return rules


def evaluate(rules, events):
    """Return one alert per (rule, event) match, in event order."""
    alerts = []
    for i, event in enumerate(events):
        for rule in rules:
            if rule.matches(event):
                alerts.append(dict(rule_id=rule.id, rule=rule.title, level=rule.level, mitre=rule.mitre,
                                   event_index=i, time=event.get("UtcTime"), host=event.get("Computer"), event=event))
    return alerts


def read_jsonl(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("events")
    ap.add_argument("--rules", default="rules/sigma")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    rules, events = load_rules(args.rules), read_jsonl(args.events)
    alerts = evaluate(rules, events)
    if args.json:
        print(json.dumps(alerts, indent=2))
        return
    order = {lvl: i for i, lvl in enumerate(reversed(LEVELS))}
    for a in sorted(alerts, key=lambda a: (order.get(a["level"], 9), a["event_index"])):
        ev = a["event"]
        detail = (ev.get("CommandLine") or ev.get("TargetObject") or ev.get("TargetImage") or "")[:70]
        print(f"{a['level']:8} {a['time'] or '-':23} {a['rule'][:38]:38} {','.join(a['mitre']):22} {detail}")
    print(f"\n{len(alerts)} alert(s) from {len(events)} events using {len(rules)} rules", file=sys.stderr)


if __name__ == "__main__":
    main()
