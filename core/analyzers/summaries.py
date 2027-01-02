"""One level of interprocedural taint for codewatch's own Semgrep taint rules.

Semgrep OSS follows data within a function only, so `load_css(request.args["css"])` is missed when the file read
happens inside load_css. Two passes close that gap:

1. Each taint rule runs with the parameters of every named function as its sources. A hit means that parameter
   reaches the rule's sink inside the function (sanitizers still apply): a summary (function, parameter).
2. The rules run again with each summarised call as an extra sink for that argument: `load_css(<arg>)`.

Pass 1 repeats with the summarised calls as sinks too, so a wrapper that hands its parameter to load_css is
summarised as well, up to MAX_DEPTH calls deep.

Data also comes out of helpers: `def get_param(name): return request.args.get(name)`. A third pass runs each
rule with `return` as the sink to find functions that return request data (returners), and the final rules get a
variant whose sources are calls to them. Returners repeat up to MAX_DEPTH like summaries, and a value looked up
by the request data (a model fetched by id, a decoded token) isn't returned request data.

Data also waits in object fields: `self.term = request.GET["q"]` in one method, `os.system("grep " + self.term)`
in another. The returner pass's first scan also runs each rule with stores to `self.x`/`this.x` as the sink, and
the final rules get a variant whose sources are reads of those fields, kept only in the file that stores them.

Semgrep taints whatever a call returns when an argument is tainted. For the project's own Python functions the
same first scan finds which ones can return a parameter (params as sources, `return` as the sink); a function
that can't, isn't summarised and doesn't return request data itself is a sanitizer: the variable its result is
assigned to is clean (`return_url = self.get_return_to(request.POST)`, which returns the value only inside
`if self.is_safe_url(...)`).

A call only counts where the function is visible: in the file that defines it, or in a file that imports it or
its module, so same-named functions elsewhere don't connect.
"""
import ast
import builtins
import copy
import functools
import json
import re
from pathlib import Path

from .base import python_tree

PARAM, VALUE, FUNC, VIA_FUNC, PT_ARG = "$PARAM", "$VALUE", "$FUNC", "$VIA_FUNC", "$PT_ARG"
SANITIZERS = "pattern-sanitizers"
SUMMARY_SUFFIX = ".params"
VIA_SUFFIX = ".via"
VIA_RE = re.compile(r"\[via (\w+)\(\)\]$")
RETURNS_SUFFIX = ".returns"
FROM_SUFFIX = ".from"
FROM_RE = re.compile(r"\[from (\w+)\(\)\]$")
PASSES_SUFFIX = ".passes"
FIELDS_SUFFIX = ".fields"
FIELD_SUFFIX = ".field"
FIELD_RE = re.compile(r"\[field (\w+)\]$")
# Keyword via-sinks match any summarised function called with any summarised keyword; the message carries the pair
# so a call passing one function's keyword to another (f(name=x) when only g's name is summarised) is dropped.
KEYWORD_MARK = " {keyword $VIA_FUNC $VIA_KW}"
KEYWORD_RE = re.compile(r" \{keyword (\S+) (\S+)\}")
MAX_DEPTH = 3
JS_LANGUAGES = {"javascript", "typescript"}
RECEIVERS = {"self", "cls"}

PYTHON_PARAM_SOURCES = [
    {"patterns": [{"pattern-either": [{"pattern-inside": "def $FUNC(..., $PARAM, ...):\n  ...\n"},
                                      {"pattern-inside": "async def $FUNC(..., $PARAM, ...):\n  ...\n"}]},
                  {"pattern": PARAM},
                  {"metavariable-regex": {"metavariable": PARAM, "regex": "^(?!(self|cls)$)\\w+$"}}]},
]
JS_PARAM_SOURCES = [
    {"patterns": [{"pattern-either": [
        {"pattern-inside": "function $FUNC(..., $PARAM, ...) { ... }"},
        {"pattern-inside": "const $FUNC = (..., $PARAM, ...) => { ... }"},
        {"pattern-inside": "const $FUNC = (..., $PARAM, ...) => $BODY"},
        {"pattern-inside": "const $FUNC = function (..., $PARAM, ...) { ... }"},
        {"pattern-inside": "class $CLASS { ... $FUNC(..., $PARAM, ...) { ... } ... }"},
        {"pattern-inside": "$OBJ.$FUNC = (..., $PARAM, ...) => { ... }"},
        {"pattern-inside": "$OBJ.$FUNC = function (..., $PARAM, ...) { ... }"},
    ]}, {"pattern": PARAM}]},
]

# A view returns a response, not data, even when another view returns its result.
ROUTE_DECORATORS = ("route", "get", "post", "put", "patch", "delete", "api_route", "websocket")
# Class-based handlers (Django's View.get, a Nest controller's get) also return responses, and their names are
# everyone's: requests.get(...) isn't a call to one.
HANDLER_NAMES = {*ROUTE_DECORATORS, "head", "options", "dispatch", "handle", "handler", "render", "__call__"}
# A Python function named like a builtin is a method (DRF's ViewSet.list, taiga): a bare list(...) call is the builtin.
PYTHON_BUILTINS = {name for name in dir(builtins) if not name.startswith("_")}
RESPONSE_CALL_RE = (r"^(?!([\w.]+\.)?(\w*Response|Ok|Created|Accepted|NoContent|BadRequest|NotFound|Forbidden|Unauthorized"
                    r"|jsonify|render|render_template|redirect|HttpResponse\w*)\()")
PYTHON_RETURN_SINKS = [
    {"patterns": [{"pattern-either": [{"pattern-inside": "def $FUNC(...):\n  ...\n"},
                                      {"pattern-inside": "async def $FUNC(...):\n  ...\n"}]},
                  *({"pattern-not-inside": f"@$APP.{d}(...)\n{a}def $FUNC(...):\n  ...\n"}
                    for d in ROUTE_DECORATORS for a in ("", "async ")),
                  {"pattern": "return $VALUE"},
                  # A view's response (DRF's Response(...), taiga's response.Ok(...)) is for the client, not data
                  # for a caller.
                  {"metavariable-regex": {"metavariable": VALUE, "regex": RESPONSE_CALL_RE}},
                  {"focus-metavariable": VALUE}]},
]
JS_RETURN_SINKS = [
    {"patterns": [{"pattern-either": [
        {"pattern-inside": "function $FUNC(...) { ... }"},
        {"pattern-inside": "const $FUNC = (...) => { ... }"},
        {"pattern-inside": "const $FUNC = function (...) { ... }"},
        {"pattern-inside": "$FUNC(...) { ... }"},
        {"pattern-inside": "$OBJ.$FUNC = (...) => { ... }"},
        {"pattern-inside": "$OBJ.$FUNC = function (...) { ... }"},
    ]},
        # A Koa/Express handler (last parameter `next`) returns the response's promise, not data for its caller
        # (outline: `return renderShare(ctx, next)` passing one route on to another).
        {"pattern-not-inside": "function $FUNC(..., next) { ... }"},
        {"pattern-not-inside": "const $FUNC = (..., next) => { ... }"},
        {"pattern-not-inside": "$FUNC(..., next) { ... }"},
        {"pattern": "return $VALUE;"}, {"focus-metavariable": VALUE}]},
]
LOOKUP_RESULT_MARK = "(get|fetch|load|find|lookup)_(?!"
JS_LOOKUP_RESULT_MARK = "(get|fetch|load|find|lookup)(?!("
# What a helper looks up with the request data (a user by token, a row by id) is stored data, not the request's.
LOOKUP_SANITIZER = {"patterns": [
    {"pattern-either": [{"pattern": "$F(...)"}, {"pattern": "await $F(...)"}]},
    {"metavariable-regex": {"metavariable": "$F", "regex": (
        "(?is)(.*\\.(objects|query|session|db|repo|repository|manager|collection|model)\\.\\w+"
        # An ORM query run to its row: manager.only(...).filter(id=x).first() (paperless-ngx).
        "|.*\\.(only|filter|filter_by|exclude|where|select_related|prefetch_related|order_by)\\(.*\\)"
        "\\.(first|last|get|one|one_or_none|scalar_one_or_none|first_or_404|get_or_404)"
        "|(.*\\.)?(get_object_or_404|get_list_or_404|first_or_404|get_or_404|find\\w*|load\\w*|fetch\\w*"
        "|lookup\\w*|decode\\w*|verify\\w*|authenticate\\w*|get_user\\w*|get_current_user\\w*))$")}},
]}
# The same in JavaScript's names: a camelCase loader (WIKI.models.pages.getPage({ id }), Repo.findOne(...)) other
# than one named for request data (getQuery, getParam), or any method of a model or store
# (WIKI.models.feedback.boardOfIdea(...), db.users.byId(...)). So wiki.js's loadIdea(req, reply), which returns the
# page and board it looked up, isn't a returner of request data, while getParam(req) { return req.query.x } is.
JS_LOOKUP_SANITIZER = {"patterns": [
    {"pattern-either": [{"pattern": "$F(...)"}, {"pattern": "await $F(...)"}]},
    {"metavariable-regex": {"metavariable": "$F", "regex": (
        "(?s)^(?!(req|request|ctx|ctx\\.request|context\\.req|reply|res|response)\\.)"
        "(([\\w$]+\\.)*_?(get|fetch|load|find|lookup)(?!(Json|Data|Params?|Args?|Query|Queries|Headers?|Cookies?|Body"
        "|Form|Fields?|Values?|Inputs?|Text|Str|String|Url|Uri|Path|File|Filename|Name|Key|Id|Var|Env|Config|Setting"
        "|Content|Request|Req|Payload|Redirect|Next|Return|Target|Dest|Destination|Location|Callback|Referr?er|Host"
        "|Origin)([A-Z]|$))[A-Z][\\w$]*"
        "|([\\w$]+\\.)*(models?|db|database|repo|repository|repositories|store|collection|collections|prisma)"
        "(\\.[\\w$]+){1,2})$")}},
]}


def taint_rules(rules):
    """Taint rules that follow data across calls. A rule whose sources aren't request data (a stack trace, a
    file name) sets metadata `interprocedural: false`: a parameter reaching its sink says nothing about them."""
    return [r for r in rules if r.get("mode") == "taint" and r.get("metadata", {}).get("interprocedural", True)]


def is_js(rule):
    return bool(JS_LANGUAGES & set(rule.get("languages", [])))


def summary_rules(rules, summaries=None, base=True, receivers=None):
    """Pass 1: every taint rule with function parameters as sources, reporting "function|parameter|callee".

    With summaries, only the summarised rules, and calls to the summarised functions are sinks as well (the callee
    names which one was reached, so parse_summaries can check it is visible). Without base, those calls are the
    only sinks: a deeper pass given just the summaries the last one added finds only what they add."""
    out = []
    for rule in taint_rules(rules):
        found = (summaries or {}).get(rule["id"])
        # Listed with no summaries left is still asked about: resummarise's kept can empty a rule (PostHog
        # GHSA-jrwm's only SSRF summary was the stale one).
        if summaries is not None and rule["id"] not in summaries:
            continue
        variant = copy.deepcopy(rule)
        variant["id"] = rule["id"] + SUMMARY_SUFFIX
        variant["message"] = "$FUNC|$PARAM|$VIA_FUNC|$VIA_KW"
        variant["pattern-sources"] = copy.deepcopy(JS_PARAM_SOURCES if is_js(rule) else PYTHON_PARAM_SOURCES)
        if found:
            variant["pattern-sinks"] = (rule["pattern-sinks"] if base else []) + via_sinks(found, is_js(rule), receivers)
            unshielded(variant, found)
        out.append(variant)
    return out


@functools.lru_cache(maxsize=32)
def python_functions(text):
    """{name: [(def node, defined directly in a class)]}, parsed once per file: pass 1 can report thousands of
    hits in one large module."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return {}
    functions = {}
    for parent in ast.walk(tree):
        for node in ast.iter_child_nodes(parent):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions.setdefault(node.name, []).append((node, isinstance(parent, ast.ClassDef)))
    return functions


def innermost_def(defs, line):
    """(def, in a class) of the innermost of defs around line, or None."""
    around = [(node, in_class) for node, in_class in defs if node.lineno <= line <= (node.end_lineno or node.lineno)]
    return max(around, key=lambda d: d[0].lineno, default=None)


def python_signature(text, func, line):
    """(positional index or None, is_method) of the parameters of the def named func around line."""
    best = innermost_def(python_functions(text).get(func, ()), line)
    if best is None:
        return None
    node, in_class = best
    positional = [a.arg for a in node.args.posonlyargs + node.args.args]
    method = in_class and bool(positional) and positional[0] in RECEIVERS
    return positional[1:] if method else positional, [a.arg for a in node.args.kwonlyargs], method


# Parameters run to the first ")" but never past the next `function` keyword, or hold one level of parentheses for
# an assignment: no pattern scans past the next header, so a line of unclosed headers is read once, not once per
# header.
JS_HEADER_RES = [
    re.compile(r"\bfunction\b\s*(?:\*\s*)?(?P<name>\w+)\s*(?:<[^<>]*>\s*)?\((?P<params>(?:[^)f]|f(?!unction\b))*)\)"),
    re.compile(r"\b(?P<name>\w+)\s*=\s*(async\s+)?(function\s*)?\((?P<params>[^()]*(?:\([^()]*\)[^()]*)*)\)"),
    re.compile(r"^\s*(public\s+|private\s+|protected\s+|static\s+|async\s+)*(?P<name>\w+)\s*(?:<[^>]*>\s*)?\((?P<params>[^)]*)\)[^;]*\{"),
]


def js_param_name(param):
    param = param.strip()
    if not param or param[0] in "{[" or param.startswith("..."):
        return None
    return re.split(r"[?:=\s]", param, maxsplit=1)[0]


def js_signature(text, func, line):
    """Parameters of the nearest header for func at or above line (single-line headers only)."""
    lines = text.splitlines()
    for i in range(min(line, len(lines)) - 1, -1, -1):
        for header in JS_HEADER_RES:
            if (m := header.search(lines[i])) and m.group("name") == func:
                params = [js_param_name(p) for p in m.group("params").split(",")]
                return params, [], False
    return None


def callee_visible(path, func, said, read_text):
    """A result reached through a summarised callee counts only where that callee is visible from path, for a
    keyword it names. said: (callee, keyword, the rule's known summaries)."""
    callee, keyword, rule_known = said
    if not keyword_summarised(callee, keyword, rule_known):
        return False
    defining = {s[4] for s in rule_known if s[0] == callee}
    return callee != func and bool(defining) and visible(path, defining, read_text)


def summary_entry(path, line, func, param, read_text):
    """(function, positional index or None, parameter, is_method, path) when param is a parameter of the def
    named func around line, else None."""
    text = read_text(path)
    signature = None if text is None else (python_signature if path.endswith(".py") else js_signature)(text, func, line)
    if signature is None:
        return None
    positional, keyword_only, method = signature
    if param not in positional and param not in keyword_only:
        return None
    return func, positional.index(param) if param in positional else None, param, method, path


def parse_summaries(results, read_text, known=None, hits=None):
    """{rule id: {(function, positional index or None, parameter, is_method, defining path)}} from pass 1.

    known: the summaries the pass used as sinks; a hit on one counts only where that callee is visible.
    hits: collects (rule id, path, line, function, parameter) for each accepted result."""
    summaries = {}
    for check_id, path, line, message in results:
        func, param, callee, keyword = [*message.split("|"), "", "", ""][:4]
        rule_id = check_id.removesuffix(SUMMARY_SUFFIX)
        if not func or not param or (callee and not callee.startswith("$") and not callee_visible(
                path, func, (callee, keyword, (known or {}).get(rule_id, ())), read_text)):
            continue
        entry = summary_entry(path, line, func, param, read_text)
        if entry is None:
            continue
        summaries.setdefault(rule_id, set()).add(entry)
        if hits is not None:
            hits.append((rule_id, path, line, func, param))
    return summaries


NAME_RE = re.compile(r"[A-Za-z_$][\w$]*")
DEFINITION_RE = re.compile(r"\b(?:def|class|function(?:\s*\*)?)\s+$")
DEFINITION_REACH = 64
NOT_A_USE_RE = re.compile(r"^\s*(#|//|\*|/\*)|module\.exports|\bexports\.|^\s*export\s*\{|__all__")


def referenced_names(files):
    """Names used somewhere other than their own definition, an export list or a comment: a function whose name
    is never used has no caller in the project, so whatever reaches its parameters comes from outside."""
    used = set()
    for path, text in files:
        js = not path.endswith(".py")
        for line in text.splitlines():
            if NOT_A_USE_RE.search(line):
                continue
            # Positions rather than slices of the line: minified bundles have lines of 100k characters and
            # thousands of names each, and copying the line per name is quadratic.
            for match in NAME_RE.finditer(line):
                start, end = match.span()
                if (DEFINITION_RE.search(line, max(0, start - DEFINITION_REACH), start)
                        or (js and js_definition(line, start, end))):
                    continue
                used.add(match.group())
    return used


JS_ASSIGNED_FUNCTION_RE = re.compile(r"\s*[:=]\s*(async\s+)?(function\b|\([^)]*\)\s*=>|\w+\s*=>)")
JS_MODIFIERS_RE = re.compile(r"\s*((public|private|protected|static|async)\s+)*")
JS_METHOD_HEADER_RE = re.compile(r"\s*\([^)]*\)[^;]*\{\s*$")


def js_definition(line, start, end):
    """line[start:end] is defined here: `name = (...) =>`, `name: function`, or a class method header
    `name(...) {` at the start of the line."""
    if JS_ASSIGNED_FUNCTION_RE.match(line, end):
        return True
    return bool(JS_MODIFIERS_RE.fullmatch(line, 0, start) and JS_METHOD_HEADER_RE.match(line, end))


def callees(method, js):
    receivers = ["this"] if js else sorted(RECEIVERS)
    return [f"{r}.$VIA_FUNC" for r in receivers] if method else [VIA_FUNC, "$MODULE.$VIA_FUNC"]


# A method summarised in one class is also reached through other receivers (`store.load_run(run_id)` with store a
# SwarmStore, Vibe-Trading GHSA-mjrq), but only where the calling file imports the defining module (visible()), and
# not for names every library object has: `form.save(x)` or `cache.get(x)` isn't a call to the project's save/get.
GENERIC_METHODS = PYTHON_BUILTINS | HANDLER_NAMES | {
    name for kind in (dict, list, str, bytes, set, frozenset) for name in dir(kind) if not name.startswith("_")} | {
    "add", "all", "apply", "call", "clean", "close", "commit", "connect", "create", "decode", "delete", "dump",
    "dumps", "emit", "encode", "execute", "exists", "fetch", "filter", "first", "flush", "load", "loads", "open",
    "parse", "patch", "post", "process", "put", "query", "read", "remove", "run", "save", "send", "set", "start",
    "stop", "submit", "update", "validate", "write"}
OTHER_RECEIVER = {"metavariable-regex": {"metavariable": "$OBJ", "regex": "^(?!(self|cls)$)"}}


def other_receiver_methods(found):
    """Summarised Python methods that a call on another object may reach."""
    return {f for f, _index, _param, method, _path in found if method and f not in GENERIC_METHODS}


def constructed_class(value, classes):
    """The project class a value is made from: `Class(...)`, `module.Class(...)`, or one side of `x or Class()` /
    `a if c else Class()` (Vibe-Trading: self._memory = memory or PersistentMemory())."""
    if isinstance(value, ast.Call):
        name = value.func.attr if isinstance(value.func, ast.Attribute) else getattr(value.func, "id", None)
        return name if name in classes else None
    parts = value.values if isinstance(value, ast.BoolOp) else (
        [value.body, value.orelse] if isinstance(value, ast.IfExp) else [])
    return next((c for part in parts if (c := constructed_class(part, classes))), None)


def receiver_text(target):
    """`name` or `self.field` as written, or None for anything else."""
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id in RECEIVERS:
        return f"{target.value.id}.{target.attr}"
    return None


def generic_methods(trees):
    """{class: {(generic-named method, defining path)}} for the project's classes."""
    methods = {}
    for path, tree in trees.items():
        for node in (n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)):
            methods.setdefault(node.name, set()).update(
                (item.name, path) for item in node.body
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name in GENERIC_METHODS)
    return {cls: found for cls, found in methods.items() if found}


def instance_receivers(node, classes):
    """(class, [receivers]) for `x = Class(...)` or `self.x: T = Class(...)` of one of classes, else None."""
    if not isinstance(node, (ast.Assign, ast.AnnAssign)) or node.value is None:
        return None
    cls = constructed_class(node.value, classes)
    if not cls:
        return None
    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
    return cls, [text for target in targets if (text := receiver_text(target)) and text not in RECEIVERS]


def typed_receivers(texts):
    """{(method, defining path): receivers} for the generic-named methods of the project's classes (GENERIC_METHODS:
    `get`, `add`, `save`), and the variables and self fields assigned an instance of that class anywhere in texts
    ({path: source}). A call on one of them reaches the project's method, not a library's: taiga's
    `self._client = JiraClient(...)` then `self._client.get(url)`, Vibe-Trading's `self._memory.add(...)`
    (GHSA-3j25). By name across files, so visible() still decides whether the calling file can reach it."""
    trees = {path: tree for path, text in texts.items() if (tree := python_tree(text)) is not None}
    methods = generic_methods(trees)
    if not methods:
        return {}
    by_class = class_receivers(trees, methods)
    return {key: receivers for cls, receivers in by_class.items() for key in methods[cls]}


def class_receivers(trees, classes):
    """{class: receivers assigned an instance of it}."""
    by_class = {}
    for found in (instance_receivers(node, classes) for tree in trees.values() for node in ast.walk(tree)):
        if found and found[1]:
            by_class.setdefault(found[0], set()).update(found[1])
    return by_class


def typed_receiver_sinks(found, receivers):
    """Sinks for calls to summarised generic-named methods through a receiver typed as their class."""
    sinks = []
    for func, index, param, method, path in sorted(found, key=str):
        names = receivers.get((func, path)) if method else None
        if not names:
            continue
        shape = [{"metavariable-regex": {"metavariable": "$OBJ", "regex": regex}} for regex in name_regexes(names)]
        named = {"metavariable-regex": {"metavariable": VIA_FUNC, "regex": f"^{re.escape(func)}$"}}
        if index is not None:
            call = "$OBJ.$VIA_FUNC(" + "".join(f"$A{i}, " for i in range(index)) + "$ARG, ...)"
            sinks += [{"patterns": [{"pattern": call}, s, named, {"focus-metavariable": "$ARG"}]} for s in shape]
        keyword = {"metavariable-regex": {"metavariable": "$VIA_KW", "regex": f"^{re.escape(param)}$"}}
        sinks += [{"patterns": [{"pattern": "$OBJ.$VIA_FUNC(..., $VIA_KW=$ARG, ...)"}, s, named, keyword,
                                {"focus-metavariable": "$ARG"}]} for s in shape]
    return sinks


def call_patterns(index, method, js):
    """Semgrep patterns for a call passing $ARG at that position; $VIA_FUNC binds the name."""
    if index is None:
        return []
    before = "".join(f"$A{i}, " for i in range(index))
    return [f"{callee}({before}$ARG, ...)" for callee in callees(method, js)]


NAME_BATCH = 400


def name_regexes(names):
    """Anchored alternations of names, NAME_BATCH at a time: Semgrep's regex engine rejects one listing
    a large project's thousands of functions."""
    names = sorted(names)
    return [f"^({'|'.join(map(re.escape, names[i:i + NAME_BATCH]))})$"
            for i in range(0, len(names), NAME_BATCH)]


FOCUS_ARG = {"focus-metavariable": "$ARG"}


def via_func(regex):
    return {"metavariable-regex": {"metavariable": VIA_FUNC, "regex": regex}}


def via_keyword(regex):
    return {"metavariable-regex": {"metavariable": "$VIA_KW", "regex": regex}}


def positional_call(index):
    return "$OBJ.$VIA_FUNC(" + "".join(f"$A{i}, " for i in range(index)) + "$ARG, ...)"


# A fixed string carries no request data, but Semgrep taints everything inside a source, its own arguments too: in
# `url.searchParams.get("id")` the "id" reached ccglass's Store.get(id), a method named like the request's reader.
NOT_LITERAL_ARG = {"metavariable-regex": {
    "metavariable": "$ARG", "regex": r"""^(?!("[^"]*"|'[^']*'|`[^`$]*`)$)"""}}


def call_shape_sinks(found, js):
    """A sink per call shape (plain, module or receiver call with the argument at a position), naming every function
    called that way."""
    callers = {}
    for func, index, _param, method, _path in found:
        for pattern in call_patterns(index, method, js):
            callers.setdefault(pattern, set()).add(func)
    literal = [NOT_LITERAL_ARG] if js else []
    return [{"patterns": [{"pattern": pattern}, via_func(regex), *literal, FOCUS_ARG]}
            for pattern, funcs in sorted(callers.items()) for regex in name_regexes(funcs)]


def by_position(found, funcs):
    """{argument position: functions among funcs summarised at it}."""
    positional = {}
    for func, index, _param, _method, _path in found:
        if func in funcs and index is not None:
            positional.setdefault(index, set()).add(func)
    return positional


def other_receiver_sinks(found):
    """Calls on another object to summarised methods with names no library object has, positional and keyword."""
    others = other_receiver_methods(found)
    if not others:
        return []
    sinks = [{"patterns": [{"pattern": positional_call(index)}, OTHER_RECEIVER, via_func(regex), FOCUS_ARG]}
             for index, funcs in sorted(by_position(found, others).items()) for regex in name_regexes(funcs)]
    params = {p for f, _index, p, m, _path in found if m and f in others}
    return sinks + [{"patterns": [{"pattern": "$OBJ.$VIA_FUNC(..., $VIA_KW=$ARG, ...)"}, OTHER_RECEIVER,
                                  via_func(func_regex), via_keyword(param_regex), FOCUS_ARG]}
                    for func_regex in name_regexes(others) for param_regex in name_regexes(params)]


def keyword_sinks(found):
    """One sink per kind of callee (function or method) for keyword arguments, naming every summarised function
    and keyword of that kind (see KEYWORD_MARK)."""
    sinks = []
    for method in (False, True):
        funcs = {f for f, _index, _param, m, _path in found if m == method}
        params = {p for _f, _index, p, m, _path in found if m == method}
        sinks += [{"patterns": [
            {"pattern-either": [{"pattern": f"{c}(..., $VIA_KW=$ARG, ...)"} for c in callees(method, False)]},
            via_func(func_regex), via_keyword(param_regex), FOCUS_ARG,
        ]} for func_regex in name_regexes(funcs) for param_regex in name_regexes(params)]
    return sinks


def via_sinks(found, js, receivers=None):
    """One sink per call shape, naming every function called that way: a sink per function made Semgrep match
    thousands of patterns in a large project. Python keyword arguments get one sink per kind of callee, naming every
    summarised function and keyword (see KEYWORD_MARK)."""
    sinks = call_shape_sinks(found, js)
    if js:
        return sinks
    return (sinks + typed_receiver_sinks(found, receivers or {}) + other_receiver_sinks(found)
            + keyword_sinks(found))


def keyword_summarised(callee, keyword, found):
    """A via-sink's call passes a summarised parameter: always for a positional one or a result from another sink
    ($VIA_KW or $VIA_FUNC unbound), and for a keyword only when that function's summary names it."""
    if not keyword or keyword.startswith("$") or not callee or callee.startswith("$"):
        return True
    return any(s[0] == callee and s[2] == keyword for s in found)


def split_keyword(message):
    """(message without KEYWORD_MARK, callee, keyword) for a final-pass result."""
    match = KEYWORD_RE.search(message)
    if not match:
        return message, "", ""
    return message[:match.start()] + message[match.end():], match.group(1), match.group(2)


def added(before, after):
    """{rule: entries of after that before lacks}, for the rules that gained some."""
    return {rule: new for rule, found in after.items() if (new := found - before.get(rule, set()))}


def merge(summaries, more):
    """summaries plus more; None when more adds nothing."""
    merged = {rule: set(found) for rule, found in summaries.items()}
    for rule, found in more.items():
        merged.setdefault(rule, set()).update(found)
    return None if merged == summaries else merged


# Names the rules' sanitizers trust as checks (`known-safe`, the guards: validate_url, is_safe, sanitize_path...).
CHECK_NAME_RE = re.compile(r"(?i)^_?(get_|make_|to_|is_?|check_?|can_?)?\w{0,30}"
                           r"(safe|valid|saniti[sz]|clean|allow|permit|trust|whitelist|escape)")


def unshielded(variant, found):
    """The variant with its sanitizers no longer trusting, by name, a summarised function that passes a parameter
    to the rule's sink. Semgrep clears everything inside a sanitized call, so `validate_credentials(subdomain=s)`,
    PostHog's check that is itself the outbound request (GHSA-jrwm), hid its own via-sink. Only names a sanitizer
    could match are listed, so a project with many summaries doesn't get a pattern-not per function."""
    names = sorted({func for func, *_ in found if CHECK_NAME_RE.match(func)})
    if not names or not variant.get(SANITIZERS):
        return variant
    nots = [{"pattern-not": f"{name}(...)"} for name in names] + [{"pattern-not": f"$OBJ.{name}(...)"} for name in names]
    variant[SANITIZERS] = [{"patterns": [sanitizer, *nots]} for sanitizer in variant[SANITIZERS]]
    return variant


def via_rules(rules, summaries, receivers=None):
    """Pass 2 rules: each summarised taint rule with calls to its functions as extra sinks."""
    out = []
    for rule in taint_rules(rules):
        found = summaries.get(rule["id"])
        if not found:
            continue
        variant = copy.deepcopy(rule)
        variant["id"] = rule["id"] + VIA_SUFFIX
        variant["pattern-sinks"] = via_sinks(found, is_js(rule), receivers)
        variant["message"] = rule["message"].strip() + KEYWORD_MARK + " [via $VIA_FUNC()]"
        out.append(unshielded(variant, found))
    return out


# The module and each name list start with something other than a space, so the spaces around them are read once.
PY_IMPORT_RE = re.compile(
    r"^[ \t]*(?:from[ \t]+(\.*\w[\w.]*|\.+)[ \t]+import[ \t]+([\w.,()*][\w., ()*]*)|import[ \t]+([\w.,][\w., ]*))",
    re.MULTILINE)
JS_IMPORT_RE = re.compile(r"""(?:\bfrom\s+|\brequire\s*\(\s*|\bimport\s*\(\s*)['"](\.{1,2}/[^'"]+)['"]""")
JS_EXTENSIONS = ("", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", "/index.js", "/index.ts")


def plain_modules(plain):
    """The modules of `import a.b as c, d`."""
    return [n.split(" as ")[0].strip() for n in plain.split(",")]


def bare_names(names):
    """The names of `from x import (a as b, c)`."""
    return [n.split(" as ")[0].strip(" ()") for n in names.split(",")]


def relative_files(folder, source, names):
    """The files a relative import (`from ..a import b`) in folder may name."""
    dots = len(source) - len(source.lstrip("."))
    base = source.lstrip(".")
    anchor = folder.parents[dots - 2] if dots > 1 else folder
    prefix = anchor.joinpath(*base.split(".")) if base else anchor
    modules_here = [prefix, *(prefix / n for n in bare_names(names) if n)]
    return [*(f"{m}.py" for m in modules_here), *(f"{m}/__init__.py" for m in modules_here)]


def absolute_modules(match):
    """The modules an absolute import names: its own and, for `from a import b`, a.b too; none for a relative one."""
    source, names, plain = match.groups()
    if plain:
        return plain_modules(plain)
    if source.startswith("."):
        return []
    return [source, *(f"{source}.{n}" for n in bare_names(names) if n and n != "*")]


def python_imports(path, text):
    """Repo-relative files a Python module may import, trying every ancestor folder as an import root."""
    folder = Path(path).parent
    roots = [folder, *folder.parents]
    modules = []
    for match in PY_IMPORT_RE.finditer(text):
        source, names, plain = match.groups()
        if not plain and source.startswith("."):
            yield from relative_files(folder, source, names)
        else:
            modules += absolute_modules(match)
    for module in modules:
        for root in roots:
            target = root.joinpath(*module.split("."))
            yield f"{target}.py"
            yield f"{target}/__init__.py"


def js_imports(path, text):
    folder = Path(path).parent
    for match in JS_IMPORT_RE.finditer(text):
        target = (folder / match.group(1)).as_posix()
        parts = []
        for part in target.split("/"):
            if part == "..":
                if parts:
                    parts.pop()
            elif part not in ("", "."):
                parts.append(part)
        yield from ("/".join(parts) + ext for ext in JS_EXTENSIONS)


def python_absolute_modules(text):
    """Module files a package-qualified absolute import names, relative to whatever folder is its import root:
    `from a.b import c` gives a/b.py, a/b/__init__.py, a/b/c.py and a/b/c/__init__.py."""
    for match in PY_IMPORT_RE.finditer(text):
        # Only a package-qualified name: `import libuser` could be any libuser.py in the project.
        for module in (m for m in absolute_modules(match) if "." in m):
            stem = "/".join(module.split("."))
            yield f"{stem}.py"
            yield f"{stem}/__init__.py"


def python_aliases(texts, names):
    """{alias: name} for `from module import name as alias` of the given function names, in any of texts. PostHog
    imports two `validate_credentials` as `validate_zendesk_credentials` and `validate_vitally_credentials`
    (GHSA-jrwm): the via-sinks list functions by their own name. visible() still requires the importing file to
    import the module that defines the name."""
    aliases = {}
    for tree in filter(None, (python_tree(text) for text in texts if " as " in text)):
        for alias in imported_aliases(tree, names):
            aliases.setdefault(alias.asname, alias.name)
    return aliases


def imported_aliases(tree, names):
    """`from m import name as other` aliases of names in a module."""
    return [a for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) for a in node.names
            if a.asname and a.asname != a.name and a.name in names]


def with_aliases(summaries, aliases):
    """summaries plus, for each Python entry whose function has an alias, the same entry under the alias."""
    if not aliases:
        return summaries
    by_name = {}
    for alias, name in aliases.items():
        by_name.setdefault(name, []).append(alias)
    return {rule: entries | {(alias, *entry[1:]) for entry in entries if entry[4].endswith(".py")
                             for alias in by_name.get(entry[0], ())}
            for rule, entries in summaries.items()}


def realiased(summaries, aliases):
    """summaries with the alias entries made again from their functions' current entries: resummarise can drop a
    parameter from a function (PostHog's validate_credentials no longer passing region) or the function itself."""
    if not aliases:
        return summaries
    return with_aliases({rule: {e for e in entries if e[0] not in aliases} for rule, entries in summaries.items()},
                        aliases)


def visible(path, defining_paths, read_text):
    """The call in path can reach one of the summarised definitions of func: it is in the same file, or the file
    imports the module that defines it. An absolute import also matches a module under another folder of the
    project (a monorepo's packages: Dagster's webserver imports dagster._core.storage from
    python_modules/dagster/dagster/_core/storage, GHSA-q93c)."""
    if path in defining_paths:
        return True
    text = read_text(path) or ""
    imports = python_imports(path, text) if path.endswith(".py") else js_imports(path, text)
    normalised = {Path(p).as_posix().removeprefix("./") for p in imports}
    if normalised & set(defining_paths):
        return True
    if not path.endswith(".py"):
        return False
    modules = set(python_absolute_modules(text))
    return any(defining.endswith(tuple(f"/{m}" for m in modules)) for defining in defining_paths) if modules else False


DOTTED_STRING_RE = re.compile(r"""["']([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+)(?::\w+)?["']""")


def python_string_modules(text):
    """Module files named in a dotted string: what's loaded without an import statement, such as Django's
    MIDDLEWARE and ROOT_URLCONF, include("app.urls"), importlib.import_module("pkg.mod") and entry points
    ("pkg.mod:func"). The string may end in a name inside the module, so its parent is tried too."""
    for match in DOTTED_STRING_RE.finditer(text):
        parts = match.group(1).split(".")
        for stem in ("/".join(parts), "/".join(parts[:-1])):
            if "/" in stem:
                yield f"{stem}.py"
                yield f"{stem}/__init__.py"


def suffix_index(paths):
    """{every path suffix of a Python file ("b.py", "a/b.py", ...): the files ending with it}."""
    by_suffix = {}
    for path in (p for p in paths if p.endswith(".py")):
        parts = path.split("/")
        for k in range(1, len(parts) + 1):
            by_suffix.setdefault("/".join(parts[-k:]), []).append(path)
    return by_suffix


def imported_paths(path, text, by_suffix):
    """The files one file imports, as import_closure resolves them."""
    if not path.endswith(".py"):
        return set(js_imports(path, text))
    targets = {Path(p).as_posix().removeprefix("./") for p in python_imports(path, text)}
    return targets | {d for m in set(python_absolute_modules(text)) | set(python_string_modules(text))
                      for d in by_suffix.get(m, ())}


def import_closure(paths, seeds, read_text):
    """seeds plus every file among paths that they import, transitively, resolved as visible() does (relative and
    every-ancestor-root imports, package-qualified absolute imports under another folder, relative JS imports).
    The summary rounds need only these when findings are scored in seeds alone: a function reached from a seed is
    defined in a file the seed imports, directly or through others (step 64). Modules named in dotted strings
    count as imported (python_string_modules); what this can still miss is code reached by neither, such as a
    method called on an object whose class comes from a module nobody here imports."""
    known = set(paths)
    by_suffix = suffix_index(known)
    found = {s for s in seeds if s in known}
    todo = list(found)
    while todo:
        path = todo.pop()
        for target in (imported_paths(path, read_text(path) or "", by_suffix) & known) - found:
            found.add(target)
            todo.append(target)
    return found


def returner_rules(rules, returners=None, base=True):
    """Pass 3: every taint rule with `return` as its sink, reporting the function that returns request data.

    With returners, calls to them are sources too, so a helper that returns another helper's result is found.
    Without base, those calls are the only sources, and rules with no returners are left out."""
    out = []
    for rule in taint_rules(rules):
        found = (returners or {}).get(rule["id"], ())
        if not base and not found:
            continue
        variant = copy.deepcopy(rule)
        variant["id"] = rule["id"] + RETURNS_SUFFIX
        variant["message"] = FUNC
        variant["pattern-sources"] = (rule["pattern-sources"] if base else []) + from_sources(found, is_js(rule))
        lookup = JS_LOOKUP_SANITIZER if is_js(rule) else LOOKUP_SANITIZER
        variant[SANITIZERS] = [*without_lookup_result(rule), copy.deepcopy(lookup)]
        variant["pattern-sinks"] = copy.deepcopy(JS_RETURN_SINKS if is_js(rule) else PYTHON_RETURN_SINKS)
        out.append(variant)
    return out


def innermost_python_function(text, line):
    """Name of the innermost def around line."""
    best = None
    for name, nodes in python_functions(text).items():
        for node, _ in nodes:
            if node.lineno <= line <= (node.end_lineno or node.lineno) and (best is None or node.lineno > best[1]):
                best = (name, node.lineno)
    return best and best[0]


def parse_returners(results, read_text):
    """{rule id: {(function, defining path)}} from pass 3. A return inside a nested function also binds the outer
    one, so only the innermost Python function counts."""
    returners = {}
    for check_id, path, line, func in results:
        if not func or func.startswith("$") or func in HANDLER_NAMES:
            continue
        if path.endswith(".py"):
            if func in PYTHON_BUILTINS:
                continue
            text = read_text(path)
            if text is None or innermost_python_function(text, line) != func:
                continue
        returners.setdefault(check_id.removesuffix(RETURNS_SUFFIX), set()).add((func, path))
    return returners


def from_sources(found, js):
    """Sources for calls to the returners in found; $RET_FUNC binds the name."""
    names = sorted({func for func, _path in found})
    if not names:
        return []
    receivers = ["this"] if js else sorted(RECEIVERS)
    calls: list[dict] = [{"pattern": c} for c in ("$RET_FUNC(...)", *(f"{r}.$RET_FUNC(...)" for r in receivers))]
    # A module or object named once (services.get_x(), share.perform()), not a chain: Project.objects.create()
    # is Django's, not a view's create() (taiga).
    calls.append({"patterns": [{"pattern": "$MODULE.$RET_FUNC(...)"},
                               {"metavariable-regex": {"metavariable": "$MODULE", "regex": "^\\w+$"}}]})
    # Exact: the call's value is the source, not its arguments. Otherwise a call that is also a summarised
    # function's via-sink matches itself (outline: `X.perform(context)`, one class's perform returning request
    # data and another's passing its argument to a query).
    return [{"patterns": [{"pattern-either": calls},
                          {"metavariable-regex": {"metavariable": "$RET_FUNC", "regex": regex}}], "exact": True}
            for regex in name_regexes(names)]


def from_rules(rules, returners, summaries):
    """Final-pass variants of each rule whose sources are calls to its returners, with the summarised calls as
    sinks too: "[from get_param()]" names the returner so the finding can be checked for visibility."""
    out = []
    for rule in taint_rules(rules):
        found = returners.get(rule["id"])
        if not found:
            continue
        variant = copy.deepcopy(rule)
        variant["id"] = rule["id"] + FROM_SUFFIX
        variant["pattern-sources"] = from_sources(found, is_js(rule))
        # The pass-through sanitizers stay: they never name a returner (clean_functions leaves them out), and a
        # helper that hands nothing back is as clean fed a returner's value as the request's (MobSF GHSA-8m9j at
        # its fix: redirect(get_redirect_url(req)), req from prepare_django_request(request)).
        variant[SANITIZERS] = without_lookup_result(rule, keep_pass_through=True)
        variant["pattern-sinks"] = rule["pattern-sinks"] + via_sinks(summaries.get(rule["id"], ()), is_js(rule))
        variant["message"] = rule["message"].strip() + KEYWORD_MARK + " [from $RET_FUNC()]"
        out.append(variant)
    return out


def without_lookup_result(rule, keep_pass_through=False):
    """The rule's sanitizers minus lookup-result (python-web.yml, javascript-taint.yml) and the pass-through
    sanitizer, which would also clean get_cmd() when get_cmd is a returner: what the returner pass found overrides
    the name."""
    marks = (LOOKUP_RESULT_MARK, JS_LOOKUP_RESULT_MARK) + (() if keep_pass_through else (PASS_THROUGH_MARK,))
    return [s for s in rule.get(SANITIZERS, []) if not any(mark in repr(s) for mark in marks)]


# Not $FIELD: the JS request sources bind that name (req.$FIELD).
FIELD_SINKS = {
    False: [{"patterns": [{"pattern": "self.$STORED_FIELD = $VALUE"}, {"focus-metavariable": VALUE}]}],
    True: [{"patterns": [{"pattern": "this.$STORED_FIELD = $VALUE;"}, {"focus-metavariable": VALUE}]}],
}


def field_rules(rules):
    """Every taint rule with stores to a field of self/this as the sink, reporting the field."""
    out = []
    for rule in taint_rules(rules):
        variant = copy.deepcopy(rule)
        variant["id"] = rule["id"] + FIELDS_SUFFIX
        variant["message"] = "$STORED_FIELD"
        variant["pattern-sinks"] = copy.deepcopy(FIELD_SINKS[is_js(rule)])
        out.append(variant)
    return out


def parse_fields(results):
    """{rule id: {(field, path)}} from field_rules results."""
    fields = {}
    for check_id, path, _line, field in results:
        if field and not field.startswith("$"):
            fields.setdefault(check_id.removesuffix(FIELDS_SUFFIX), set()).add((field, path))
    return fields


def field_variants(rules, fields, summaries):
    """Final-pass variants of each rule whose sources are reads of the fields request data was stored in:
    "[field term]" names the field so the finding can be kept to the file that stores it."""
    out = []
    for rule in taint_rules(rules):
        found = fields.get(rule["id"])
        if not found:
            continue
        names = sorted({field for field, _path in found})
        variant = copy.deepcopy(rule)
        variant["id"] = rule["id"] + FIELD_SUFFIX
        variant["pattern-sources"] = [{"patterns": [
            {"pattern": "this.$STORED_FIELD" if is_js(rule) else "self.$STORED_FIELD"},
            {"metavariable-regex": {"metavariable": "$STORED_FIELD", "regex": regex}},
        ]} for regex in name_regexes(names)]
        variant["pattern-sinks"] = rule["pattern-sinks"] + via_sinks(summaries.get(rule["id"], ()), is_js(rule))
        variant["message"] = rule["message"].strip() + KEYWORD_MARK + " [field $STORED_FIELD]"
        out.append(variant)
    return out


PASS_THROUGH_MARK = "$KEEPS_PARAMS"
# The mark of the argument sanitizers: what a call's own arguments contribute, kept in every variant (cleaning an
# argument inside a returner's call leaves the call itself a source).
ARGUMENT_MARK = "$PT_FUNC"
# Arguments past this position are never cleaned: a sanitizer per position.
MAX_ARGUMENT_POSITION = 6
# Pass-through is a fixpoint: a helper that hands its argument to one that drops it doesn't pass it either
# (paperless-ngx: a view's request goes three helpers deep to a version number). Each round can only remove.
PASS_MAX_ROUNDS = 4


# What with_pass_through's sanitizer matches: a variable assigned from a call, or a call returned (a superset; a
# miss only means a function is never treated as clean). Any receiver: `obj.method(` is asked about too, for
# other_receiver_methods.
ASSIGNED_CALL_RE = re.compile(r"(?:=|\breturn\b)\s*(?:await\s+)?(?:\w+(?:\.\w+)*\.)?(\w+)\s*\(")
# Python only: a call interpolated into an f-string (PostHog GHSA-jrwm: f"{get_base_url(region, subdomain)}users",
# where only subdomain reaches the URL and region is compared). In JavaScript `{` starts every block.
FSTRING_CALL_RE = re.compile(r"\{\s*(?:await\s+)?(?:[\w.]+\.)?(\w+)\s*\(")
# Python only: a call passed straight on as another call's positional argument (munhak-moa GHSA-4q38 at its fix:
# send_file(get_absolute_path(f"./images/{path}")), the helper returning safe_join(...)). A keyword argument is
# already `=`. In JavaScript the same shape is mostly callbacks and chains, and js_functions asks only about calls in
# request-handling files.
ARGUMENT_CALL_RE = re.compile(r"[(,]\s*(?:await\s+)?(?:[\w.]+\.)?(\w+)\s*\(")


def assigned_calls(texts, python=False):
    """Names of functions whose result some code assigns to a variable or returns (or, for Python, puts in an
    f-string or passes straight to another call)."""
    regexes = (ASSIGNED_CALL_RE, FSTRING_CALL_RE, ARGUMENT_CALL_RE) if python else (ASSIGNED_CALL_RE,)
    return {name for text in texts for regex in regexes for name in regex.findall(text)}


# Rules whose pass-through answer uses their own sanitizers rather than those every rule shares: a helper that
# checks containment before returning a path (Dagster GHSA-q93c's get_captured_local_path, Vibe-Trading GHSA-mjrq's
# run_dir at their fixes) hands back nothing for path traversal. One more variant of the pass rules; a variant per
# rule was the slowest part of a large project's scan.
OWN_PASS_RULES = {"codewatch.python.web.path-traversal"}
# A row the ORM has just saved is stored data, as lookup-result says of one read back; pass-through drops
# lookup-result (its names would hide a returner), so a helper returning `Project.objects.create(owner=owner,
# **fields)` handed the whole row back as request data and its key reached a file path (codewatch's own
# create_project, called with fields from the request body). These name no project function.
ORM_CREATED = [{"pattern": f"$MODEL.objects.{method}(...)"} for method in ("create", "get_or_create", "update_or_create")]
PASS_RULE_OWN_KEYS = {"id", "message", "metadata", "severity", "pattern-sources", "pattern-sinks", SANITIZERS}


def common_sanitizers(rules):
    """The sanitizers (lookup-result left out) that every one of rules has."""
    if not rules:
        return []
    sanitizers = [[json.dumps(s, sort_keys=True) for s in without_lookup_result(rule)] for rule in rules]
    return [json.loads(s) for s in sanitizers[0] if all(s in others for others in sanitizers[1:])]


def named_sinks(sinks, names):
    """The sinks, each limited to $FUNC among names (a batch of names per copy)."""
    return [{"patterns": [*sink["patterns"], {"metavariable-regex": {"metavariable": FUNC, "regex": regex}}]}
            for sink in sinks for regex in name_regexes(names)]


def grouped_variants(rules, variant_of):
    """[(variant, [ids of the rules it answers for])]: rules whose variants are alike share one."""
    groups = {}
    for rule in rules:
        variant = variant_of(rule)
        groups.setdefault(json.dumps(variant, sort_keys=True), (variant, []))[1].append(rule["id"])
    return list(groups.values())


def python_pass_variant(rule, common, signatures, passes):
    """A rule's part of a pass rule: its own keys gone, the common sanitizers (or its own, for OWN_PASS_RULES),
    ORM_CREATED and, with passes, argument_sanitizers."""
    variant = {k: v for k, v in rule.items() if k not in PASS_RULE_OWN_KEYS}
    variant[SANITIZERS] = copy.deepcopy(
        without_lookup_result(rule) if rule["id"] in OWN_PASS_RULES else common) + copy.deepcopy(ORM_CREATED)
    if passes is not None:
        variant[SANITIZERS] += argument_sanitizers(
            signatures, passing_parameters(passes.get(rule["id"], ())), PYTHON_BUILTINS | HANDLER_NAMES,
            mixed_only=False)
    return variant


def pass_rules(rules, names, signatures=None, passes=None):
    """Python taint rules with function parameters as sources and `return` as the sink: which parameters of names
    can be handed back (under the rule's sanitizers). Only the functions whose result is assigned or returned need
    an answer; every function in a large project meant tens of thousands of results for Semgrep to write out.

    With passes from the last round, the arguments its functions don't hand back are clean (argument_sanitizers)."""
    if not names:
        return []
    sinks = named_sinks(PYTHON_RETURN_SINKS, names)
    # Sources and sinks are the same for every rule, so rules alike in the rest (propagators) give the same answer:
    # one variant per such group, its message naming the rules it answers for. Only the sanitizers every rule has
    # count (a parameter handed back under fewer is still handed back): a group per rule's own sanitizers made
    # eleven variants, the slowest part of a large project's scan (paperless-ngx).
    python = [rule for rule in taint_rules(rules) if not is_js(rule)]
    common = common_sanitizers([rule for rule in python if rule["id"] not in OWN_PASS_RULES])
    groups = grouped_variants(python, lambda rule: python_pass_variant(rule, common, signatures, passes))
    return [{**copy.deepcopy(variant), "id": ids[0] + PASSES_SUFFIX, "severity": "INFO",
             # The source's own function name is bound as $OWNER: the message names the function that returns, the
             # one whose parameter it is (a nested def can return its outer one's) and which.
             "message": "$FUNC|$OWNER|$PARAM|" + ",".join(ids),
             "pattern-sources": json.loads(json.dumps(PYTHON_PARAM_SOURCES).replace(FUNC, "$OWNER")),
             "pattern-sinks": copy.deepcopy(sinks)}
            for variant, ids in groups]


# Every shape of JS function the pass rule sees a parameter and a return of. Not an object literal's properties
# (`{ onSave: (a) => a }`): matching every object literal doubled the scan's time (actual).
JS_PASS_SOURCES = [{"patterns": [{"pattern-either": [{"pattern-inside": p} for p in (
    "function $OWNER(..., $PARAM, ...) { ... }",
    "const $OWNER = (..., $PARAM, ...) => $BODY",
    "const $OWNER = function (..., $PARAM, ...) { ... }",
    "$OWNER(..., $PARAM, ...) { ... }",
    "$OBJ.$OWNER = (..., $PARAM, ...) => $BODY",
    "$OBJ.$OWNER = function (..., $PARAM, ...) { ... }",
)]}, {"pattern": PARAM}]}]
JS_NOT_HANDLERS = [{"pattern-not-inside": p} for p in (
    "function $FUNC(..., next) { ... }", "const $FUNC = (..., next) => { ... }", "$FUNC(..., next) { ... }")]
JS_PASS_SINKS = [
    {"patterns": [{"pattern-either": [{"pattern-inside": p} for p in (
        "function $FUNC(...) { ... }",
        "const $FUNC = (...) => { ... }",
        "const $FUNC = function (...) { ... }",
        "$FUNC(...) { ... }",
        "$OBJ.$FUNC = (...) => { ... }",
        "$OBJ.$FUNC = function (...) { ... }",
    )]}, *JS_NOT_HANDLERS, {"pattern": "return $VALUE;"}, {"focus-metavariable": VALUE}]},
    # An arrow's expression body is what it returns.
    {"patterns": [{"pattern-either": [{"pattern": p} for p in (
        "const $FUNC = (...) => $VALUE", "$OBJ.$FUNC = (...) => $VALUE")]},
        *({"pattern-not": p} for p in ("const $FUNC = (...) => { ... }", "$OBJ.$FUNC = (...) => { ... }")),
        {"focus-metavariable": VALUE}]},
]
JS_KEYWORDS = {"if", "for", "while", "switch", "catch", "function", "return", "with", "constructor", "super"}
# Function definitions in the shapes JS_PASS_SOURCES covers (a miss only means a function is never clean)...
JS_DEFINED_RE = re.compile(
    r"\bfunction\b\s*(?:\*\s*)?(\w+)\s*\("
    r"|\b(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?(?:function\b|\([^()]*\)\s*(?::[^=;{]+)?=>|\w+\s*=>)"
    r"|^[ \t]*(?:(?:public|private|protected|static|async|override|get|set)[ \t]+)*(\w+)[ \t]*(?:<[^<>()]*>[ \t]*)?"
    r"\([^()]*\)\s*(?::[^{;=:]+)?\{[ \t]*$", re.MULTILINE)
# ...and in shapes it doesn't: a class field (`handle = (a) => a`), a plain reassignment or an object literal's
# property. A name defined either way is never clean.
# A method's return type, and a property's outside brackets, holds no colon, so no match reads past the next
# `name(): type` or `name:`. A field's modifiers and annotation are on its line; (?<![^\n]) is the start of a line.
JS_UNCOVERED_FIELD_RE = re.compile(
    r"(?<![^\n])[ \t]*(?:(?:public|private|protected|static|readonly|override)[ \t]+)*(\w+)[ \t]*(?:\??:[^=;\r\n]+)?="
    r"\s*(?:async\s+)?(?:function\b|\(|\w+\s*=>)")
JS_UNCOVERED_PROPERTY_RE = re.compile(
    r"\b(\w+)\s*:\s*(?:async\s+)?(?:function\b|\([^()]*\)\s*(?::(?:[^=;{():]|\((?:[^()]|\([^()]*\))*\))+)?=>|\w+\s*=>)")


# A file that reads the request: Express/Koa handlers and Nest's parameter decorators.
JS_REQUEST_RE = re.compile(r"\b(req|request|ctx)\.|@(Body|Query|Param|Req|Headers)\(")


def js_functions(texts):
    """Names of the JS functions pass-through can answer for: defined only in the shapes JS_PASS_SOURCES covers."""
    defined, uncovered = set(), set()
    for text in texts:
        defined |= {name for groups in JS_DEFINED_RE.findall(text) for name in groups if name}
        uncovered |= set(JS_UNCOVERED_FIELD_RE.findall(text)) | set(JS_UNCOVERED_PROPERTY_RE.findall(text))
    return defined - uncovered - JS_KEYWORDS - HANDLER_NAMES


def js_pass_rules(rules, names):
    """pass_rules for JS taint rules: which functions in names can return a parameter. Per function, not per
    parameter (no argument sanitizers)."""
    js = [rule for rule in taint_rules(rules) if is_js(rule)]
    if not names or not js:
        return []
    common = common_sanitizers(js)
    sinks = named_sinks(JS_PASS_SINKS, names)

    def variant_of(rule):
        return {**{k: v for k, v in rule.items() if k not in PASS_RULE_OWN_KEYS}, SANITIZERS: copy.deepcopy(common)}

    return [{**copy.deepcopy(variant), "id": ids[0] + PASSES_SUFFIX, "severity": "INFO",
             "message": "$FUNC|$OWNER|$PARAM|" + ",".join(ids),
             "pattern-sources": copy.deepcopy(JS_PASS_SOURCES), "pattern-sinks": copy.deepcopy(sinks)}
            for variant, ids in grouped_variants(js, variant_of)]


ANY_PARAMETER = "*"


def parse_passes(results):
    """{rule id: {(function, parameter it can return, path)}}; ANY_PARAMETER when the returned one is an
    enclosing function's (or Semgrep didn't say)."""
    passes = {}
    for _check_id, path, _line, message in results:
        func, owner, param, ids = [*message.split("|", 3), "", "", ""][:4]
        if not func or func.startswith("$"):
            continue
        if owner != func or not param or param.startswith("$"):
            param = ANY_PARAMETER
        for rule_id in ids.split(","):
            passes.setdefault(rule_id, set()).add((func, param, path))
    return passes


def passing_parameters(found):
    """{function: parameters it can return} from parse_passes entries."""
    passing = {}
    for func, param, *_path in found:
        passing.setdefault(func, set()).add(param)
    return passing


def takes_receiver(node, in_class, positional):
    """A method (not a staticmethod) whose first parameter is self or cls."""
    static = any(isinstance(d, ast.Name) and d.id == "staticmethod" for d in node.decorator_list)
    return in_class and not static and bool(positional) and positional[0] in RECEIVERS


def def_signature(node, in_class):
    """(positional parameters, keyword-only parameters, positional-only count) of a def, self/cls left out of a
    method's positions; None if it takes nothing else."""
    args = node.args
    positional = [a.arg for a in args.posonlyargs + args.args]
    dropped = int(takes_receiver(node, in_class, positional))
    positional = positional[dropped:]
    keyword_only = [a.arg for a in args.kwonlyargs]
    if not (args.vararg or args.kwarg or positional or keyword_only):
        return None
    # *args and **kwargs aren't named by position or keyword: a call can't be cleaned past them.
    return (tuple(positional) + ((ANY_PARAMETER,) if args.vararg else ()),
            tuple(keyword_only) + ((ANY_PARAMETER,) if args.kwarg else ()),
            max(0, len(args.posonlyargs) - dropped))


def python_signatures(texts):
    """{name: [(positional parameters, keyword-only parameters, positional-only count) per def]} of the project's
    Python functions that take a parameter other than self/cls (left out of a method's positions)."""
    signatures = {}
    for name, nodes in (item for text in texts for item in python_functions(text).items()):
        for found in (def_signature(node, in_class) for node, in_class in nodes):
            if found is not None:
                signatures.setdefault(name, []).append(found)
    return signatures


def called_names(node):
    """Names a def's body calls, plainly or as a method."""
    return {c.func.id if isinstance(c.func, ast.Name) else c.func.attr
            for c in ast.walk(node) if isinstance(c, ast.Call) and isinstance(c.func, (ast.Name, ast.Attribute))}


def python_callers(texts, callees):
    """{function name: paths of its defs} for the defs whose body calls one of callees, by name or as a method:
    what a later round of pass_rules can change. texts: {path: text}."""
    callers = {}
    for path, text in texts.items():
        for name, nodes in python_functions(text).items():
            if any(not called_names(node).isdisjoint(callees) for node, _in_class in nodes):
                callers.setdefault(name, set()).add(path)
    return callers


def python_definers(texts, names):
    """Paths whose text defines one of names. texts: {path: text}."""
    return {path for path, text in texts.items() if not names.isdisjoint(python_functions(text))}


def excluded_callees(rule):
    """Names whose arguments are never cleaned: builtins, handlers, and what the rule's sinks name (a project
    method called open() mustn't clean the builtin's argument)."""
    return PYTHON_BUILTINS | HANDLER_NAMES | set(re.findall(r"\w+", repr(rule.get("pattern-sinks", []))))


# Only an argument without a call is cleaned: one with a call can hold a sink, which a sanitizer around it hides
# (OWASP Benchmark: escape_for_html(p.read_text()[:1000])).
PLAIN_ARGUMENT = {"metavariable-regex": {"metavariable": PT_ARG, "regex": "^[^()]+$"}}


def clean_positions(defs, through):
    """Argument positions that no def of a name hands back: each def has a parameter there, and it isn't passing."""
    return [k for k in range(MAX_ARGUMENT_POSITION)
            if all(k < len(pos) and pos[k] not in through | {ANY_PARAMETER} for pos, _kw, _only in defs)]


def clean_keywords(defs, through):
    """Keyword names that every def of a name accepts and none hands back; none when a def takes **kwargs."""
    named = [set(pos[only:]) | set(kw) for pos, kw, only in defs]
    if any(ANY_PARAMETER in n for n in named):
        return set()
    return set.intersection(*named) - through


def clean_arguments(signatures, passing, excluded, mixed_only):
    """({position: function names}, {function name: keyword names}) of the arguments argument_sanitizers cleans."""
    positions, by_names = {}, {}
    for func, defs in (signatures or {}).items():
        through = passing.get(func, set())
        if func in excluded or (mixed_only and not through) or ANY_PARAMETER in through:
            continue
        for k in clean_positions(defs, through):
            positions.setdefault(k, set()).add(func)
        if safe := clean_keywords(defs, through):
            by_names[func] = safe
    return positions, by_names


def positional_sanitizers(positions):
    """A sanitizer per argument position and batch of names: `f(a, b, $PT_ARG, ...)`, plain or on self/cls."""
    sanitizers = []
    for k, funcs in sorted(positions.items()):
        args = ", ".join([*(f"$PT_{i}" for i in range(k)), PT_ARG, "..."])
        sanitizers += [{"patterns": [
            {"pattern-either": [{"pattern": f"{r}{ARGUMENT_MARK}({args})"} for r in ("", "self.", "cls.")]},
            {"metavariable-regex": {"metavariable": ARGUMENT_MARK, "regex": regex}},
            PLAIN_ARGUMENT,
            {"focus-metavariable": PT_ARG},
        ]} for regex in name_regexes(funcs)]
    return sanitizers


def keyword_terms(batch):
    """Comparison terms pairing each group of functions with its own keyword names, functions with the same names
    grouped. batch: {function name: keyword names}."""
    groups = {}
    for func, names in batch.items():
        groups.setdefault(frozenset(names), set()).add(func)
    return [f're.match("{f}", str($PT_FUNC)) and re.match("{k}", str($PT_KW))'
            for names, group in sorted(groups.items(), key=lambda item: sorted(item[1]))
            for f in name_regexes(group) for k in name_regexes(names)]


def keyword_batch_sanitizers(batch):
    """The keyword sanitizers for one batch of functions: plain name filters first (the comparison is slow), then
    the comparison, at most NAME_BATCH terms per sanitizer."""
    terms = keyword_terms(batch)
    funcs_filter = {"metavariable-regex": {"metavariable": ARGUMENT_MARK, "regex": name_regexes(batch)[0]}}
    names = set().union(*batch.values())
    names_filter = [{"metavariable-regex": {"metavariable": "$PT_KW", "regex": regex}}
                    for regex in name_regexes(names)][:1] if len(names) <= NAME_BATCH else []
    return [{"patterns": [
        {"pattern-either": [{"pattern": f"{r}{ARGUMENT_MARK}(..., $PT_KW=$PT_ARG, ...)"}
                            for r in ("", "self.", "cls.")]},
        funcs_filter, *names_filter,
        {"metavariable-comparison": {"comparison": " or ".join(f"({t})" for t in terms[i:i + NAME_BATCH])}},
        PLAIN_ARGUMENT,
        {"focus-metavariable": PT_ARG},
    ]} for i in range(0, len(terms), NAME_BATCH)]


def keyword_sanitizers(by_names):
    """One sanitizer for every keyword, its comparison pairing each function with its own keywords: a pattern per
    keyword made the final scan half as slow again (djangoproject.com). Each covers one batch of functions, its
    filter naming them: with one filter over every function, a project with more than a batch (mlflow, 3,282) had
    none, and every keyword argument in every file ran thousands of comparisons (PLAN.md step 68)."""
    funcs = sorted(by_names)
    return [sanitizer for start in range(0, len(funcs), NAME_BATCH)
            for sanitizer in keyword_batch_sanitizers({func: by_names[func] for func in funcs[start:start + NAME_BATCH]})]


def argument_sanitizers(signatures, passing, excluded: set[str] | frozenset[str] = frozenset(), mixed_only=True):
    """Sanitizers for each argument of a call to the project's functions that the function can't hand back:
    `self.resolve(doc, request)` is the doc's data, not the request's, when resolve returns only what it looks up
    with the request. A position is clean only when it is a parameter that isn't passed in every def of the name.

    mixed_only: only for functions that hand back some parameter. One that hands back none has the cheaper result
    sanitizer in the final scan (with_pass_through); pass_rules have no such sanitizer and need every function."""
    positions, by_names = clean_arguments(signatures, passing, excluded, mixed_only)
    return positional_sanitizers(positions) + keyword_sanitizers(by_names)


def with_arguments(rules, signatures, passes, summaries=None):
    """Each Python taint rule plus argument_sanitizers for its passes; a summarised function's arguments reach a
    sink, so they stay as they are."""
    out = []
    for rule in rules:
        if rule not in taint_rules([rule]) or is_js(rule) or not signatures:
            out.append(rule)
            continue
        summarised = {func for func, *_ in (summaries or {}).get(rule["id"], ())}
        extra = argument_sanitizers(signatures, passing_parameters(passes.get(rule["id"], ())),
                                    excluded_callees(rule) | summarised)
        out.append({**rule, SANITIZERS: [*rule.get(SANITIZERS, []), *extra]} if extra else rule)
    return out


def clean_functions(rule, functions, passes, summaries, returners):
    """with_pass_through's functions for rule: asked about, and not passing, summarised or a returner."""
    rule_id = rule["id"]
    return sorted(set(functions.get(is_js(rule), ()))
                  - set(passing_parameters(passes.get(rule_id, ())))
                  - {func for func, *_ in summaries.get(rule_id, ())}
                  - {func for func, _path in returners.get(rule_id, ())}
                  - HANDLER_NAMES)


def partly_passing(signatures, passing):
    """Functions that hand back some of their parameters but not all, whose other arguments with_arguments cleans."""
    return {func for func, defs in (signatures or {}).items()
            if (through := passing.get(func)) and ANY_PARAMETER not in through
            and any((set(pos) | set(kw)) - through for pos, kw, _only in defs)}


def stale_summaries(rules, summaries, texts, known):
    """{rule id: summarised Python functions} whose body calls one that clean_functions says hands nothing back, or
    (with signatures) one that hands back only some parameters: pass 1 ran before the passes were known, so their
    summary may rest on that call's result. PostHog GHSA-jrwm: validate_credentials builds its URL with
    get_base_url(region, subdomain), which hands back subdomain only, so region doesn't reach the request.
    texts: {path: text}; known: (functions, passes, signatures or None)."""
    functions, passes, signatures = known
    stale = {}
    for rule in taint_rules(rules):
        found = summaries.get(rule["id"])
        if not found or is_js(rule):
            continue
        summarised_names = {func for func, *_ in found}
        clean = set(clean_functions(rule, functions, passes, summaries, {})) | (
            partly_passing(signatures, passing_parameters(passes.get(rule["id"], ()))) - summarised_names)
        summarised = {func for func, *_ in found}
        callers = set(python_callers(texts, clean)) & summarised if clean else set()
        if callers:
            stale[rule["id"]] = callers
    return stale


PLAIN_ARGUMENTS = {"metavariable-regex": {"metavariable": "$...PT_ARGS", "regex": "^[^()]*$"}}


def pass_through_mark(regex):
    return {"metavariable-regex": {"metavariable": PASS_THROUGH_MARK, "regex": regex}}


def result_sanitizers(clean, js):
    """A clean function's result assigned and used, and (Python) the call itself inside an expression."""
    receivers, end = (("", "this."), ";") if js else (("", "self.", "cls."), "")
    calls = [f"{a}{r}{PASS_THROUGH_MARK}(...){end}" for a in ("", "await ") for r in receivers]
    sanitizers = [{"patterns": [{"pattern-either": [{"pattern-inside": f"$RESULT = {c}\n...\n"} for c in calls]},
                                {"pattern": "$RESULT"}, pass_through_mark(regex)]}
                  for regex in name_regexes(clean)]
    if js:
        return sanitizers
    # The call itself, where its result is used inside an expression (`self.run_dir(run_id) / "run.json"`,
    # Vibe-Trading GHSA-mjrq at its fix), only when no argument holds a call: a sanitizer on a call hides sinks
    # among its arguments.
    return sanitizers + [{"patterns": [
        {"pattern-either": [{"pattern": f"{r}{PASS_THROUGH_MARK}($...PT_ARGS)"} for r in receivers]},
        pass_through_mark(regex), PLAIN_ARGUMENTS]} for regex in name_regexes(clean)]


def any_receiver_sanitizers(methods):
    """A Python method that hands nothing back is clean on any receiver too, unless every library has its name."""
    return [{"patterns": [
        {"pattern-either": [{"pattern-inside": f"$RESULT = {a}$OBJ.{PASS_THROUGH_MARK}(...)\n...\n"}
                            for a in ("", "await ")]},
        {"pattern": "$RESULT"}, pass_through_mark(regex)]} for regex in name_regexes(methods)] + [{"patterns": [
            {"pattern": f"$OBJ.{PASS_THROUGH_MARK}($...PT_ARGS)"}, pass_through_mark(regex), PLAIN_ARGUMENTS,
        ]} for regex in name_regexes(methods)]


def with_pass_through(rules, functions, passes, summaries, returners):
    """Each taint rule plus a sanitizer for the result of calls to functions that can't return a parameter: not
    found by pass_rules (js_pass_rules for JS), not summarised (a call to one is a via-sink) and not a returner.
    functions: {is_js: names asked about}. A plain call or one on self/cls/this; in Python also one on another
    object, for names not in GENERIC_METHODS (`obj.check(x)` may be anyone's)."""
    out = []
    for rule in rules:
        clean = clean_functions(rule, functions, passes, summaries, returners) if rule in taint_rules([rule]) else []
        if not clean:
            out.append(rule)
            continue
        js = is_js(rule)
        methods = [] if js else sorted(set(clean) - GENERIC_METHODS)
        sanitizers = result_sanitizers(clean, js) + any_receiver_sanitizers(methods)
        out.append({**rule, SANITIZERS: [*rule.get(SANITIZERS, []), *sanitizers]})
    return out
