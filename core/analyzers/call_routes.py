"""Views routed by a call rather than a decorator, written on the analysis copy as decorated ones.

The rules know a Flask or FastAPI view by its decorator (`@app.route("/x")`, `@router.get("/x")`): its parameters
are request sources and, for Flask, what it returns is the response body. Apps also route a function by calling
the framework: `app.add_url_rule("/x", "name", view)` (querybook's `self.flask_app.add_url_rule(OAUTH_CALLBACK_PATH,
"oauth_callback", self.oauth_callback)`, CVE-2022-46151), `router.add_api_route("/x", self.method, ...)` (Agenta
GHSA-96p7, MLflow GHSA-wp72), `app.route("/x")(view)` and `bp.add_url_rule("/x", view_func=V.as_view("v"))` (a
MethodView's handler methods). This reads those calls with ast and, on the copy Semgrep scans, writes the decorator
the view would have had (`@codewatch_call_route.route("/x")`, `.api_route` for FastAPI, whose returned strings are
JSON) over the blank or comment line above it, so every line keeps its number (see make_room for a method that
opens its class body). A view with no such line above it stays as it is.

A view named by `self.name` or `cls.name` is that method of the class making the call, or of a subclass that
overrides it (by the base's name, in any file); one named bare or through a module (`views.index`) is a function of
that name in any file, as Django's url_views are.
"""
import ast

from .base import python_tree
from .route_converters import call_name, constant_text, route_path

DECORATOR = "codewatch_call_route"
METHOD, CLASS, FUNCTION = "method", "class", "function"
FUNCTION_NODES = (ast.FunctionDef, ast.AsyncFunctionDef)
# Flask's add_url_rule(rule, endpoint=None, view_func=None) and FastAPI's add_api_route(path, endpoint): where the
# view goes, by position and keyword, and the decorator it gets.
REGISTRATIONS = {"add_url_rule": (2, "view_func", "route"), "add_api_route": (1, "endpoint", "api_route")}
ROUTE_CALLS = {"route", "get", "post", "put", "patch", "delete", "api_route"}
HANDLERS = {"get", "post", "put", "patch", "delete"}
MARKERS = (*REGISTRATIONS, ")(")


def registered_view(node):
    """(view expression, decorator name, path or None) for a routing call, else None."""
    if not isinstance(node, ast.Call):
        return None
    if isinstance(node.func, ast.Call):
        return applied_by_hand(node)
    if isinstance(node.func, ast.Attribute) and node.func.attr in REGISTRATIONS:
        return registration(node)
    return None


def applied_by_hand(node):
    """app.route("/x")(view): the inner call is the decorator, applied by hand."""
    inner = node.func
    if not (isinstance(inner.func, ast.Attribute) and inner.func.attr in ROUTE_CALLS and inner.args
            and len(node.args) == 1):
        return None
    return node.args[0], inner.func.attr, constant_text(inner.args[0])


def registration(node):
    """add_url_rule(...) / add_api_route(...): the view and path, by position or keyword."""
    position, keyword, decorator = REGISTRATIONS[node.func.attr]
    view = argument(node, position, keyword)
    if view is None:
        return None
    path = argument(node, 0, "rule" if node.func.attr == "add_url_rule" else "path")
    return view, decorator, constant_text(path) if path is not None else None


def argument(call, position, keyword):
    """A call's argument by position, else by keyword, else None (CTFd: add_url_rule(rule=..., view_func=...))."""
    if len(call.args) > position:
        return call.args[position]
    return next((k.value for k in call.keywords if k.arg == keyword), None)


def view_target(view):
    """("method", name) for self.name / cls.name, ("class", name) for Name.as_view(...), ("function", name) for a
    bare or module-qualified name, else None."""
    if isinstance(view, ast.Call) and isinstance(view.func, ast.Attribute) and view.func.attr == "as_view":
        name = call_name(view.func.value)
        return (CLASS, name) if name else None
    if isinstance(view, ast.Attribute) and isinstance(view.value, ast.Name) and view.value.id in ("self", "cls"):
        return METHOD, view.attr
    name = call_name(view)
    return (FUNCTION, name) if name else None


def with_parents(tree):
    """The tree, each node given its parent (node.parent)."""
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            child.parent = parent
    return tree


def enclosing_class(node):
    """The name of the class whose body (at any depth) holds node, else None."""
    while (node := getattr(node, "parent", None)) is not None:
        if isinstance(node, ast.ClassDef):
            return node.name
    return None


def registrations(tree):
    """{target: (decorator, path)} for the routing calls in a parsed module (with_parents applied): ("function", name),
    ("class", name), or ("method", class, name) for a view routed through self in that class."""
    found = {}
    for node in ast.walk(tree):
        if (registered := registered_view(node)) and (target := view_target(registered[0])):
            if target[0] == METHOD:
                if (cls := enclosing_class(node)) is None:
                    continue
                target = (METHOD, cls, target[1])
            found.setdefault(target, registered[1:])
    return found


def call_routed_views(sources):
    """{target: (decorator, path)} for the views the project routes by a call (see registrations)."""
    found = {}
    for tree in filter(None, (python_tree(s) for s in sources if any(m in s for m in MARKERS))):
        for target, route in registrations(with_parents(tree)).items():
            found.setdefault(target, route)
    return found


def class_names(cls):
    """A class's own name and its bases' (Base, module.Base): a method routed through self in a base class is
    routed in the subclass that overrides it too (querybook's OktaLoginManager.oauth_callback)."""
    return [cls.name, *filter(None, map(call_name, cls.bases))]


def routed_functions(tree, views):
    """(function node, decorator, path) for each def the routes in views name."""
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and (route := views.get((CLASS, node.name))):
            yield from ((m, *route) for m in node.body if isinstance(m, FUNCTION_NODES) and m.name in HANDLERS)
        elif isinstance(node, FUNCTION_NODES) and (route := function_route(node, views)):
            yield node, *route


def function_route(node, views):
    """The (decorator, path) views give a def: as a method of its class or a base, or as a function."""
    parent = getattr(node, "parent", None)
    if isinstance(parent, ast.ClassDef):
        return next(filter(None, (views.get((METHOD, c, node.name)) for c in class_names(parent))), None)
    return views.get((FUNCTION, node.name))


def free_line(lines, node):
    """The 0-based index of the blank or comment line just above node (its decorators included), else None."""
    top = min([node.lineno, *(d.lineno for d in node.decorator_list)])
    if top < 2:
        return None
    above = lines[top - 2]
    return top - 2 if not above.strip() or above.lstrip().startswith("#") else None


def make_room(lines, node):
    """The 0-based index of a line above node the decorator can take, or None. A method that opens a class body
    (`class Items(MethodView):` then `def get`) has the class line above it; when that one-line, undecorated header
    has a blank or comment line above it, the header moves up into it, and only the class line's number changes."""
    if (row := free_line(lines, node)) is not None:
        return row
    cls = getattr(node, "parent", None)
    top = min([node.lineno, *(d.lineno for d in node.decorator_list)])
    if not (isinstance(cls, ast.ClassDef) and cls.body[0] is node and cls.lineno == top - 1 and not cls.decorator_list):
        return None
    if (row := free_line(lines, cls)) is None:
        return None
    lines[row] = lines[row + 1]
    return row + 1


def decorate_call_routes(source, project_views=None):
    """The source with each view routed by a call given its route decorator, or None when nothing changes."""
    if (found := views_in(source, project_views)) is None:
        return None
    tree, views = found
    lines = source.splitlines(keepends=True)
    changed = [decorate(lines, *routed) for routed in routed_functions(tree, views)]
    return "".join(lines) if any(changed) else None


def views_in(source, project_views):
    """(parsed source, the project's call-routed views with this file's own), or None when there are none."""
    local_markers = any(m in source for m in MARKERS)
    if not local_markers and not project_views:
        return None
    tree = python_tree(source)
    if tree is None:
        return None
    with_parents(tree)
    views = {**(project_views or {}), **(registrations(tree) if local_markers else {})}
    return (tree, views) if views else None


def decorate(lines, node, decorator, path):
    """Write the route decorator above node in lines; whether it was written (not when node has a route decorator
    already or no room above it)."""
    if any(route_path(d) is not None for d in node.decorator_list):
        return False
    if (row := make_room(lines, node)) is None:
        return False
    line = lines[node.lineno - 1]
    indent = line[:len(line) - len(line.lstrip())]
    ending = "\r\n" if lines[row].endswith("\r\n") else "\n"
    route = path if path and path.startswith("/") else "/" + (path or "")
    lines[row] = f"{indent}@{DECORATOR}.{decorator}({route!r}){ending}"
    return True
