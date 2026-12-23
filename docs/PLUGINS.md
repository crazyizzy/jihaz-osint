# JIHĀZ local plugins

JIHĀZ can load extra OSINT modules from a local plugins directory. A plugin is
an ordinary Python file (or package directory) that exports an `OSINTModule`
instance, exactly like the built-in modules. This is a local extension point,
not a marketplace: nothing is downloaded, installed or updated automatically.

## Trust and safety

**Plugins are arbitrary Python and are not sandboxed.** Importing a plugin runs
its top-level code with the same privileges as JIHĀZ: it can read files and
environment variables, open network connections, run processes or modify the
case database. Only place files in the plugin directory that you trust and have
reviewed. The static audit in this SDK is an advisory helper, not a security
boundary.

- Default directory: `~/.config/jihaz/plugins` (override with `JIHAZ_PLUGINS_DIR`).
- Discovery is read-only: it imports local plugin files and never downloads,
  copies or installs anything.
- Symlinked top-level entries, hidden entries, `__pycache__` and names starting
  with `_` are ignored. Put helper modules in `_helper.py`-style files and import
  them at plugin import time.
- A plugin key may not shadow a built-in module key. Duplicate plugin keys are
  rejected; the first file in alphabetical order wins and the later one is
  reported as an error.
- `scaffold_plugin()` is the only function that writes files, and only inside
  the requested plugin directory (default: the resolved plugin directory).
- Plugins run through the same scope/authorization gate and persistence path as
  built-ins once the registry resolves them; they must return a `ModuleResult`
  and must not write the DB or case files themselves.

## Writing a plugin

Create a file in the plugin directory, for example `my_lookup.py`, exposing
`MODULE`:

```python
from jihaz.modules.base import ModuleContext, ModuleResult, OSINTModule


class MyLookup(OSINTModule):
    key = "my_lookup"                 # unique, not a built-in key
    name = "My Lookup"
    description = "Passive lookup using an injected HTTP client."
    category = "specialized"          # identity | infrastructure | specialized | general | meta
    target_label = "TARGET"
    order = 900
    needs_target = True
    option_help = {"depth": "Maximum number of records to show."}

    def run(self, ctx: ModuleContext, target: str, options: dict | None = None) -> ModuleResult:
        options = options or {}
        result = self.result(target)
        try:
            data = ctx.http.get_json("https://example.test/api?q=" + target)
        except Exception as exc:  # one dead source must not crash the run
            result.error(f"lookup failed: {type(exc).__name__}: {exc}")
            return result
        result.add_section("RESULT", [str(data)])
        result.add_finding("domain", target, "example.test", confidence="medium")
        return result


MODULE = MyLookup()
```

Rules of thumb (same contract as built-ins, see `CONTRACT.md` and
`jihaz/modules/base.py`):

- use `ctx.http` and `ctx.config` instead of importing network libraries or
  reading credentials from the environment; never use `shell=True`;
- normalize and validate targets, use safe option defaults, and report expected
  failures through `result.error(...)`/`result.fail(...)`;
- put readable lines in `sections` and source-attributed entities in `findings`;
- do not write DB/case files or fabricate values.

A package plugin is a directory containing `__init__.py` or `plugin.py`.
The plugin file is imported under a private module name derived from its path,
so plugins with the same base name in different directories do not collide. The
plugin's directory is appended to `sys.path` only while the module executes, so
sibling helpers can be imported at import time; remove the temporary entry again
afterwards (handled by `load_plugin_module`). Lazy imports of siblings after
loading are not covered by that temporary path; import them at the top of the
plugin. The Python module is cached in `sys.modules` per path for the process
lifetime, so restart JIHĀZ after editing a plugin.

A complete example lives at `docs/examples/plugin_example.py`; copy it into your
plugin directory to try it.

## Discovery API

```python
from jihaz.plugins import discover_plugins, plugin_status

modules, errors = discover_plugins()                    # default directory
modules, errors = discover_plugins("/path/to/plugins")  # explicit directory
rows = plugin_status()                                  # path/key/name/error per entry
```

`discover_plugins(directory=None, reserved_keys=None)` returns
`(list[OSINTModule], list[str])`. `reserved_keys` defaults to the built-in
module keys, which plugins may not override; plugin modules already merged by
the registry are excluded from that default. The registry can pass its own
built-in-only key set to avoid re-scanning. A missing directory is simply
empty. Import failures, a missing `MODULE`, a non-module `MODULE`, contract
violations, and key collisions become clear error strings while the remaining
plugins still load; discovery never raises for a bad plugin.

`plugin_status(directory=None)` returns one dict per discovered entry with
`path`, `key`, `name`, and `error` (an empty `error` means the plugin loaded).
It uses the same inspection logic and built-in key reservation as discovery.

`load_plugin_module(path)` imports one file/package and returns the Python
module, raising `PluginLoadError` with the path and original exception on
failure. `validate_plugin_module(module)` returns a list of contract issues for
a candidate `MODULE` (key, name, description, target label, callable `run`,
option help, allowed category). `merge_plugin_modules(modules_by_key, plugins)`
returns a new key-to-module map, adding plugins without overriding existing keys
and without mutating the input map.

A registry integration looks like this:

```python
from jihaz.modules import discover_modules
from jihaz.plugins import discover_plugins, merge_plugin_modules

registered = discover_modules()
plugins, errors = discover_plugins()  # reserved_keys defaults to built-in keys
registry = merge_plugin_modules(registered, plugins)
```

Call these helpers directly if your build does not wire them into the registry
or CLI yet.

## Scaffolding a plugin

```python
from jihaz.plugins import scaffold_plugin

path = scaffold_plugin(
    "my_lookup",
    "My Lookup",
    "Passive lookup using the shared HTTP client.",
    directory="~/.config/jihaz/plugins",
)
```

`scaffold_plugin(key, name, description, directory=None) -> Path` writes a
minimal, offline `OSINTModule` skeleton with `MODULE`, creates the directory
when needed, and returns the new `.py` path. Its `run()` only builds a passive
`ModuleResult` and makes no external request; replace the skeleton with your
logic. The key must match `^[a-z][a-z0-9_]*$` (at most 64 characters), must not
collide with a built-in key, and the target file must not already exist
(`ValueError` / `FileExistsError` otherwise). Keys become file names, so path
separators and other characters are rejected before anything is written.

## Static audit

```python
from jihaz.plugins import audit_plugin_file

warnings = audit_plugin_file("~/.config/jihaz/plugins/my_lookup.py")
```

The audit reads the file as text and never imports or executes it. It reports
line-numbered warnings for obviously dangerous patterns: `subprocess`,
`shell=True`, `os.system`/`os.popen`, `eval`/`exec`, dynamic `__import__`,
direct network imports (`urllib`, `requests`, `httpx`, `aiohttp`, `socket`,
`http.client`, `ssl`), environment-variable reads, and credentials/cookies
(`netrc`, `keyring`, cookie, credential, password, secret). Full-line comments
are skipped; strings and trailing comments are not parsed, so expect false
positives. It will not catch obfuscated or indirect access: treat a clean audit
as one signal among many, not as proof of safety. A missing or unreadable file
returns a single warning line instead of raising.

## Limitations

- No sandbox, signature verification or permission model: trust is entirely
  the operator's responsibility.
- No automatic download, installation or update of plugins.
- Plugin modules are cached per process and path; edits require a new process
  (or clearing the private `_jihaz_plugin_*` entry from `sys.modules`).
- The audit is regex-based and advisory; it is not a substitute for review.
- Runway target classification (`jihaz/runway.py`) only knows built-in module
  keys, so plugins are not automatically scheduled by runway pivots unless that
  mapping is extended.
- Plugin code can still use the full Python standard library and reach around
  this SDK; do not install plugins you have not reviewed.
