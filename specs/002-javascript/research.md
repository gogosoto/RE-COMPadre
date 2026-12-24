# Research: JavaScript apps and websites

**How REA does it** (7.2.0, its guide and tool list): about 40 separate tools. `analyze_javascript_application` builds a graph from an ASAR or tree; `recover_javascript_sources` needs a Wakaru program from the user and works on 64-bit Linux only; live pages go through tools for listing, inspecting, scripted scenarios, coverage, listeners and screenshots. It leaves computed channel names unknown, and so do we.

**Reader**: tree-sitter 0.27 with its JavaScript grammar (both MIT, wheels for Windows, Linux and macOS). Measured here: 13.4 MB in 1.24 s, 7.1 MB minified in 1.08 s, no errors. It keeps going after a syntax error and marks the place. Babel or acorn would need Node.js.

**Second reader**: a small tokenizer of our own. It knows nothing about the tree, so a mistake in one does not hide in the other.

**Bundles**: every module bundler except the scope-hoisting ones keeps a table from an ID to a function. The table's shape is what we look for: webpack and Metro by number or name, Browserify by a pair of function and names, esbuild by a wrapper. Rollup keeps no borders.

**Browser**: the DevTools protocol over a local WebSocket. A client of about 50 lines is enough; Playwright would add a large package. `Profiler.startPreciseCoverage` gives run counts, `Network.requestWillBeSent` gives the call stack of each request, and a breakpoint whose condition is always false can report inputs without pausing.

**Additions beyond REA**: run-time call stacks named with the project's own function names; "what did that?" for pages; claims about JavaScript; one path that crosses page, preload and system side; module recovery on every system.

**What an attacker would try**: a packed file with paths that lead outside, sizes that do not fit, very deep nesting; a source map that points at private files; page text that addresses the agent; a project that brings its own cache; another program on the computer reaching the browser we start.
