# synvak

See what a repository will run on your machine before you open it: editor tasks, AI agent hooks, MCP servers, install scripts, and more. `synvak` reads Git objects and never executes them.

```sh
npm install --global synvak
synvak audit --repo path/to/repo
```

To try it without installing, run it **from a folder you trust**, not from inside the repository you want to check:

```sh
npx synvak audit --repo path/to/repo
```

Inside a repository, `npx` prefers a `synvak` that the repository itself brings in `node_modules`, and package managers read its configuration files. A hostile repository could use both to run its own code.

These packages contain the same binaries as the [GitHub Releases](https://github.com/synvak/synvak/releases) and have no install scripts. Linux and macOS (x64 and arm64) and Windows (x64) are supported.

Full documentation: <https://github.com/synvak/synvak>
