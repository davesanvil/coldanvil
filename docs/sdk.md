# Node, Python and GitHub Actions

The Node and Python packages in this repository call the compiled `coldanvil` binary. Build it first, or point `COLDANVIL_BIN` at one.
Run these commands from a clone.

## Node.js (zero-dep Node 22+ ESM SDK — [`npm/coldanvil/`](../npm/coldanvil/))

*(Wraps the compiled native `coldanvil` binary via `COLDANVIL_BIN`, repo `target/release/`, or `PATH`.)*

```bash
node npm/coldanvil/bin/coldanvil.js demo
```

```js
import coldanvil from "coldanvil";

const snap = coldanvil.freeze(".");
const scan = coldanvil.hygiene(".");
const perf = coldanvil.bench({ iters: 500 });
console.log({ digest: snap.digest, clean: scan.clean, meanUs: perf.meanUs });
```

## Python (zero-dep `mypy --strict` SDK — [`sdk/python/`](../sdk/python/))

*(Wraps the compiled native `coldanvil` binary via `COLDANVIL_BIN`, repo `target/release/`, or `PATH`.)*

```bash
PYTHONPATH=sdk/python python3 -m coldanvil demo
```

```python
import coldanvil

snap = coldanvil.freeze(".")
scan = coldanvil.hygiene(".")
perf = coldanvil.bench(iters=500)
print(snap.digest, scan.clean, perf.mean_us)
```

## GitHub Actions ([`action.yml`](../action.yml))

```yaml
- name: Run coldanvil pre-publish hygiene
  uses: davesanvil/coldanvil@<release-commit-sha>
  with:
    args: hygiene .
```
