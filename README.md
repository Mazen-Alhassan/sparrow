# sparrow

Dependency scanners tell you a package you use has a known vulnerability. They don't tell you if your code ever actually calls the broken function. sparrow checks that.

![sparrow output](docs/hero.png)

## The result

I ran it on Apache Superset 3.1.0:

- The scanner (OSV) reported **137** advisories
- After removing duplicates: **76** real vulnerabilities
- Only **4** have a real path from Superset's code to the vulnerable function
- **17** have no path at all
- **55** can't be decided either way, and sparrow says so instead of calling them safe

## How it works

1. Reads your lockfile and asks OSV which of your exact package versions are vulnerable.
2. Downloads every package and builds one big call graph of your app plus everything it imports.
3. Finds the entry points: web routes, CLI commands, background tasks.
4. Figures out which function each advisory is actually about, then checks that against the real patch.
5. Walks from every entry point to every vulnerable function and sorts each one into **reachable**, **not reachable** or **undetermined**.

For reachable ones it prints the full call path, file and line for every step.

![demo](docs/demo.gif)

## Run it

```bash
git clone https://github.com/Mazen-Alhassan/sparrow && cd sparrow
make run          # small sample, about 5 seconds
make superset     # the full Superset run, about 4 minutes
make test
```

## Numbers from the Superset run

| | |
|---|---|
| Functions indexed | 123,746 |
| Call graph edges | 533,692 |
| Entry points found | 269 |
| Run time (warm cache) | 23 seconds |
| Vulnerable functions verified against the real patch | 55 of 76 |

## Built with

Python, AST call graphs, OSV
