# Java Security Advisory Investigation Pipeline

This project measures a repeatable, low-cost pipeline for investigating dependency advisories across a fixed set of ten public Java repositories. Its contribution is the evaluation workflow: pin each result to a commit, distinguish empty package data from a clean scan, cache expensive work, tally findings, and disclose exactly what a run cost. OSV-Scanner supplies advisory matches; optional local Ollama summaries make results easier to review without per-token API charges.

## Latest results

The latest recorded run scanned all ten repositories and extracted package data from all ten. It found **15 advisory matches** across two repositories; the other eight had package data and no known matches at scan time. **0 repositories returned no package data.**

| Repository | Package records | Advisory matches |
|---|---:|---:|
| [simplyi/springmvc-ws](https://github.com/simplyi/springmvc-ws) | 15 | 1 |
| [spring-projects/spring-petclinic](https://github.com/spring-projects/spring-petclinic) | 22 | 0 |
| [spring-petclinic/spring-petclinic-rest](https://github.com/spring-petclinic/spring-petclinic-rest) | 26 | 0 |
| [apache/commons-lang](https://github.com/apache/commons-lang) | 5 | 0 |
| [FasterXML/jackson-databind](https://github.com/FasterXML/jackson-databind) | 6 | 0 |
| [apache/commons-text](https://github.com/apache/commons-text) | 11 | 0 |
| [apache/commons-io](https://github.com/apache/commons-io) | 8 | 0 |
| [apache/logging-log4j2](https://github.com/apache/logging-log4j2) | 542 | 14 |
| [square/okhttp](https://github.com/square/okhttp) | 4 | 0 |
| [google/guava](https://github.com/google/guava) | 17 | 0 |
| **Total** | **656** | **15** |

**Cost per run:** the recorded run was `--scan-only`, so it incurred **$0.00 in model/API charges**; Ollama was not invoked. A regular run uses local Ollama and also has no per-token model API charge. The cost line excludes local hardware, electricity, and internet access.

The full advisory table, scanned commits, cache counts, and machine-readable evidence are in [the latest report](reports/latest.md) and [JSON results](reports/latest.json). Findings are dependency/version matches, not proof that vulnerable code is reachable in production. In particular, the 14 Log4j repository matches span subproject manifests, including integration and performance-test projects, and need review in their module and dependency scope.

## What the pipeline evaluates

- **Reproducible scope:** a fixed ten-repository input list, shallow-cloned default branches, with every result tied to its full commit SHA.
- **Explicit evidence counts:** supported manifest count, extracted package records, advisory matches, scan outcome, and cache use are recorded per repository. A repository with no package data is reported separately from one with package data and zero matches.
- **Bounded claim:** the run scans supported manifests with dependency graph resolution disabled. It reports matches for package versions present in those files; it does not claim transitive dependency coverage, runtime reachability, source-code analysis, or a clean bill of health.
- **Cached reruns:** OSV results are cached for 24 hours per commit, scanner version, and scan format. Ollama summaries are cached by their input and model. `--refresh` forces a fresh advisory query.
- **Cost disclosure:** every report labels whether Ollama ran and provides the corresponding model/API cost line. `--scan-only` explicitly skips model inference rather than implying it happened.

This is a small, inspectable evaluation set—not a claim that ten repositories represent the Java ecosystem or that package scanning is novel. The value is making the evidence, limits, caching, and per-run cost visible and repeatable.

## Setup

Requirements: macOS, Git, Python 3, [Ollama](https://ollama.com/download), and [OSV-Scanner](https://google.github.io/osv-scanner/installation/).

Install OSV-Scanner with Homebrew:

```bash
brew install osv-scanner
```

Pull the default small local model (about 1.9 GB):

```bash
ollama pull qwen2.5:3b
```

Open the Ollama app before running, or start its server in a separate terminal:

```bash
ollama serve
```

## Run

From this repository:

```bash
./run.sh
```

The first run clones the listed repositories, scans supported dependency manifests, and produces local summaries. It writes `reports/latest.md`, `reports/latest.json`, `cache/`, and `repos/`. The clones and caches are excluded from Git; the latest reports are committed as the reproducible result snapshot.

To force a fresh advisory query:

```bash
./run.sh --refresh
```

To get scanner counts without running Ollama:

```bash
./run.sh --scan-only
```

To use a different model already installed in Ollama:

```bash
./run.sh --model qwen2.5:7b
```

You can also set `OLLAMA_MODEL` or `OLLAMA_HOST` in the environment. Repository selection is controlled by `repos.txt`, which should contain exactly ten public GitHub repositories.

## Interpretation and sources

OSV-Scanner matches extracted dependency versions to known OSV advisories. This runner passes supported manifest/lockfile paths explicitly and disables dependency graph resolution to keep the ten-repository comparison quick and bounded. A zero-match result means no known advisory matched the extracted package data at that scan time; it does not prove that the project is secure. Review each advisory and affected dependency scope before acting.

See [supported manifests](https://google.github.io/osv-scanner/supported-languages-and-lockfiles/) and [OSV-Scanner JSON output](https://google.github.io/osv-scanner/output/). Repository source is not sent to Ollama; only compact scanner findings and repository metadata are used for local summaries. GitHub and OSV.dev are contacted to fetch repositories and vulnerability data.
