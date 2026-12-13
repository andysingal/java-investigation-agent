# Ten-repository Java security scan (Ollama)

This separate runner checks ten public Java repositories with OSV-Scanner and uses an Ollama model running on your Mac to summarize the results. It makes no OpenAI API calls and requires no API key. Repository source stays local; only compact scanner findings are sent to the local Ollama server. GitHub is used to clone/fetch the repos, and OSV-Scanner may contact OSV.dev and deps.dev for vulnerability and Maven dependency data.

## Repositories

The starter set is in `repos.txt`:

- `simplyi/springmvc-ws` — the Spring MVC repository you chose
- `spring-projects/spring-petclinic`
- `spring-petclinic/spring-petclinic-rest`
- `apache/commons-lang`
- `FasterXML/jackson-databind`
- `apache/commons-text`
- `apache/commons-io`
- `apache/logging-log4j2`
- `square/okhttp`
- `google/guava`

Edit `repos.txt` to use a different set of exactly ten public GitHub repositories.

## Requirements

- macOS with Git and Python 3
- [Ollama](https://ollama.com/download) installed and running
- [OSV-Scanner](https://google.github.io/osv-scanner/installation/) installed

Install OSV-Scanner on macOS with:

```bash
brew install osv-scanner
```

Pull the default small local model (about 1.9 GB):

```bash
ollama pull qwen2.5:3b
```

Open the Ollama app before scanning. If you use Ollama from a terminal without the app, start its server in another terminal:

```bash
ollama serve
```

Local model inference has no per-token API charge; the model download uses disk space and scans still need an internet connection to fetch repos and current advisory data.

## Run

From this folder:

```bash
./run.sh
```

The first run shallow-clones the repositories, scans supported dependency manifests/lockfiles, and creates local summaries. It writes:

- `reports/latest.md` — ten-repo findings scorecard, per-repo details, cache hits, and a cost-per-run line
- `reports/latest.json` — machine-readable scan results
- `cache/` — cached scanner data and local summaries
- `repos/` — shallow clones, updated to each repository's default branch on later runs

Reruns reuse OSV results for the same commit for 24 hours, and reuse the Ollama summary when its inputs and model match. The scorecard reports how many repo scans and summaries were cached, and counts findings across the ten repositories. Its cost line reports $0.00 in model API spend for local Ollama inference; it excludes hardware and electricity. To re-query the advisory data immediately:

```bash
./run.sh --refresh
```

If Ollama is unavailable but you still want an exact scanner tally, use:

```bash
./run.sh --scan-only
```

This skips model summaries and labels the cost line accordingly; it does not claim a local-model run occurred.

To select another model already installed in Ollama:

```bash
./run.sh --model qwen2.5:7b
```

Or set `OLLAMA_MODEL` / `OLLAMA_HOST` in the environment.

## Reading results

OSV-Scanner matches extracted dependency versions to known OSV advisories. The runner explicitly passes supported dependency manifest/lockfile paths, because scanning a Git root may otherwise skip it. It disables dependency graph resolution for a fast, repeatable ten-repo scorecard, so findings cover declared/resolved versions present in supported files but do not include additional transitive packages. See [supported manifests](https://google.github.io/osv-scanner/supported-languages-and-lockfiles/) and [OSV-Scanner JSON output](https://google.github.io/osv-scanner/output/).

A “No known matches” result means no advisory matched the package data OSV-Scanner extracted at that scan time. It does not prove that the project is secure. A repository with no supported package data is shown as “No package data,” not as clean. The local model only summarizes scanner evidence; verify advisory details and remediation links before acting.
