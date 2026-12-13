#!/usr/bin/env python3
"""Scan ten Java GitHub repositories with OSV-Scanner and local Ollama."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPOS_FILE = ROOT / "repos.txt"
REPOS_DIR = ROOT / "repos"
CACHE_DIR = ROOT / "cache"
REPORT_DIR = ROOT / "reports"
DEFAULT_MODEL = "qwen2.5:3b"
DEFAULT_LM_STUDIO_MODEL = "deepseek-r1-distill-qwen-7b"
POSITIVE_CONTROL_REPOS = {"david-wiggs/test-resolved-vulnerabilities-java"}
CACHE_HOURS = 24
SCAN_FORMAT_VERSION = 2
SUPPORTED_MANIFESTS = {"pom.xml", "gradle.lockfile", "buildscript-gradle.lockfile", "verification-metadata.xml"}
SKIP_DIRS = {".git", ".gradle", "target", "build", "node_modules", "vendor"}


class ScanError(RuntimeError):
    pass


def run_command(args: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, cwd=cwd, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def read_repositories() -> list[str]:
    repos = [line.strip() for line in REPOS_FILE.read_text().splitlines()
             if line.strip() and not line.lstrip().startswith("#")]
    if len(repos) != 10:
        raise ScanError(f"repos.txt must contain exactly ten owner/repo entries; found {len(repos)}.")
    for repo in repos:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
            raise ScanError(f"Invalid repository entry: {repo!r}")
    return repos


def prepare_repo(repo: str) -> tuple[Path, str]:
    slug = repo.replace("/", "__")
    destination = REPOS_DIR / slug
    url = f"https://github.com/{repo}.git"
    if (destination / ".git").is_dir():
        print(f"  Updating {repo}…", flush=True)
        result = run_command(["git", "-C", str(destination), "pull", "--ff-only", "--depth=1"])
    else:
        print(f"  Cloning {repo}…", flush=True)
        destination.parent.mkdir(parents=True, exist_ok=True)
        result = run_command(["git", "clone", "--depth", "1", url, str(destination)])
    if result.returncode:
        raise ScanError(f"Git could not prepare {repo}: {(result.stderr or result.stdout).strip()}")
    head = run_command(["git", "-C", str(destination), "rev-parse", "HEAD"])
    if head.returncode:
        raise ScanError(f"Could not read commit for {repo}: {head.stderr.strip()}")
    return destination, head.stdout.strip()


def get_scanner_version() -> str:
    result = run_command(["osv-scanner", "--version"])
    if result.returncode:
        raise ScanError(f"Could not read OSV-Scanner version: {result.stderr.strip()}")
    return (result.stdout or result.stderr).strip()


def ollama_tags(host: str) -> set[str]:
    try:
        with urllib.request.urlopen(f"{host.rstrip('/')}/api/tags", timeout=5) as response:
            data = json.load(response)
    except (OSError, urllib.error.URLError, json.JSONDecodeError) as exc:
        raise ScanError(f"Cannot reach Ollama at {host}. Start the Ollama app or run `ollama serve`. ({exc})") from exc
    return {model.get("name", "") for model in data.get("models", [])}


def lm_studio_models(host: str) -> set[str]:
    try:
        with urllib.request.urlopen(f"{host.rstrip('/')}/models", timeout=5) as response:
            data = json.load(response)
    except (OSError, urllib.error.URLError, json.JSONDecodeError) as exc:
        raise ScanError(f"Cannot reach LM Studio at {host}. Start its local server. ({exc})") from exc
    return {model.get("id", "") for model in data.get("data", [])}


def cache_is_fresh(cache: dict, commit: str, scanner_version: str) -> bool:
    try:
        age = time.time() - float(cache["cached_at_epoch"])
        return (cache.get("commit") == commit and cache.get("scanner_version") == scanner_version
                and cache.get("scan_format_version") == SCAN_FORMAT_VERSION and age < CACHE_HOURS * 3600)
    except (KeyError, TypeError, ValueError):
        return False


def find_manifests(path: Path) -> list[Path]:
    manifests: list[Path] = []
    for current, directories, files in os.walk(path):
        directories[:] = [name for name in directories if name not in SKIP_DIRS]
        for name in sorted(SUPPORTED_MANIFESTS.intersection(files)):
            manifests.append(Path(current) / name)
    return sorted(manifests)


def run_osv_scan(manifests: list[Path]) -> dict:
    args = ["osv-scanner", "scan", "source", "--no-resolve", "--all-packages", "--format=json"]
    args.extend(f"--lockfile={manifest}" for manifest in manifests)
    result = run_command(args)
    # OSV-Scanner returns 1 when findings exist and 128 when no supported packages were found.
    if result.returncode == 128:
        return {"results": [], "scan_note": "OSV-Scanner found no supported package data."}
    if result.returncode not in (0, 1):
        detail = (result.stderr or result.stdout).strip()
        raise ScanError(f"OSV-Scanner failed with exit code {result.returncode}: {detail}")
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise ScanError(f"OSV-Scanner did not return valid JSON: {(result.stderr or result.stdout)[:1000]}") from exc


def findings_from(scan: dict) -> tuple[int, list[dict]]:
    package_count = 0
    findings: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    for result in scan.get("results", []):
        for entry in result.get("packages", []):
            package_count += 1
            package = entry.get("package", {})
            for vuln in entry.get("vulnerabilities", []):
                vuln_id = vuln.get("id") or "unknown-advisory"
                key = (str(package.get("name", "")), str(package.get("version", "")), vuln_id)
                if key in seen:
                    continue
                seen.add(key)
                severity = ""
                severities = vuln.get("severity") or []
                if severities:
                    severity = str(severities[0].get("score", ""))
                aliases = vuln.get("aliases") or []
                refs = [ref.get("url", "") for ref in vuln.get("references", []) if ref.get("url")]
                fixed_versions = sorted({
                    event.get("fixed", "")
                    for affected in vuln.get("affected", [])
                    if (affected.get("package", {}).get("name") == package.get("name")
                        and str(affected.get("package", {}).get("ecosystem", "")).lower() == str(package.get("ecosystem", "")).lower())
                    for version_range in affected.get("ranges", [])
                    for event in version_range.get("events", [])
                    if event.get("fixed")
                })
                findings.append({
                    "id": vuln_id,
                    "aliases": aliases,
                    "summary": (vuln.get("summary") or vuln.get("details") or "").strip()[:1200],
                    "package": package.get("name", "unknown"),
                    "version": package.get("version", "unknown"),
                    "ecosystem": package.get("ecosystem", "Maven"),
                    "severity_score": severity,
                    "fixed_versions": fixed_versions,
                    "source": result.get("source", {}).get("path", ""),
                    "references": refs[:5],
                    "osv_url": f"https://osv.dev/{vuln_id}",
                })
    return package_count, findings


def normalize_scan_paths(scan: dict, repo_path: Path) -> None:
    """Keep evidence paths portable in cache and published reports."""
    for result in scan.get("results", []):
        source = result.get("source", {})
        raw_path = source.get("path")
        if not raw_path:
            continue
        try:
            source["path"] = Path(raw_path).resolve().relative_to(repo_path.resolve()).as_posix()
        except (OSError, ValueError):
            pass


def local_summary(provider: str, host: str, model: str, repo: str, commit: str,
                  package_count: int, findings: list[dict]) -> dict:
    message = {
        "repository": repo,
        "commit": commit,
        "package_count": package_count,
        "finding_count": len(findings),
        "findings": [
            {key: finding[key] for key in ("id", "aliases", "package", "version", "severity_score", "fixed_versions", "osv_url")}
            for finding in findings[:8]
        ],
        "additional_findings_not_shown": max(0, len(findings) - 8),
    }
    if findings:
        required_sentences = (
            f"OSV-Scanner matched exactly {len(findings)} known advisories among {package_count} extracted package records. "
            "These are dependency-version matches; they do not establish whether affected code is reachable at runtime, "
            "so review dependency scope and the linked advisory details."
        )
    else:
        required_sentences = (
            f"OSV-Scanner found no known advisory matches among {package_count} extracted package records at scan time. "
            "This bounded manifest scan is not a guarantee that the project has no security issues."
        )
    prompt = (
        "Return exactly these two report sentences, verbatim. Do not add any other text, analysis, tags, CVEs, versions, "
        "or claims.\n\n"
        + required_sentences
        + "\n\nScan evidence (context only):\n"
        + json.dumps(message, ensure_ascii=False)
    )
    messages = [
        {"role": "system", "content": "You summarize software dependency scan results accurately and cautiously. Give only the final concise report; do not include private reasoning or analysis tags."},
        {"role": "user", "content": prompt},
    ]
    if provider == "ollama":
        url = f"{host.rstrip('/')}/api/chat"
        body = {"model": model, "stream": False, "messages": messages, "options": {"temperature": 0.1}}
    else:
        url = f"{host.rstrip('/')}/chat/completions"
        body = {"model": model, "stream": False, "messages": messages, "temperature": 0.1, "max_tokens": 1024}
    payload = json.dumps(body).encode()
    request = urllib.request.Request(
        url, data=payload,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=600) as response:
            data = json.load(response)
        if provider == "ollama":
            content = data.get("message", {}).get("content", "").strip()
            usage = {
                "prompt_tokens": data.get("prompt_eval_count", 0),
                "completion_tokens": data.get("eval_count", 0),
            }
        else:
            choice = (data.get("choices") or [{}])[0]
            content = (choice.get("message") or {}).get("content", "").strip()
            usage = data.get("usage") or {}
            content = re.sub(r"<think>.*?</think>", "", content, flags=re.DOTALL).strip()
            if "<think>" in content:
                content = content.split("<think>", 1)[0].strip()
            try:
                parsed = json.loads(content)
                if isinstance(parsed, dict) and isinstance(parsed.get("summary"), str):
                    content = parsed["summary"].strip()
            except json.JSONDecodeError:
                pass
        if not content:
            raise ScanError(f"{provider} returned an empty summary for {repo}.")
        return {
            "text": content,
            "prompt_tokens": usage.get("prompt_tokens", 0),
            "completion_tokens": usage.get("completion_tokens", 0),
        }
    except (OSError, urllib.error.URLError, json.JSONDecodeError) as exc:
        raise ScanError(f"{provider} request failed for {repo}: {exc}") from exc


def compact_for_model(package_count: int, findings: list[dict]) -> list[dict]:
    return [{key: finding[key] for key in ("id", "aliases", "package", "version", "severity_score", "fixed_versions", "osv_url")}
            for finding in findings[:8]]


def evidence_checked_summary(candidate: str, package_count: int, findings: list[dict]) -> tuple[str, str]:
    # Some local models echo the supplied context after the answer. Keep only
    # the summary itself so prompt data does not leak into the published report.
    text = re.split(r"\n\s*(?:Scan evidence \(context only\):|```json)", candidate.strip(), maxsplit=1)[0].strip()
    unsafe = re.search(r"\b(?:secure|safe|exploitable|resolved|fixed|vulnerability-free|no vulnerabilities|no security concerns)\b", text, re.I)
    ids_in_text = re.findall(r"\b(?:GHSA-[a-z0-9-]+|CVE-\d{4}-\d+)\b", text, re.I)
    known_ids = {finding["id"].upper() for finding in findings}
    known_ids.update(alias.upper() for finding in findings for alias in finding.get("aliases", []))
    invented_id = any(item.upper() not in known_ids for item in ids_in_text)
    if unsafe:
        reason = "deterministic fallback (unsupported impact claim)"
    elif invented_id:
        reason = "deterministic fallback (advisory ID not in scanner data)"
    elif findings and (str(len(findings)) not in text or "advisory" not in text.lower() or not re.search(r"reachab|runtime|version match", text, re.I)):
        reason = "deterministic fallback (missing evidence or scope caveat)"
    elif not findings and ("no known advisory matches" not in text.lower() or not re.search(r"does not prove|not prove|not a guarantee", text, re.I)):
        reason = "deterministic fallback (missing clean-scan caveat)"
    else:
        return text, "passed evidence checks"

    if findings:
        fallback = (f"OSV-Scanner matched {len(findings)} known advisories among {package_count} extracted package records. "
                    "These are dependency-version matches and do not establish runtime reachability; review module scope and linked advisories.")
    elif package_count:
        fallback = (f"OSV-Scanner found no known advisory matches among {package_count} extracted package records at scan time. "
                    "This bounded scan does not prove that the project has no vulnerabilities.")
    else:
        fallback = "OSV-Scanner found no supported package data; this is not a clean scan."
    return fallback, reason


def analyze_repo(repo: str, path: Path, commit: str, scanner_version: str, provider: str,
                 model: str, host: str, refresh: bool, refresh_summaries: bool, use_model: bool) -> dict:
    cache_path = CACHE_DIR / f"{repo.replace('/', '__')}.json"
    cache: dict = {}
    if cache_path.is_file():
        try:
            cache = json.loads(cache_path.read_text())
        except (OSError, json.JSONDecodeError):
            cache = {}

    scan_cache_hit = not refresh and cache_is_fresh(cache, commit, scanner_version)
    if scan_cache_hit:
        print(f"  Using cached OSV scan for {repo} ({commit[:10]}).", flush=True)
        scan = cache["scan"]
        scan_time = cache.get("scanned_at", "cached")
        manifest_paths = cache.get("manifest_paths", [])
    else:
        manifest_paths = [str(item.relative_to(path)) for item in find_manifests(path)]
        if not manifest_paths:
            scan = {"results": [], "scan_note": "No supported Java dependency manifests were found."}
            scan_time = datetime.now(timezone.utc).isoformat(timespec="seconds")
        else:
            print(f"  Found {len(manifest_paths)} supported manifests; scanning declared versions (no dependency resolution).", flush=True)
            scan = run_osv_scan([path / item for item in manifest_paths])
            scan_time = datetime.now(timezone.utc).isoformat(timespec="seconds")
        cache["cached_at_epoch"] = time.time()

    normalize_scan_paths(scan, path)

    # Save the advisory scan before asking the local model, so an Ollama hiccup
    # does not force an unchanged repository to be queried again.
    cache.update({
        "commit": commit,
        "scanner_version": scanner_version,
        "scan_format_version": SCAN_FORMAT_VERSION,
        "scanned_at": scan_time,
        "manifest_paths": manifest_paths,
        "scan": scan,
    })
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps(cache, indent=2, ensure_ascii=False) + "\n")

    package_count, findings = findings_from(scan)
    fingerprint = hashlib.sha256(json.dumps({"packages": package_count, "findings": findings}, sort_keys=True).encode()).hexdigest()
    model_key = f"{provider}/{model}" if use_model else "Ollama skipped (scan-only)"
    summary_cache_hit = (use_model and not refresh_summaries and cache.get("commit") == commit and cache.get("model") == model_key
                         and cache.get("analysis_fingerprint") == fingerprint and cache.get("analysis"))
    if summary_cache_hit:
        analysis = cache["analysis"]
        model_usage = {"prompt_tokens": 0, "completion_tokens": 0}
        analysis_validation = cache.get("analysis_validation", "cached")
        print(f"  Using cached {provider} summary for {repo}.", flush=True)
    elif use_model:
        print(f"  Summarizing locally with {model_key}…", flush=True)
        summary = local_summary(provider, host, model, repo, commit, package_count, compact_for_model(package_count, findings))
        analysis, analysis_validation = evidence_checked_summary(summary["text"], package_count, findings)
        model_usage = {"prompt_tokens": summary["prompt_tokens"], "completion_tokens": summary["completion_tokens"]}
    else:
        if package_count == 0:
            analysis = "OSV-Scanner found no supported package data in this repository; this is not a clean scan."
        elif findings:
            analysis = f"OSV-Scanner matched {len(findings)} known advisories among {package_count} extracted package records. Review the advisory links and fixed versions below."
        else:
            analysis = f"OSV-Scanner found no known advisory matches among {package_count} extracted package records at scan time. This does not establish that the repository is secure."
        model_usage = {"prompt_tokens": 0, "completion_tokens": 0}
        analysis_validation = "deterministic (scan-only)"

    record = {
        "repository": repo,
        "positive_control": repo in POSITIVE_CONTROL_REPOS,
        "url": f"https://github.com/{repo}",
        "commit": commit,
        "scanner_version": scanner_version,
        "scan_format_version": SCAN_FORMAT_VERSION,
        "manifest_count": len(manifest_paths),
        "manifest_paths": manifest_paths,
        "scanned_at": scan_time,
        "cached_at_epoch": cache.get("cached_at_epoch", time.time()) if scan_cache_hit else time.time(),
        "package_count": package_count,
        "finding_count": len(findings),
        "findings": findings,
        "analysis": analysis,
        "analysis_validation": analysis_validation,
        "model_usage": model_usage,
        "scan_cache_hit": scan_cache_hit,
        "summary_cache_hit": bool(summary_cache_hit),
        "model": model_key,
        "analysis_fingerprint": fingerprint,
        "scan": scan,
        "status": "no_package_data" if package_count == 0 else ("findings" if findings else "no_known_matches"),
    }
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n")
    return record


def markdown_report(records: list[dict], model: str, use_model: bool, provider: str) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    scanned = sum(record.get("status") != "error" for record in records)
    total_packages = sum(record.get("package_count", 0) for record in records)
    total_findings = sum(record.get("finding_count", 0) for record in records)
    scan_hits = sum(bool(record.get("scan_cache_hit")) for record in records)
    summary_hits = sum(bool(record.get("summary_cache_hit")) for record in records)
    prompt_tokens = sum(record.get("model_usage", {}).get("prompt_tokens", 0) for record in records)
    completion_tokens = sum(record.get("model_usage", {}).get("completion_tokens", 0) for record in records)
    validated_summaries = sum(record.get("analysis_validation") == "passed evidence checks" for record in records)
    summary_fallbacks = sum(str(record.get("analysis_validation", "")).startswith("deterministic fallback") for record in records)
    lines = [
        "# Ten-repository Java dependency security scan",
        "",
        f"Generated: {now}  ",
        f"Local model: `{model}`  ",
        "Vulnerability data: OSV-Scanner / OSV.dev",
        "",
        f"**Scorecard:** {scanned}/{len(records)} repositories scanned · {total_packages} package records · {total_findings} advisory matches · {scan_hits} OSV cache hits · {summary_hits} summary cache hits",
        (f"**Cost per run:** $0.00 model API spend ({provider} runs locally; {prompt_tokens} prompt and {completion_tokens} completion tokens this run; hardware/electricity excluded)."
         if use_model else "**Cost per run:** $0.00 in model/API charges (scan-only; no local model was invoked)."),
        (f"**Summary guard:** {validated_summaries}/{len(records)} model summaries passed evidence checks; {summary_fallbacks} used deterministic fallback wording."
         if use_model else "**Summary guard:** local model was skipped."),
        "",
        "| Repository | Commit | Manifests | Package records | Findings | Scan status | Cache |",
        "|---|---:|---:|---:|---:|---|---|",
    ]
    for record in records:
        status = {"findings": "Findings", "no_known_matches": "No known matches", "no_package_data": "No package data", "error": "Error"}.get(record["status"], record["status"])
        cache_status = "scan + summary" if record.get("scan_cache_hit") and record.get("summary_cache_hit") else ("scan" if record.get("scan_cache_hit") else "—")
        role = " (positive control)" if record.get("positive_control") else ""
        lines.append(f"| [{record['repository']}]({record['url']}){role} | `{record.get('commit', '')[:10]}` | {record.get('manifest_count', 0)} | {record.get('package_count', 0)} | {record.get('finding_count', 0)} | {status} | {cache_status} |")
    lines += ["", "> Positive control: `david-wiggs/test-resolved-vulnerabilities-java` intentionally pins vulnerable dependencies in its main Maven build. Its matches demonstrate detection and are excluded from real-project findings.", "", "> A clean result only means OSV-Scanner found no known advisory match in the package data it extracted. It is not a guarantee that the repository is secure.", ""]
    for record in records:
        heading = record["repository"] + (" — positive control" if record.get("positive_control") else "")
        lines += [f"## {heading}", "", f"Commit: `{record.get('commit', 'unknown')}`  ", f"Scan time: {record.get('scanned_at', 'unknown')}", ""]
        if record["status"] == "error":
            lines += [f"Scan error: {record['error']}", ""]
            continue
        lines += [record.get("analysis", "No local summary was generated."), ""]
        if record.get("findings"):
            lines += ["| Advisory | Package | Version | CVSS vector | Fixed version | Source |", "|---|---|---:|---|---|---|"]
            for finding in record["findings"]:
                title = finding["id"]
                aliases = ", ".join(finding.get("aliases", []))
                if aliases:
                    title += f" ({aliases})"
                score = finding.get("severity_score") or "—"
                fixed = ", ".join(finding.get("fixed_versions", [])) or "—"
                lines.append(f"| [{title}]({finding['osv_url']}) | `{finding['package']}` | `{finding['version']}` | {score} | `{fixed}` | `{finding.get('source', '')}` |")
            lines.append("")
    lines += ["## Scope and limits", "", "- Repositories are shallow-cloned from their default branches; results are tied to the commit shown above.", "- The score covers supported dependency manifests/lockfiles found in each repository. Maven dependency resolution is disabled to keep this ten-repo run quick; transitive dependencies are not included unless explicitly declared in a scanned file.", "- The scanner checks dependency advisories, not every source-code vulnerability or whether a vulnerable dependency path is reachable at runtime.", "- Repository source is not sent to the local model. Only compact scanner findings and repository metadata are sent to the selected local provider. GitHub and OSV.dev are contacted to fetch repositories and vulnerability data.", "- Results are cached for 24 hours per repository commit, scanner version, and scan format. Use `--refresh` to query OSV again.", ""]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan ten Java repositories with OSV-Scanner and a local model.")
    parser.add_argument("--refresh", action="store_true", help="ignore cached OSV results and query again")
    parser.add_argument("--refresh-summaries", action="store_true", help="run the local model for every repository, even when a summary is cached")
    parser.add_argument("--scan-only", action="store_true", help="skip local inference and produce a deterministic OSV findings tally")
    parser.add_argument("--provider", choices=("ollama", "lm-studio"), default=os.environ.get("LOCAL_MODEL_PROVIDER", "ollama"), help="local inference server (default: ollama)")
    parser.add_argument("--model", help="model name/ID; defaults to qwen2.5:3b for Ollama or deepseek-r1-distill-qwen-7b for LM Studio")
    parser.add_argument("--ollama-host", default=os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434"))
    parser.add_argument("--lm-studio-host", default=os.environ.get("LM_STUDIO_HOST", "http://127.0.0.1:1234/v1"))
    args = parser.parse_args()

    for command in ("git", "osv-scanner"):
        if shutil.which(command) is None:
            print(f"Error: required command '{command}' is missing.", file=sys.stderr)
            if command == "osv-scanner":
                print("Install it with: brew install osv-scanner", file=sys.stderr)
            return 2
    try:
        repositories = read_repositories()
        use_model = not args.scan_only
        model = args.model or os.environ.get("OLLAMA_MODEL" if args.provider == "ollama" else "LM_STUDIO_MODEL") or (DEFAULT_MODEL if args.provider == "ollama" else DEFAULT_LM_STUDIO_MODEL)
        host = args.ollama_host if args.provider == "ollama" else args.lm_studio_host
        model_label = f"{args.provider}/{model}" if use_model else "Local model skipped (scan-only)"
        if use_model:
            model_tags = ollama_tags(host) if args.provider == "ollama" else lm_studio_models(host)
            if model not in model_tags:
                if args.provider == "ollama":
                    raise ScanError(f"Ollama model '{model}' is not installed. Pull it with: ollama pull {model}")
                raise ScanError(f"LM Studio model '{model}' is not available at {host}.")
        scanner_version = get_scanner_version()
        mode = f"local {model_label}" if use_model else "scan-only mode (local inference skipped)"
        print(f"Scanning {len(repositories)} Java repositories with {scanner_version}; summaries use {mode}.\n", flush=True)
        records: list[dict] = []
        for index, repo in enumerate(repositories, 1):
            print(f"[{index}/{len(repositories)}] {repo}", flush=True)
            try:
                path, commit = prepare_repo(repo)
                record = analyze_repo(repo, path, commit, scanner_version, args.provider, model, host, args.refresh, args.refresh_summaries, use_model)
            except (ScanError, OSError) as exc:
                record = {"repository": repo, "positive_control": repo in POSITIVE_CONTROL_REPOS, "url": f"https://github.com/{repo}", "status": "error", "error": str(exc), "package_count": 0, "finding_count": 0, "findings": []}
                print(f"  Error: {exc}", file=sys.stderr, flush=True)
            records.append(record)

        REPORT_DIR.mkdir(parents=True, exist_ok=True)
        report = markdown_report(records, model_label, use_model, args.provider)
        (REPORT_DIR / "latest.md").write_text(report)
        (REPORT_DIR / "latest.json").write_text(json.dumps(records, indent=2, ensure_ascii=False) + "\n")
        print("\n" + report)
        print(f"Saved report: {REPORT_DIR / 'latest.md'}")
        print(f"Saved machine-readable results: {REPORT_DIR / 'latest.json'}")
        return 1 if any(record["status"] == "error" for record in records) else 0
    except ScanError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
