"""
osv_records.py - finds the fix commits listed in the OSV records. It only reads the records: no git, no network.

    fixes, stats = collect_fixes("osv_data/PyPI")

    fixes  ->  {"owner/name": {sha: {"ids": {"PYSEC-...", "GHSA-..."}, "published": date, "evidence": {"fix_ref"}}}}
    stats  ->  how many records were read, skipped and used
"""
from __future__ import annotations

import json
import os
import re
from collections import Counter

from dataset_types import EVIDENCE_ORDER, Evidence, EvidenceCounts, FixInfo, FixLink, Fixes, MalStats, OsvRecord, OsvStats
from git_service import parse_commit_link, parse_repo_link

_HEX = re.compile(r"^[0-9a-f]{7,40}$")


def is_pypi(rec: OsvRecord) -> bool:
    return any(str((a.get("package") or {}).get("ecosystem", "")).split(":")[0] == "PyPI"
               for a in rec.get("affected") or [])


def extract_fixes(rec: OsvRecord, strict: bool = False, stats: OsvStats | None = None) -> list[FixLink]:
    """-> [(repo 'owner/name' lowercase, commit sha lowercase, evidence)] found in one OSV record.
    `stats` (a Counter, optional) counts the INTRODUCED links that were ignored."""
    out: list[FixLink] = []
    for a in rec.get("affected") or []:
        for rg in a.get("ranges") or []:
            if rg.get("type") == "GIT" and rg.get("repo"):
                repo = parse_repo_link(str(rg["repo"]))
                if repo is None:
                    continue
                for e in rg.get("events") or []:
                    fx = str(e.get("fixed", "")).strip().lower()
                    if _HEX.match(fx):
                        out.append((repo, fx, "git_range"))
    for ref in rec.get("references") or []:
        if not isinstance(ref, dict):
            continue
        commit = parse_commit_link(str(ref.get("url", "")))
        if commit is None:
            continue
        if ref.get("type") == "INTRODUCED":          # the commit that created the bug, never the fix
            if stats is not None:
                stats["introduced_ref_skipped"] += 1
            continue
        ev: Evidence = "fix_ref" if ref.get("type") == "FIX" else "web_ref"
        if strict and ev == "web_ref":
            continue
        repo, sha = commit
        out.append((repo, sha, ev))
    return out


def repos_in(rec: OsvRecord) -> set[str]:
    """lower-case owner/name of every GitHub repo mentioned in a record (reference links + GIT ranges)."""
    urls = [str(r.get("url", "")) for r in rec.get("references") or [] if isinstance(r, dict)]
    urls += [str(rg.get("repo", "")) for a in rec.get("affected") or [] for rg in a.get("ranges") or []
             if isinstance(rg, dict)]
    return {repo for repo in map(parse_repo_link, urls) if repo is not None}


def count_malware_record(rec: OsvRecord, stats: OsvStats, malware: MalStats) -> None:
    """Add one malware (MAL-) record to the statistics: does it mention a GitHub repo, and would it have been
    taken as a fix commit without the MAL filter?"""
    repos = repos_in(rec)
    malware["repos"] |= repos
    stats["mal_with_repo"] += bool(repos)
    if extract_fixes(rec):
        stats["mal_with_commit_link"] += 1
        malware["commit_repos"] |= repos


def collect_fixes(osv_dir: str, strict: bool = False, any_ecosystem: bool = False,
                  mal: MalStats | None = None) -> tuple[Fixes, OsvStats]:
    """Read every record -> ({repo: {sha: {"ids": set, "published": str, "evidence": set}}}, Counter).
    `mal` (optional dict) is filled with sets measured on the records themselves: "repos" (GitHub repos
    mentioned by MAL records), "commit_repos" (those with a commit link) and "other_repos" (repos
    mentioned by any non-MAL record)."""
    fixes: Fixes = {}
    st: OsvStats = Counter()
    for root, _, files in os.walk(osv_dir):
        for fn in sorted(files):
            if not fn.endswith(".json"):
                continue
            try:
                with open(os.path.join(root, fn), encoding="utf-8") as fh:
                    rec: OsvRecord = json.load(fh)
            except (OSError, ValueError):
                st["unreadable_files"] += 1
                continue
            if not isinstance(rec, dict) or "id" not in rec:
                st["not_an_osv_record"] += 1
                continue
            st["records"] += 1
            if rec.get("withdrawn"):
                st["withdrawn_skipped"] += 1
                continue
            st["prefix_" + (str(rec["id"]).split("-")[0] or "?")] += 1
            if str(rec["id"]).startswith("MAL-"):      # malicious package: no fix commit to learn from
                st["mal_skipped"] += 1
                if mal is not None:
                    count_malware_record(rec, st, mal)
                continue
            if mal is not None:
                mal["other_repos"] |= repos_in(rec)
            if not any_ecosystem and not is_pypi(rec):
                st["non_pypi_skipped"] += 1
                continue
            found = extract_fixes(rec, strict, st)
            if not found:
                st["records_without_commit"] += 1
                continue
            st["records_with_commit"] += 1
            for repo, sha, ev in found:
                d = fixes.setdefault(repo, {}).setdefault(sha, {"ids": set(), "published": "", "evidence": set()})
                d["ids"].add(str(rec["id"]))
                d["evidence"].add(ev)
                pub = str(rec.get("published") or "")
                if pub and (not d["published"] or pub < d["published"]):
                    d["published"] = pub
    # a short sha (7-39 chars) cannot be fetched from GitHub: merge it into the matching full sha, else drop it
    for repo in list(fixes):
        shas = fixes[repo]
        fulls = [s for s in shas if len(s) == 40]
        for s in [s for s in shas if len(s) < 40]:
            info = shas.pop(s)
            cand = [f for f in fulls if f.startswith(s)]
            if len(cand) == 1:
                t = shas[cand[0]]
                t["ids"] |= info["ids"]
                t["evidence"] |= info["evidence"]
                if info["published"] and (not t["published"] or info["published"] < t["published"]):
                    t["published"] = info["published"]
                st["short_sha_merged"] += 1
            else:
                st["short_sha_dropped"] += 1
        if not shas:
            del fixes[repo]
    return fixes, st


def evidence_rank(info: FixInfo) -> int:
    """Position of the commit's strongest evidence in EVIDENCE_ORDER: 0 = it has a git_range link,
    1 = its best link is fix_ref, 2 = only web_ref links (also used if no evidence is recorded)."""
    return min((EVIDENCE_ORDER.index(e) for e in info["evidence"]), default=len(EVIDENCE_ORDER) - 1)


def count_evidence(fixes: Fixes) -> EvidenceCounts:
    """Count each fix commit once, by its strongest evidence: git_range, else fix_ref, else web_ref.
    The three counts never overlap and add up to the number of unique fix commits."""
    counts: EvidenceCounts = Counter()
    for shas in fixes.values():
        for d in shas.values():
            counts[EVIDENCE_ORDER[evidence_rank(d)]] += 1
    return counts


def primary_id(ids: set[str]) -> str:
    return sorted(ids, key=lambda i: (not i.startswith(("PYSEC", "GHSA")), i))[0]
