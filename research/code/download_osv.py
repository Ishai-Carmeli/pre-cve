"""
download_osv.py - download the public OSV vulnerability database for one ecosystem (default: PyPI)
and unpack it into plain JSON files, one file per vulnerability. The command is in cli.py:

    python cli.py download                      # -> research/osv_run/osv_data/PyPI/*.json
    python cli.py download --workdir my_run     # -> my_run/osv_data/PyPI/*.json
    python cli.py download --out-dir my_osv     # -> my_osv/PyPI/*.json
    python cli.py download --force              # download again (OSV is updated every day)
    python cli.py download --zip all.zip        # you already downloaded the zip by hand

Source: https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip  (public, no key, no payment).
The OSV database already merges the PyPA advisory database, the GitHub advisory database and others,
so one download replaces both sources used by build_dataset.py.

Only the Python standard library is needed.
"""
from __future__ import annotations

import os
import shutil
import sys
import time
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass

URL = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"


@dataclass(frozen=True)
class DownloadSettings:
    """The options of the download command. cli.py creates it directly from the command line, so every field has the
    name of an option there. The properties give the full paths."""
    # folder for everything that has no path of its own
    workdir: str
    # name of the OSV database, e.g. "PyPI"
    ecosystem: str = "PyPI"
    # parent folder of the records, None = in the work folder
    out_dir: str | None = None
    # where to download from, None = the public OSV address
    url: str | None = None
    # a zip that is already on this computer, None = download it
    local_zip: str | None = None
    # download and extract again even if there are records
    force: bool = False
    # don't delete the downloaded zip after extracting it
    keep_zip: bool = False

    @property
    def osv_dir(self) -> str:
        return self.out_dir or os.path.join(self.workdir, "osv_data")

    @property
    def records_dir(self) -> str:
        return os.path.join(self.osv_dir, self.ecosystem)

    @property
    def download_url(self) -> str:
        return self.url or URL.format(eco=self.ecosystem)


def _mb(n: int) -> str:
    return f"{n / 1e6:,.1f} MB"


def fetch_zip(url: str, dest: str, retries: int = 3) -> None:
    """Download `url` to `dest` (through a .part file, so a broken download never looks complete).
    Raises RuntimeError if it still fails after the retries."""
    part = dest + ".part"
    last = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "precve-osv-downloader/1.0"})
            with urllib.request.urlopen(req, timeout=60) as r, open(part, "wb") as f:
                total = int(r.headers.get("Content-Length") or 0)
                got, tick = 0, time.time()
                while True:
                    chunk = r.read(1 << 20)
                    if not chunk:
                        break
                    f.write(chunk)
                    got += len(chunk)
                    if time.time() - tick > 2:
                        pct = f" ({got * 100 // total}%)" if total else ""
                        print(f"  downloaded {_mb(got)}{pct}", end="\r", flush=True)
                        tick = time.time()
            if total and got != total:
                raise OSError(f"incomplete download ({got} of {total} bytes)")
            os.replace(part, dest)
            print(f"  downloaded {_mb(os.path.getsize(dest))}          ")
            return
        except urllib.error.HTTPError as e:
            last = e
            print(f"attempt {attempt}/{retries} failed: HTTP {e.code} {e.reason}", file=sys.stderr)
            if e.code in (401, 403, 404):          # retrying will not help
                break
        except (urllib.error.URLError, OSError) as e:
            last = e
            print(f"attempt {attempt}/{retries} failed: {e}", file=sys.stderr)
        time.sleep(3 * attempt)
    if os.path.exists(part):
        os.remove(part)
    raise RuntimeError(f"\ncould not download {url}\n  last error: {last}\n"
                       f"  manual fallback: open that URL in a browser, save the file, then run again with "
                       f"--zip <file>")


def extract(zip_path: str, out_dir: str) -> int:
    """Extract every .json member into `out_dir` (flat; only the base name is used, so a hostile
    zip cannot write outside the folder). Returns the number of records, and raises RuntimeError if the zip is
    corrupt."""
    os.makedirs(out_dir, exist_ok=True)
    n = 0
    with zipfile.ZipFile(zip_path) as z:
        bad = z.testzip()
        if bad:
            raise RuntimeError(f"the zip file is corrupt (first bad member: {bad}); delete it and download again")
        for info in z.infolist():
            name = os.path.basename(info.filename)
            if info.is_dir() or not name.endswith(".json"):
                continue
            with z.open(info) as src, open(os.path.join(out_dir, name), "wb") as dst:
                shutil.copyfileobj(src, dst)
            n += 1
    return n


def download_records(settings: DownloadSettings) -> None:
    """Get the records of one ecosystem as JSON files, unless they are already there. Raises RuntimeError if the
    download fails or the zip has no usable records, and FileNotFoundError if the local zip doesn't exist."""
    records_dir = settings.records_dir
    have = len([f for f in os.listdir(records_dir) if f.endswith(".json")]) if os.path.isdir(records_dir) else 0
    if have and not settings.force:
        print(f"{records_dir} already holds {have:,} records - nothing to do (use --force to refresh)")
        return

    os.makedirs(settings.osv_dir, exist_ok=True)
    if settings.local_zip:
        zip_path = settings.local_zip
        print(f"using local zip {zip_path}")
    else:
        zip_path = os.path.join(settings.osv_dir, f"{settings.ecosystem}-all.zip")
        print(f"downloading {settings.download_url}")
        fetch_zip(settings.download_url, zip_path)

    if settings.force and os.path.isdir(records_dir):
        # do not mix old and new records
        shutil.rmtree(records_dir)
    print(f"extracting to {records_dir} ...")
    n = extract(zip_path, records_dir)
    if n == 0:
        raise RuntimeError("the zip contained no .json records - wrong file?")
    with open(os.path.join(records_dir, "_source.txt"), "w") as f:
        f.write(f"url: {settings.download_url}\ndownloaded: {time.strftime('%Y-%m-%d %H:%M:%S')}\nrecords: {n}\n")
    if not settings.local_zip and not settings.keep_zip:
        os.remove(zip_path)
    print(f"done: {n:,} OSV records in {records_dir}")
