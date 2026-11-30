# Training a new model from the OSV database (instead of pypa + GHSA)

One command, `run_osv_pipeline.py`, runs the whole process: download OSV, build the dataset, train the model. No existing file is modified, and the existing `model.joblib` is never touched.

| File | What it does |
|---|---|
| `run_osv_pipeline.py` | **Entry point.** Runs the three steps in order and keeps everything in one folder (`research/osv_run/`) |
| `download_osv.py` | Step 1: downloads OSV's `PyPI/all.zip` and extracts it to JSON files (one record per file) |
| `build_dataset_osv.py` | Step 2: reads the OSV records, fetches the code from GitHub and builds `dataset_osv.jsonl` |
| `train_model.py` (existing) | Step 3: cross-validation and training; writes `model_osv.joblib` |

`run_osv_pipeline.py` only launches the other three scripts with the right paths and flags. Each of them can also be run on its own (see "Running step by step").

## Setup (once)
1. Put `download_osv.py`, `build_dataset_osv.py` and `run_osv_pipeline.py` **in the same folder** as `train_model.py` and `commit_analyzer.py`. They import the file filters from there, so training and usage filter exactly the same files. Run the commands below from this folder.
2. Run `pip install -r requirements.txt` and make sure `git` is installed. The new files themselves use only the standard library.
3. Network access to `storage.googleapis.com` and `github.com` is required.

## Running
```
python run_osv_pipeline.py --max-repos 50     # a small trial first (minutes)
python run_osv_pipeline.py                    # everything (hours; can be stopped and resumed)
python run_osv_pipeline.py --no-train         # stop after the dataset, no training
```
Recommended order: a small trial first, then `--no-train` to inspect the dataset, and only then the full run with training.

Without `--no-train`, training starts after the dataset is built and the run ends with `all done` and the dataset and model paths. With `--no-train` it prints `dataset ready: ...` and stops.

### Outputs (in the `research/osv_run/` folder, next to `research/code/`, wherever you run the command from; change it with `--workdir`)
- `osv_data/PyPI/*.json` OSV records
- `dataset_osv.jsonl` the dataset
- `dataset_osv.jsonl.done` repos that are finished (used to resume)
- `fixes_osv.json` the fix commits that were found (`{repo: {sha: id}}`)
- `features_osv.pkl` feature cache
- `model_osv.joblib` **the new model**

### All flags of `run_osv_pipeline.py`
| Flag | Default | Meaning |
|---|---|---|
| `--workdir` | `research/osv_run` | folder for all outputs |
| `--max-repos N` | 0 (all) | process only N repos, for a small trial |
| `--threads` | 8 | repos processed in parallel |
| `--depth` | 120 | how much history is fetched around the first fix |
| `--max-pos-per-repo` | 12 | maximum fix commits per repo |
| `--strict` | off | reliable links only (`git_range` and `fix_ref`), no `web_ref` |
| `--refresh` | off | download OSV again (it is updated daily) |
| `--zip FILE` | none | use a zip you downloaded by hand |
| `--no-train` | off | stop after building the dataset |

### Stopping and resuming
You can stop (Ctrl-C) and run the same command again:
- Step 1 is skipped when the records already exist (`--refresh` forces a new download).
- Step 2 continues where it stopped: finished repos are recorded in `dataset_osv.jsonl.done`.
- Step 3 checks whether the dataset is newer than the feature cache. If so, it deletes `features_osv.pkl` and prints `dataset changed since the last run -> features will be recomputed`.

## Running step by step (for full control)
These commands are identical to what `run_osv_pipeline.py` runs inside, including the same tidy `research/osv_run/` folder, so the records are not mixed with the project files. Run them from `research/code/` (where `train_model.py` is); `../osv_run` is `research/osv_run`:
```
# Step 1: download. Creates ../osv_run/osv_data/PyPI/ with the records
python download_osv.py --out-dir ../osv_run/osv_data

# Step 2: dataset
python build_dataset_osv.py --osv-dir ../osv_run/osv_data/PyPI --dry-run     # statistics only, no git
python build_dataset_osv.py --osv-dir ../osv_run/osv_data/PyPI --out ../osv_run/dataset_osv.jsonl --dump-fixes ../osv_run/fixes_osv.json

# Step 3: training
python train_model.py --data ../osv_run/dataset_osv.jsonl --cache ../osv_run/features_osv.pkl --out ../osv_run/model_osv.joblib
```
Step 1 creates the `research/osv_run/` folder (if it does not exist), so it must run first. `build_dataset_osv.py` does not create folders by itself.

The other flags (`--threads`, `--depth`, `--max-pos-per-repo`, `--max-repos`, `--strict`) are added to step 2 exactly as in the pipeline.

**Important:** `train_model.py` loads an existing cache without checking whether the dataset changed. In a manual run, if you rebuilt the dataset, first delete `../osv_run/features_osv.pkl` or give `--cache` a new name. `run_osv_pipeline.py` does this for you.

Flags available only when running `build_dataset_osv.py` directly (the pipeline does not pass them): `--neg-per-pos` (default 2), `--offset N` (skip the first N repos, e.g. for a separate hold-out set), `--dry-run`, `--skip`, `--seed`, `--any-ecosystem`.

## If the download fails
Open `https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip` in a browser, save the file and run:
`python run_osv_pipeline.py --zip all.zip`

## How the dataset is built (step 2)
1. Read every OSV record of PyPI that was not withdrawn (`withdrawn`).
2. Fix commits are taken from three places and stored in the `evidence` field:
   - `git_range`: a GIT range with `fixed` (most reliable)
   - `fix_ref`: a link of type FIX that points to a commit
   - `web_ref`: any other link to a commit (noisier; `--strict` leaves these out)
3. The same commit appearing in several records (PYSEC + GHSA and others) becomes a single record.
4. For each repo: fetch only the needed commits, extract the code before and after (label 1), plus 2 random commits per fix from the history before the first fix (label 0, **unverified**, as in the original process).
5. You can stop (Ctrl-C) and run again, as described above.

New fields in every record (training ignores them): `published` (first publication date), `commit_date`, `vulns`, `evidence`. `published` minus `commit_date` is the fix's lead time.

## Limitations to be aware of
- The "ordinary" commits are not verified, and some of them may be silent fixes.
- A record without a commit link cannot be used, and a link with a short sha that cannot be completed is dropped (statistics are printed at the start of the run).
- Repos that were deleted or became private are skipped. Results change slightly between runs because OSV and GitHub change.
- If you change dataset parameters (for example `--strict` or `--depth`) on an existing folder, the old dataset and the `.done` file stay. To start from scratch, use a new `--workdir`.
- To use the new model in the site or in `check_package.py`, copy `research/osv_run/model_osv.joblib` to the name `model.joblib` (keep a backup of the existing one); the path is fixed in the code.

## What was tested and what was not
Tested: download and extraction (from a local zip), commit extraction, and building a dataset on real GitHub repos (14 repos, including resuming a run). Not tested: the real OSV URL (blocked in the environment where it was tested), and a full end-to-end run of `run_osv_pipeline.py` including the training step. The training itself is the existing `train_model.py`, and the flags passed to it exist there.
