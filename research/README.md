# Running PreCVE

How to set up the environment, build the dataset from the [OSV](https://osv.dev) database and train the model. For what has been achieved so far, see the [main README](../README.md).

| File / folder | What it does |
|---|---|
| `code/cli.py` | **Entry point.** The commands and their options: `run` does the three steps below in order. `download` gets the OSV records, `build` builds the dataset, `train` trains the model, `weights` prints its highest weights, and `check` decides about one commit on GitHub |
| `code/download_osv.py` | Step 1: downloads OSV's `PyPI/all.zip` and extracts it to JSON files (one record per file) |
| `code/build_dataset_osv.py` | Step 2: reads the OSV records, fetches the code from GitHub and builds `dataset_osv.jsonl` |
| `code/osv_records.py` | Reads the OSV records and finds the fix commits of each repo. No git and no network |
| `code/commit_collector.py` | Collects the commits of one repo: its fixes and some ordinary commits, as dataset rows |
| `code/dataset_statistics.py` | Prints the statistics of a dataset build: what was found in the OSV records, what failed, the disk space used, and a check of the labels |
| `code/train_model.py` | Step 3: cross-validation and training; writes `model_osv.joblib` |
| `code/print_weights.py` | Prints the 100 highest weights of the trained text model |
| `code/git_service.py` | Everything that runs git: downloads commits from GitHub and reads the code files they changed |
| `code/file_rules.py` | Which files of a commit the model sees: the filters by name and the size limits |
| `code/model_service.py` | Saves and loads the trained model, and scores commits with it. Training and `commit_filter.py` both use it |
| `code/commit_filter.py` | Uses the trained model: decides if a commit should be skipped or forwarded to a stronger model |
| `code/command_handlers.py` | One function for each command in `cli.py`: calls the other files and prints the result |
| `code/dataset_types.py`, `code/feature_types.py`, `code/model_types.py` | Names for the data shapes, with examples |
| `code/my_logger.py` | Copies the printed output to a log file |
| `code/tests/` | The tests. GitHub runs them on every push ([tests.yml](../.github/workflows/tests.yml)) |
| `docs/` | Known issues, notes, tasks, and explanations of the features, the OSV format and the training algorithm |
| `osv_run/` | All data and outputs, kept apart from the code (not in git) |

`python cli.py run` does the same as the `download`, `build` and `train` commands one after the other. Each of them can also be run on its own (see "Running step by step"); both ways produce the same files in `osv_run/`.

## Architecture
Every command takes the same path: `cli.py` reads the options, `command_handlers.py` calls the file that does the work, and that file uses the shared ones below it.

### Which file uses which
An arrow means "uses", for example `train_model.py` uses `features.py`.

```mermaid
flowchart TD
    cli["cli.py<br>commands and options"] --> handlers["command_handlers.py<br>one function per command"]

    handlers --> download["download_osv.py<br>command: download"]
    handlers --> build["build_dataset_osv.py<br>command: build"]
    handlers --> train["train_model.py<br>command: train"]
    handlers --> weights["print_weights.py<br>command: weights"]
    handlers --> filter["commit_filter.py<br>command: check"]
    handlers --> git
    handlers --> model

    subgraph dataset["Dataset"]
        build --> records["osv_records.py<br>finds the fix commits"]
        build --> collector["commit_collector.py<br>commits of one repo"]
        build --> statistics["dataset_statistics.py<br>prints the statistics"]
        collector --> records
        collector --> statistics
    end

    subgraph shared["Shared by the dataset, the training and the filter"]
        git["git_service.py<br>everything that runs git"] --> rules["file_rules.py<br>which files the model sees"]
        features["features.py<br>commit to words and numbers"] --> security["security_rules.py<br>hand-written rules"]
        model["model_service.py<br>saves, loads and scores"]
    end

    records --> git
    collector --> git
    train --> features
    train --> model
    filter --> git
    filter --> features
    filter --> model
```

To keep it readable, the map leaves out:
- `dataset_types.py`, `feature_types.py` and `model_types.py`: the names of the data shapes, used almost everywhere.
- `my_logger.py`: copies the printed output to a log file. Only `command_handlers.py` uses it.
- The settings classes that `cli.py` takes from `download_osv.py`, `build_dataset_osv.py` and `train_model.py`, to turn the options into one object.

`commit_filter.py` uses the same `git_service.py`, `features.py` and `model_service.py` as the dataset and the training. So a new commit is read and scored exactly like the commits that the model learned from.

### What goes in and out of each command
Rounded boxes are commands, and the others are files in the work folder or outside sources.

```mermaid
flowchart LR
    osv["OSV database"] --> download(["download"]) --> json["osv_data/PyPI/*.json"]
    json --> build(["build"]) --> dataset["dataset_osv.jsonl"]
    github["GitHub"] --> build
    dataset --> train(["train"]) --> model["model_osv.joblib"]
    train <--> cache["features_osv.pkl<br>reused if it exists"]
    model --> check(["check"]) --> decision["skip or forward"]
    github --> check
    model --> weights(["weights"]) --> words["highest weights"]
```

`run` does `download`, `build` and `train` in this order.

## Setup (once)
The code runs in a Docker container that already has Python 3.13, git and all the packages, so there is no virtual environment to create. You need:
- **Docker Desktop**, installed and running.
- Network access to `storage.googleapis.com` and `github.com`.

Build the image and open a shell as described in [DOCKER.md](DOCKER.md).

`requirements.txt` lists the direct dependencies. `requirements-lock.txt` pins the exact versions of those and of everything they need, and the image is built from it. After changing it, rebuild the image.

Keep the scripts together in `research/code/`: `commit_collector.py` and `commit_filter.py` both read a commit's files with `read_code_files` from `git_service.py`, so training and usage see the same files: at most 15 code files per commit, up to 120,000 characters each. The filters and the limits are in `file_rules.py`; changing them also changes the next dataset.

## Running
In the container's shell, from `research/code/`:
```
# a small trial first (minutes), in its own folder
python cli.py run --max-repos 50 --workdir ../trial_run

# everything (hours; can be stopped and resumed)
python cli.py run

# stop after the dataset, no training
python cli.py run --no-train
```
Recommended order: a small trial first, then `--no-train` to inspect the dataset, and only then the full run with training.

Give a trial its own `--workdir`. In a folder where the full dataset is already built, `--max-repos` adds no repos, but training still runs on the full dataset and replaces the model and the logs.

Without `--no-train`, training starts after the dataset is built and the run ends with `all done` and the dataset and model paths. With `--no-train` it prints `dataset ready: ...` and stops.

### Outputs (in `research/osv_run/`, wherever you run the command from; change it with `--workdir`)
- `osv_data/PyPI/*.json` OSV records
- `dataset_osv.jsonl` the dataset
- `dataset_osv.jsonl.done` repos that are finished (used to resume)
- `dataset_osv.log` everything step 2 printed (overwritten on every run)
- `fixes_osv.json` every fix commit found in OSV (`{repo: {sha: id}}`), before the `--max-pos-per-repo` cut (overwritten on every run)
- `features_osv.pkl` feature cache
- `model_osv.joblib` **the new model**
- `train_osv.log` everything step 3 printed: the results and thresholds (overwritten on every run)

### The two tables in `train_osv.log`
- **The first table** shows what happens at several thresholds, to see how strong the model is.
- **The second table** shows what each possible skip line costs, per 1,000 real commits, and marks the one in use. Commits that score below it are skipped, and the others are forwarded to a stronger model. To move the line, change `SKIP_LINE_RECALL` in `train_model.py` (now 0.90, so 90% of the fixes are forwarded) and train again.

Both depend on `--prior`, the assumed share of fixes among real commits (default 0.02).

### All flags of `python cli.py run`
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
These commands do the same as `python cli.py run` and use the same `research/osv_run/` folder by default. Run them in the container's shell, from `research/code/`; `../osv_run` is `research/osv_run`:
```
# Step 1: download. Creates ../osv_run/osv_data/PyPI/ with the records (another folder: --workdir)
python cli.py download

# Step 2: dataset. Reads and writes ../osv_run/ by default (another folder: --workdir)
# statistics only, no git
python cli.py build --dry-run
# the full run, with a log file and the fix list. It ends with a check of the labels
python cli.py build --log --dump-fixes

# Step 3: training. Reads ../osv_run/dataset_osv.jsonl, writes features_osv.pkl and model_osv.joblib next to it
# (--log: also train_osv.log)
python cli.py train --log

# Optional: the 100 highest weights of the trained model (another folder: --workdir)
python cli.py weights
```
Step 1 must run first: step 2 reads the records it downloads.

`--log` (steps 2 and 3) and `--dump-fixes` (step 2) are off unless you give them; `run` always writes these files. They write `dataset_osv.log`, `train_osv.log` and `fixes_osv.json` in the work folder.

Outputs always go to `--workdir`, with the same file names. Inputs can come from another folder: `--osv-dir` in step 2, and `--data` and `--cache` in step 3. For example, this trains on the existing dataset and features, and writes the model and the log to a new folder:
```
python cli.py train --workdir ../experiment_a --data ../osv_run/dataset_osv.jsonl --cache ../osv_run/features_osv.pkl --log
```
If the `--cache` file doesn't exist, the features are calculated and written there.

The other flags (`--threads`, `--depth`, `--max-pos-per-repo`, `--max-repos`, `--strict`) are added to step 2 exactly as in `run`.

**Important:** `train_model.py` loads an existing cache without checking whether it is up to date. Before training, delete `../osv_run/features_osv.pkl` or give `--cache` a new name in these cases:
- You rebuilt the dataset. `python cli.py run` does this for you.
- You changed `features.py` or `security_rules.py`. `python cli.py run` does **not** notice this.

Flags that only `python cli.py build` has (`run` uses their defaults): `--osv-dir`, `--neg-per-pos` (default 2), `--offset N` (skip the first N repos, e.g. for a separate hold-out set), `--dry-run`, `--skip` (repos to leave out, by default the very large `tensorflow/tensorflow` and `pytorch/pytorch`), `--seed`, `--any-ecosystem`.

## Running the tests
The tests are for `features.py` and `train_model.py`, where a mistake doesn't stop the training but gives a worse model or wrong results in the log. In the container's shell, from `research/code/`:
```
# once, and again after the container is recreated
pip install -r requirements-dev.txt

pytest
```
`requirements-dev.txt` has only what the tests need, so it isn't part of the image.

GitHub also runs them after every push, on a clean machine with the same package versions. The result is in the "Actions" tab, and as a check mark or an X next to the commit.

## Checking a commit
Once there is a trained model, paste the link of a commit on GitHub. In the container's shell, from `research/code/`:
```
python cli.py check https://github.com/owner/name/commit/<full sha>
```
It downloads only that commit and its parent, prints the decision and deletes the download. For example:
```
forward   score 0.551   above the skip line
```
- `forward` means the commit is worth sending to the stronger model. It doesn't mean that the commit is a security fix. `skip` means it isn't worth sending.
- The line between them is the skip line, which is saved in the model (see "The two tables in `train_osv.log`").
- There is no score when the decision was made without the model, for example when the message names an advisory, or when the commit is a merge.
- The link must have the full sha (40 characters). Links from a pull request (`.../pull/12/commits/<full sha>`) work too.
- It uses `model_osv.joblib` from `research/osv_run/`. Another folder: `--workdir`.

## If the download fails
Open `https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip` in a browser and save the file in `research/code/` (the container sees only the repository folder, not your Downloads folder). Then run, from `research/code/` in the container's shell:
`python cli.py run --zip all.zip`

## Cleaning up after old runs (Windows)
Before commit `c2abc37` (2026-12-01), every repo's temporary git folder stayed in `%TEMP%` (about 22 MB per repo per run, ~98 GB after a few full runs). If you ran `build_dataset_osv.py` before that commit, delete them once, while no build is running:
```powershell
Get-ChildItem $env:TEMP -Directory -Filter 'osv_ds_*' | Remove-Item -Recurse -Force
```
Since the fix, the end of every run prints `temp folders that could not be deleted: N`, which should be 0.

## Disk use
Each repo's line shows how big its temporary git folder got before it was deleted (`[3/1118] libgit2/libgit2 +1 -2  10 MB`), so the per-repo sizes are also in `dataset_osv.log`. The end of the run adds two lines. A full build (all 1,118 repos, OSV records of 2026-11-17) printed:
```
      temp git data: 24.3 GB in total, 22 MB per repo on average, largest: 1.1 GB (voxel51/fiftyone)
      dataset file: 662 MB
```
- `temp git data` is roughly what the run downloads from GitHub, and covers only this run. `dataset file` is the whole `dataset_osv.jsonl`, including rows from earlier runs that were resumed. Under 3% of what is downloaded ends up in the dataset.
- The 24.3 GB is never on disk at once. Each folder is deleted when its repo is done, and at most `--threads` (8) exist at the same time: usually about 8 × 22 MB ≈ 180 MB. The most it can reach is the 8 largest repos running together, which is less than 8 × 1.1 GB = 8.8 GB.
- Most of a folder is the history fetched around the first fix (`--depth 120`). The script reads only the changed files of the chosen commits, one file at a time, so memory use stays small.

## How the dataset is built (step 2)
1. Read every OSV record of PyPI that is not withdrawn and is not a `MAL-` record (a malicious package: nothing was fixed, so there is no fix commit to learn from).
2. Fix commits are taken from three places and stored in the `evidence` field:
   - `git_range`: a GIT range with `fixed` (most reliable)
   - `fix_ref`: a link of type FIX that points to a commit
   - `web_ref`: any other link to a commit (noisier; `--strict` leaves these out)
3. The same commit appearing in several records (PYSEC + GHSA and others) becomes a single record.
4. For each repo: fetch at most `--max-pos-per-repo` (12) fix commits, strongest evidence first (`git_range`, then `fix_ref`, then `web_ref`; within each, the earliest advisory first), and extract the code before and after each (label 1). Then pick 2 random commits per fix from the 120 commits before the first fix (label 0, **unverified**). A known fix of the repo is never picked as an ordinary commit, not even one beyond the 12.
5. You can stop (Ctrl-C) and run again, as described above.

Extra fields that training ignores: every row has `commit_date` and `author_date`; fix rows (label 1) also have `vulns` (all advisory IDs), `published` (earliest advisory date) and `evidence`. `published` minus `commit_date` is the fix's lead time.

## Limitations to be aware of
- The "ordinary" commits are not verified, and some of them may be silent fixes that OSV does not know.
- With `--strict`, `web_ref` links are ignored while the records are read, so a fix known only through a `web_ref` link is not protected: it can be picked as an ordinary commit.
- Most fix rows rest only on a `web_ref` link (69% in the current dataset; the end of `dataset_osv.log` shows the split), and some of those links may point to a commit that is not the actual fix.
- A record without a commit link cannot be used, and a link with a short sha that cannot be completed is dropped (statistics are printed at the start of the run).
- Repos that were deleted or became private are skipped. Results change slightly between runs because OSV and GitHub change.
- If you change dataset parameters (for example `--strict` or `--depth`) on an existing folder, the old dataset and the `.done` file stay. To start from scratch, use a new `--workdir`.
- `commit_filter.py` needs a model with a `skip` threshold. Models trained before 2027-01-01 don't have one and must be trained again.
