- (2/12/2026): Add 0.1 and 0.2 threshholds to train_osv.log table

--------------------------------------------------------------------------

- ~~Done: shutil.rmtree(tmp, ignore_errors=True) left every temp folder behind (fixed in build_dataset_osv.py)~~
    - ~~This causes an issue where every temp copy of the last commits is still saved. After about 4 runs this took 96 GB of my SSD memory.~~
    - ~~Make sure to run this command to clear the stale tmp data:~~
    Get-ChildItem $env:TEMP -Directory -Filter 'osv_ds_*' | Remove-Item -Recurse -Force

- ~~Done: running build_dataset seperately creates the same structure as running the pipline.~~
- ~~Done: Fix READMEs:~~
    - ~~The repo readme: general progress~~
    - ~~The repo in research how to operate the project.~~
- ~~Done: Priorities commits with fixed label, but not limited to them.~~
- ~~Done: Make sure the same commit is not marked as positive and negative~~
- ~~Done: Measure how much data is processed in this pipline (how many GB are saved to disk per work repo, and much in total)~~
- ~~Done: Fix train_model.py:~~
    - ~~`--prior` is ignored by the second results table: `.02` / `.98` are hardcoded (around line 151)~~
    - ~~`max(1, os.cpu_count())` crashes if `os.cpu_count()` returns None; use `os.cpu_count() or 1`~~



