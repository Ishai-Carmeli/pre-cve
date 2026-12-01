- Done: shutil.rmtree(tmp, ignore_errors=True) left every temp folder behind (fixed in build_dataset_osv.py)
    - This causes an issue where every temp copy of the last commits is still saved. After about 4 runs this took 96 GB of my SSD memory. 
    - Make sure to run this command to clear the stale tmp data:
    Get-ChildItem $env:TEMP -Directory -Filter 'osv_ds_*' | Remove-Item -Recurse -Force

- Fix: running build_dataset seperately creates the same structure as running the pipline. 
- Fix READMEs:
    - The repo readme: general progress
    - The repo in research how to operate the project. 
- Priorities commits with fixed label
- Make sure the same commit is not marked as positive and negative
- Measure how much data is processed in this pipline (how many GB are saved to disk per work repo, and much in total)