# Possible issues

Fragile places found while reading the code, kept for later review. Nothing here has been fixed, and some entries may turn out not to need a fix.

**Priority:**
- *High* = affects the current flow: a normal run today (`base,path` tokens, current dataset) gives different data or features because of it.
- *Low* = doesn't affect the current flow, but could if we change something.

Within each group, the most important comes first. Counts are from the current `dataset_osv.jsonl` (7,577 commits, 2,531 of them security fixes). Line numbers are from 2026-12-10 and may move.

## High

### 1. File path tokens learn project names
- **Where:** [features.py:144](code/features.py#L144), `commit_features` (`P:` tokens)
- **Problem:** `P:fickle.py` is among the top security words in `train_osv.log`, and `P:mistune.py` is among the top ordinary words. These are project names, not signs of a security fix.
- **Effect:** the AUC isn't inflated, because it is measured on unseen repos. But these weights don't help on new projects.
- **Possible fix:** train without the `path` family and compare the AUC, or drop path words that appear in only one repo.

### 2. Symbols are lost from the text
- **Where:** [features.py:43](code/features.py#L43), `_WHOLE`, used by `_split_tokens`
- **Problem:** only names are kept. A fix from `n < size` to `n <= size` gives the same words in `A:` and `R:`.
- **Effect:** the text can't show fixes that change only a symbol or a number.
- **Possible fix:** train with the `ast` family (`S:` tokens), which already records changes such as `<` to `<=` in Python files.

### 3. The diff can be bigger than the real change
- **Where:** [features.py:147](code/features.py#L147), `difflib.SequenceMatcher`
- **Problem:** in files of 200 lines or more, `difflib` doesn't use very common lines as starting points for a match, so unchanged lines can be marked as changed.
- **Effect:** 919 commits (12%) get more changed lines than with `autojunk=False`. In 189 of them (2.5%) the difference is more than 10%.
- **Possible fix:** pass `autojunk=False`. It isn't slow: comparing the whole dataset both ways took 12 seconds. It can still mark too much in very repetitive files.

### 4. The choice of files in large commits can miss the fix
- **Where:** [build_dataset_osv.py:287](code/build_dataset_osv.py#L287), `record`
- **Problem:** only 15 files are kept per commit, "largest change first". The size is measured as the difference in file length, so a file whose content changed but whose length didn't is ranked last.
- **Effect:** the file with the actual fix may be dropped. At most 159 commits (2.1%), 43 of them security fixes, are affected: those are the ones with 15 files in the dataset. Some of them may really have had exactly 15.
- **Possible fix:** rank by the number of changed lines.

### 5. Text limit for huge commits
- **Where:** [features.py:162](code/features.py#L162), `MAX_TEXT_CHARS`
- **Problem:** after about 60,000 characters of changed lines, the rest of the commit is skipped. Files are read in order, and added lines before removed lines.
- **Effect:** 65 commits (0.9%), 17 of them security fixes, go over the limit. Their later files lose their `A:` and `R:` tokens, and `R:` is cut first within a file.
- **Possible fix:** split the limit between files and between added and removed lines.

### 6. One-word names are counted twice
- **Where:** [features.py:70](code/features.py#L70), `_split_tokens`
- **Problem:** `data` gives both `A:data` and `A:~data`.
- **Effect:** happens in every commit: two columns with almost the same information. The effect on the results is probably small, but we haven't measured it.
- **Possible fix:** add the pieces only when a name has more than one.

## Low

### 7. An old feature cache is reused without a warning
- **Where:** [train_model.py:56](code/train_model.py#L56), `load`
- **Problem:** if `features_osv.pkl` exists, it is used even when `features.py` has changed since. `run_osv_pipeline.py` deletes the cache only when the dataset is newer.
- **Effect:** none until someone edits `features.py` or `security_patch_detector.py`. Then we could train on old features and think we measured the new ones.
- **Possible fix:** also compare the cache date with those two files. Until then, delete the cache by hand after editing either one.

### 8. Feature extraction errors are silent
- **Where:** [train_model.py:49](code/train_model.py#L49), `_work`
- **Problem:** a commit that crashes gets empty features, and no message is printed.
- **Effect:** none today: 0 of the 7,560 commits in the current cache are empty.
- **Possible fix:** count the failures and print the total.

### 9. Limits on the context tokens
- **Where:** [features.py:171](code/features.py#L171) and [features.py:207](code/features.py#L207), `MAX_CTX_CHARS` and `MAX_REGIONS`
- **Problem:** `X:` stops at 20,000 characters per commit. `X:`, `F:` and `C:` use only the first 200 changes in each file.
- **Effect:** none today, because the `ctx` family isn't used for training.
- **Possible fix:** check these limits before turning on `ctx`.

### 10. Outdated comment about the `path` family
- **Where:** [features.py:18](code/features.py#L18)
- **Problem:** it says `path` is "off by default", but training uses `base,path` by default.
- **Effect:** none on the results, but it can mislead a reader.
- **Possible fix:** correct the comment.
