# Possible issues
Checks made by Claude - needs human review. Do not take this as granted.
Fragile places found while reading the code, kept for later review. Nothing here has been fixed unless its title says so, and some entries may turn out not to need a fix. 

**Priority:**
- *High* = affects the current flow: a normal run today (`base,path` tokens, current dataset) gives different data or features because of it.
- *Low* = doesn't affect the current flow, but could if we change something.

Issues 1–10 are sorted by importance within each group. Newer ones are added at the end of their group, so the numbers never change. Counts are from the current `dataset_osv.jsonl` (7,577 commits, 2,531 of them security fixes; 7,560 commits after removing duplicates). Line numbers were checked on 2027-01-02, and may move.

## Where to start

Sorted by when each issue starts to matter:

| When | Issues | Why |
|---|---|---|
| Before changing a part that has no tests | 16 | only `features.py` and a part of `train_model.py` have tests |
| Before changing `features.py` | 7, 8 | we could train on old or empty features without noticing |
| Before comparing settings (`C`, `min_df`, ...) | 11, 18, 26 | so we can trust the scores, and know which settings gave them |
| Before building the dataset again | 12, 20, 53 | all three can add fixes to it |
| Before the website uses the filter | 48, 49, 50, 51 | so it doesn't lose fixes without anyone noticing |

## High

### 1. File path tokens learn project names
- **Where:** [features.py:160](../code/features.py#L160), `commit_features` (`P:` tokens)
- **Problem:** `P:fickle.py` is among the top security words in `train_osv.log`, and `P:mistune.py` is among the top ordinary words. These are project names, not signs of a security fix.
- **Effect:** the AUC isn't inflated, because it is measured on unseen repos. But these weights don't help on new projects.
- **Possible fix:** train without the `path` family and compare the AUC, or drop path words that appear in only one repo.

### 2. Symbols are lost from the text
- **Where:** [features.py:45](../code/features.py#L45), `_WHOLE`, used by `_split_tokens`
- **Problem:** only names are kept. A fix from `n < size` to `n <= size` gives the same words in `A:` and `R:`.
- **Effect:** the text can't show fixes that change only a symbol or a number.
- **Possible fix:** train with the `ast` family (`S:` tokens), which already records changes such as `<` to `<=` in Python files.

### 3. The diff can be bigger than the real change
- **Where:** [features.py:163](../code/features.py#L163), `difflib.SequenceMatcher`
- **Problem:** in files of 200 lines or more, `difflib` doesn't use very common lines as starting points for a match, so unchanged lines can be marked as changed.
- **Effect:** 919 commits (12%) get more changed lines than with `autojunk=False`. In 189 of them (2.5%) the difference is more than 10%.
- **Possible fix:** pass `autojunk=False`. It isn't slow: comparing the whole dataset both ways took 12 seconds. It can still mark too much in very repetitive files.

### 4. The choice of files in large commits can miss the fix
- **Where:** [file_rules.py:33](../code/file_rules.py#L33), `select_files`
- **Problem:** only 15 files are kept per commit, "largest change first". The size is measured as the difference in file length, so a file whose content changed but whose length didn't is ranked last.
- **Effect:** the file with the actual fix may be dropped. At most 159 commits (2.1%), 43 of them security fixes, are affected: those are the ones with 15 files in the dataset. Some of them may really have had exactly 15.
- **Possible fix:** rank by the number of changed lines.

### 5. Text limit for huge commits
- **Where:** [features.py:178](../code/features.py#L178), `MAX_TEXT_CHARS`
- **Problem:** after about 60,000 characters of changed lines, the rest of the commit is skipped. Files are read in order, and added lines before removed lines.
- **Effect:** 65 commits (0.9%), 17 of them security fixes, go over the limit. Their later files lose their `A:` and `R:` tokens, and `R:` is cut first within a file.
- **Possible fix:** split the limit between files and between added and removed lines.

### 6. One-word names are counted twice
- **Where:** [features.py:89](../code/features.py#L89), `_split_tokens`
- **Problem:** `data` gives both `A:data` and `A:~data`.
- **Effect:** happens in every commit: two columns with almost the same information. The effect on the results is probably small, but we haven't measured it.
- **Possible fix:** add the pieces only when a name has more than one.

### 11. The same project under two repo names
- **Where:** [train_model.py:175](../code/train_model.py#L175), `GroupKFold` in `cross_validate`
- **Problem:** training and test are split by repo name, but at least 26 projects are in the dataset under two names. The second name is an old GitHub name (`samuelcolvin/pydantic` and `pydantic/pydantic`) or a fork (`twangboy/salt` and `saltstack/salt`).
- **Effect:** 17 of these projects (341 commits, 4.5%) have one name in training and the other in the test, so the model is tested on projects it has partly seen. The scores can look better than they are; we haven't measured by how much. It also means the "unseen repos" in issue 1 aren't always unseen.
- **Possible fix:** give all the names of a project one name before splitting. GitHub redirects old names to the current one; forks need a separate check.

### 12. One in five fetched fixes is dropped
- **Where:** [commit_collector.py:26](../code/commit_collector.py#L26), `build_row`
- **Problem:** a merge commit is always dropped, even when the advisory links to it as the fix. A fix is also dropped if none of its files passes the filters, for example when it changes only an `.html` file or files under `static/`, or when it only deletes files. A dropped fix still uses one of the repo's 12 places (`--max-pos-per-repo`).
- **Effect:** in the last full run, 620 of the 3,151 fetched fixes (20%) were "unusable". The log counts all the reasons together, including errors such as a timeout, so we don't know how many of them are merge commits.
- **Possible fix:** count each reason separately. For a merge commit, compare it with its first parent, which gives everything the pull request changed.

### 19. The model learns from comments
- **Where:** [features.py:176](../code/features.py#L176), `commit_features` (`A:` and `R:` tokens)
- **Problem:** words in changed comments and docstrings become tokens like any other word. Only `X:` skips comment lines. So the answer to the question in `Notes.MD` is yes: we train on comments, and a comment can describe the fix.
- **Effect:** `A:prevent` is the 7th strongest security word in `train_osv.log`, and it is in 166 fixes but only 46 ordinary commits. In Python files it is never code: it appears 206 times in comments and 159 times in docstrings and other strings. People who hide a fix probably don't write such comments, so the model may be weaker on silent fixes than the scores show. Words at the end of a sentence also keep the period, so `A:path.` and `A:path` are different words (1,457 of the model's 33,339 words end with a period).
- **Possible fix:** train without comments and docstrings, and compare the scores.

### 20. Fixes linked only through a pull request are not used
- **Where:** [git_service.py:35](../code/git_service.py#L35), `COMMIT_LINK`
- **Problem:** only links to a commit on GitHub are used. This is on purpose (see [osv_record_format.MD](osv_record_format.MD)), but a pull request link also leads to the fix.
- **Effect:** 374 vulnerabilities have no commit link in any advisory but do link to a pull request (405 different ones). That could add up to 405 fixes to the current 2,531. Links to commits on other sites, such as GitLab, would add only about 40 vulnerabilities.
- **Possible fix:** fetch the pull request's commits from GitHub (`refs/pull/<number>/head`).

### 21. A repo's ordinary commits come from one period
- **Where:** [commit_collector.py:56](../code/commit_collector.py#L56), `pick_ordinary_commits`
- **Problem:** all the ordinary commits of a repo are picked from the 120 commits before its first fix, but its fixes can be from any time.
- **Effect:** in the 434 repos with at least two fixes, the fixes cover 301 days (median) and the ordinary commits 102. So the ordinary commits show less of the project's normal work than they could.
- **Possible fix:** pick 2 ordinary commits before each fix. This needs more fetching, because every later fetch cuts the history again (see the comment at [commit_collector.py:87](../code/commit_collector.py#L87)).

### 22. The line counts in `struct` are made for Python
- **Where:** [features.py:51](../code/features.py#L51), `_STMT`
- **Problem:** the patterns behind `A:if`, `A:raise`, `A:comment` and the others look for Python, but they run on every file. In C, `#include` counts as a comment and a real comment (`//`) doesn't. In JavaScript, `throw` isn't counted as `raise`, and `function` isn't counted as `def`.
- **Effect:** 951 commits (12.6%), 318 of them fixes, have at least one file that isn't Python, so some of their counts are wrong. This will matter more if we add other ecosystems, such as npm.
- **Possible fix:** write patterns for each language, or count only Python files.

### 23. Some rules match calls they shouldn't
- **Where:** [security_rules.py:247](../code/security_rules.py#L247) and [security_rules.py:273](../code/security_rules.py#L273), `_SWAP_RULES`; [security_rules.py:322](../code/security_rules.py#L322), `_KWARG_RULES`
- **Problem:** some rules check only the last word of a call. `urllib.parse.quote()` is for URLs, but it sets off `shlex-quote`, which is about shell commands. `re.escape()` is for regular expressions, but it sets off `html-escape`. `queue.get(timeout=5)` sets off `request-timeout`, which is about network calls.
- **Effect:** the rules are part of `struct`, so the model gets a wrong signal. `re.escape` is the only reason for 20 of the 96 commits marked `html-escape`, and URL or SQL functions are the only reason for 6 of the 35 marked `shlex-quote`.
- **Possible fix:** use the full name of the call in these rules.

### 24. Security-related file names are matched loosely
- **Where:** [features.py:47](../code/features.py#L47), `_SENSITIVE_PATH` (`sensitive_files` and `sensitive_frac`)
- **Problem:** it looks for parts of words, so `profile.py` ("file"), `design.py` ("sign") and `tokenizer.py` ("token") count as security-related. It also looks only at the file name, so `auth/views.py` doesn't count.
- **Effect:** at least 65 of the 1,847 marked files have a clearly unrelated name, and 258 files in folders such as `auth/` or `security/` aren't marked.
- **Possible fix:** match whole words, and look at the folders too.

### 34. Some rules miss the calls they were written for
- **Where:** [security_rules.py:89](../code/security_rules.py#L89), `visit_Call`, and [security_rules.py:292](../code/security_rules.py#L292), `_match`
- **Problem:** this is the opposite of issue 23. Decorators without parentheses aren't calls, so removing `@csrf_exempt` or adding `@login_required` sets off nothing, although the rules list both names. Most rules also need the exact full name: `from pickle import loads` with `loads(x)`, and `import yaml as y` with `y.load(x)`, are missed.
- **Effect:** the `csrf` rule never matched in our dataset. 8 commits, 4 of them fixes, add or remove one of these decorators. We haven't counted the missed imports.
- **Possible fix:** count decorators as calls, and use the file's imports to find the full name of each call.

### 35. Moved code looks like a fix to the rules
- **Where:** [features.py:198](../code/features.py#L198), `commit_features` (`rule:...`)
- **Problem:** the rules compare one file at a time, so moving `yaml.load` from one file to another counts as removing it.
- **Effect:** in at least 22 commits, 9 of them fixes, a rule about a dangerous call or argument matches only because the files are checked separately.
- **Possible fix:** compare the counts of the whole commit instead of each file.

### 36. "Couldn't read the file" looks like "no change"
- **Where:** [features.py:205](../code/features.py#L205), `commit_features` (`d_...` and `ast_same`)
- **Problem:** a Python file that can't be parsed, such as old Python 2 code, adds nothing to these numbers. That looks the same to the model as a file where nothing changed.
- **Effect:** 399 commits, 126 of them fixes, have at least one such file.
- **Possible fix:** add a number that counts the files that couldn't be parsed.

### 37. The line kinds also match text that isn't code
- **Where:** [features.py:51](../code/features.py#L51), `_STMT`
- **Problem:** the kinds of changed lines (`A:if`, `A:os` and the others) are found by searching the text of each line, not from the syntax tree. A docstring line such as `if the path is empty, return None` counts as `if` and as `os`.
- **Effect:** some of these counts are too high. We haven't counted how many commits this changes.
- **Possible fix:** for Python files that can be parsed, count the tree's nodes that are on changed lines, and keep the text search for all other files.

### 39. Words from a single project get a column
- **Where:** [train_model.py:109](../code/train_model.py#L109), `min_df=4` in `fit_models`
- **Problem:** `min_df` counts commits, not repos. A repo can have up to 36 commits, so a name that only one project uses, such as `A:` or `P:` with a project's own name, easily passes the limit of 4. This is the general case of issue 1, which is only about `P:`.
- **Effect:** 2,366 of the 33,339 columns (7%) come from one repo only: 1,087 `P:`, 858 `A:` and 421 `R:`. They can't help on other projects. We haven't measured whether they hurt.
- **Possible fix:** keep only words that appear in at least 2 or 3 repos, and compare the scores.

### 40. `struct` columns have no minimum number of commits
- **Where:** [train_model.py:114](../code/train_model.py#L114), `dv.fit_transform` in `fit_models`
- **Problem:** `text` drops a word that appears in fewer than 4 commits (`min_df=4`), but `struct` has no such limit. Any name in any training commit becomes a column, even if only one commit has it.
- **Effect:** in round 1 of the cross-validation (6,048 training commits), 7 of the 92 `struct` columns are nonzero in fewer than 4 commits: `rule:cookie-flags`, `rule:txt-eval` and `rule:txt-weak-hash` in 1 each, and `rule:autoescape`, `rule:jwt-verify-kw`, `rule:sql-parameterized` and `rule:txt-path` in 3 each. A weight learned from 1 to 3 commits mostly describes those commits. The effect on the scores is probably small, and we haven't measured it. The tree model has the opposite problem: each side of a split needs at least 20 commits (`min_samples_leaf`, a scikit-learn default), so in the saved model it can never use 14 rule columns that are nonzero in fewer than 20 commits. Those rules reach it only through `rule_total`.
- **Possible fix:** drop `struct` columns that are nonzero in fewer than 4 training commits, or merge rare rules into `rule_total` only, and compare the scores.

### 41. The same change is in the dataset more than once
- **Where:** [train_model.py:93](../code/train_model.py#L93), `if sha in seen` in `load`
- **Problem:** duplicates are found by `sha` only. When a project applies the same fix to several branches, each copy has its own `sha`, so all of them stay. For example, `jupyter-server/jupyter-scheduler` has three copies of the fix that adds `@authenticated` to one function.
- **Effect:** 344 of the 7,560 commits (147 groups) have exactly the same `text` and `struct` as another commit, so 197 rows are repeats, and 108 of those are fixes. A few may be different changes that only look the same, such as version bumps. A repeated commit counts 2 to 6 times in training and in the scores. In 9 groups (28 commits) the same features are labeled both fix and ordinary. In 3 groups the copies are in different repos, so one can be in training and the other in the test.
- **Possible fix:** keep one commit for each identical `text` and `struct`, decide which label wins when they disagree, and compare the scores.

### 42. Some fixes name the vulnerability in the code
- **Where:** [features.py:176](../code/features.py#L176), `commit_features` (`A:` tokens)
- **Problem:** some fixes write the advisory's id in the lines they add, for example `# See CVE-2014-3539.`. The model learns those words. This is a special case of issue 19, but here the word gives away the answer.
- **Effect:** 84 fixes (3.3%) and only 1 ordinary commit add a line with a `GHSA-` or `CVE-` id. `A:ghsa` is in 58 commits, all of them fixes, with a weight of +1.44. `A:cve` is in 41 commits, 38 of them fixes, with a weight of +1.42. Each of these words adds only about 0.1 to a commit's sum, so the effect on the scores is probably small, and we haven't measured it. A silent fix won't have these words.
- **Possible fix:** remove advisory ids and the words `cve` and `ghsa` from the text, and compare the scores.

### 46. The log doesn't show what the skip line costs (fixed 2027-01-02)
- **Where:** [train_model.py:205](../code/train_model.py#L205), `print_threshold_table`
- **Problem:** the model is a first filter: commits below the `skip` threshold are skipped, and the rest are forwarded to a stronger model. The log prints the threshold itself, but not how many commits are forwarded or how many fixes are lost.
- **Effect:** we can't see whether `SKIP_LINE_RECALL = 0.86` is a good choice, or compare two models by what matters here: how many ordinary commits they forward at the same recall. Calculated by hand from the 0.300 row of the current log: of 1,000 real commits with 20 fixes, about 429 are forwarded (17 fixes and 412 ordinary) and about 3 fixes are lost. What 90% or 95% recall would cost is unknown. It doesn't change the data or the features; it is High because we need it to choose the skip line.
- **Fix:** training now prints a second table (`print_skip_line_table`) with what 80%, 86%, 90% and 95% recall cost per 1,000 real commits, and marks the row of the skip line. On the current dataset, 86% forwards 418 commits and loses 2.8 of 20 fixes, and 90% forwards 499 and loses 2.0. The skip line was then moved to 90%.

### 53. A fix whose download fails is lost for good
- **Where:** [commit_collector.py:92](../code/commit_collector.py#L92), `collect_commits`, and [git_service.py:86](../code/git_service.py#L86), `fetch_commit`
- **Problem:** if a download fails or takes more than 5 minutes, the fix is only counted in `fix_fetch_failed`. The log doesn't say which fix it was or why it failed. The repo is still marked as finished in the `.done` file, so running the build again doesn't try it again. Network errors and downloads that run out of time are tried 3 times in a row, within the same run, and then the fix is given up.
- **Effect:** in the full build of 2027-01-01, 24 fixes couldn't be fetched. `aws/aws-cdk` got no rows, although December's build had 3, and its only fix downloaded normally afterwards (127 seconds for that repo alone). We don't know how many of the other 23 are also temporary.
- **Possible fix:** print the repo, the sha and the reason for every failed download. Then try temporary failures once more at the end of the build.

## Low

### 7. An old feature cache is reused without a warning
- **Where:** [train_model.py:87](../code/train_model.py#L87), `load`
- **Problem:** if `features_osv.pkl` exists, it is used even when `features.py` has changed since. `python cli.py run` deletes the cache only when the dataset is newer.
- **Effect:** none until someone edits `features.py` or `security_rules.py`. Then we could train on old features and think we measured the new ones.
- **Possible fix:** also compare the cache date with those two files. Until then, delete the cache by hand after editing either one.

### 8. Feature extraction errors are silent
- **Where:** [train_model.py:80](../code/train_model.py#L80), `_work`
- **Problem:** a commit that crashes gets empty features, and no message is printed.
- **Effect:** none today: 0 of the 7,560 commits in the current cache are empty.
- **Possible fix:** count the failures and print the total.

### 9. Limits on the context tokens
- **Where:** [features.py:190](../code/features.py#L190) and [features.py:223](../code/features.py#L223), `MAX_CTX_CHARS` and `MAX_REGIONS`
- **Problem:** `X:` stops at 20,000 characters per commit. `X:`, `F:` and `C:` use only the first 200 changes in each file.
- **Effect:** none today, because the `ctx` family isn't used for training.
- **Possible fix:** check these limits before turning on `ctx`.

### 10. Outdated comment about the `path` family (fixed 2027-01-02)
- **Where:** [features.py:18](../code/features.py#L18)
- **Problem:** it says `path` is "off by default", but training uses `base,path` by default.
- **Effect:** none on the results, but it can mislead a reader.
- **Fix:** the comment now says that `path` is used by default, but can leak project names.

### 13. Different file limits in the dataset and in the analyzer (fixed 2027-01-01)
- **Where:** `commit_analyzer.py`, line 66 (deleted), `MAX_FILE_BYTES` and `MAX_SOURCE_FILES`; `build_dataset_osv.py`, `MAX_FILE` and `MAX_FILES` (now in `file_rules.py`)
- **Problem:** the dataset keeps at most 15 files per commit, up to 120,000 characters each. `commit_analyzer.py` gives the model up to 40 files, up to 400,000 characters each. The description at the top of `build_dataset_osv.py` says both filter exactly the same files, but only the filters by file name are shared.
- **Effect:** none today, because the analyzer isn't part of training. When we use the model through it, large commits will look different from the ones the model learned from.
- **Fix:** `commit_analyzer.py` was replaced by `commit_filter.py`, and the limits are now only in `file_rules.py`, which the dataset builder uses too.

### 14. The analyzer works without the model and doesn't warn (fixed 2027-01-01)
- **Where:** `commit_analyzer.py`, line 48 (deleted), `load_model`
- **Problem:** it looks for `research/code/model.joblib`. That file doesn't exist now, so the verdict comes only from the hand-written rules. The only sign is `score=` instead of `p=` in the output.
- **Effect:** none on training. But someone who tries the analyzer can think they are testing the model.
- **Fix:** `commit_analyzer.py` was replaced by `commit_filter.py`, which stops with an error if the model is missing.

### 15. The "text model" also gets `struct`
- **Where:** [train_model.py:117](../code/train_model.py#L117), `fit_models`
- **Problem:** in `train_osv.log`, the row `text model (LR)` is trained on the words and on `struct` together. No row measures the words alone.
- **Effect:** none on the results, but comparing this row (AUC 0.833) with `structure model (GB)` (0.770) doesn't answer the "only struct vs only text" question in `Notes.MD`.
- **Possible fix:** rename the row, and train on the words alone when we want that comparison.

### 16. Most of the code has no tests (features.py and train_model.py are tested since 2027-01-02)
- **Where:** `research/code/`, mainly [security_rules.py](../code/security_rules.py)
- **Problem:** only two files have tests. [test_features.py](../code/tests/test_features.py) covers the `base` and `path` words, `struct` and 2 of the 42 security rules. [test_train_model.py](../code/tests/test_train_model.py) covers the skip line, keeping each repo in one fold, and saving and loading the model. Nothing checks the other rules, the `calls`, `ast` and `ctx` words, the best-F1 threshold, the numbers in the log, or the dataset build.
- **Effect:** none until someone edits the code. Then the only sign of a mistake may be slightly different scores. The tests that exist run on GitHub after every push.
- **Possible fix:** before editing a part without tests, add a test for it. If the `calls` or `ast` words are ever used, compare them without their order: `K:` and `S:` tokens can come out in a different order on every run.

### 17. The code that reads a commit exists twice (fixed 2027-01-01)
- **Where:** `build_dataset_osv.py`, `record`, and `commit_filter.py`, `read_code_files`
- **Problem:** each has its own git calls, file limits and loop over the changed files. The dataset builder also imports `is_code_file` from `commit_filter.py`, so changing it there changes the next dataset.
- **Effect:** none today: both read the same files in the 38 commits we compared. They can drift apart if only one is changed.
- **Fix:** the code that reads the files is now only in `git_service.py`, and the filters and limits only in `file_rules.py`. Both use them.

### 18. Training settings are fixed in the code and not recorded
- **Where:** [train_model.py:108](../code/train_model.py#L108), `fit_models`, and [model_service.py:17](../code/model_service.py#L17), `W_LR`
- **Problem:** `C`, `min_df`, `max_df` and the 85/15 blend can only be changed by editing the file, and `train_osv.log` doesn't show them. `W_LR` isn't saved with the model either, so changing it also changes the predictions of models that are already trained, but not their thresholds.
- **Effect:** none today. When we compare settings, we won't know which values gave which log.
- **Possible fix:** make them flags, print them in the log, and save `W_LR` in the model file.

### 25. The rules baseline is weaker than the real rules tool
- **Where:** [train_model.py:197](../code/train_model.py#L197), `rule_scores` in `print_model_comparison`, and [features.py:247](../code/features.py#L247), `rule_total`
- **Problem:** the row `hand-written rules` in `train_osv.log` only adds up the code rules for Python files. The full rules tool, `commit_analyzer.py` (deleted 2027-01-01, still in the git history), also used Bandit, the commit message, rules for other languages, and signs that a commit is not a fix.
- **Effect:** none on the model. But the main README compares the model with this baseline (21% against 4% of the fixes, at 1% false alarms), and the real tool may do better than 4%. For example, 775 commits (10.3%), 257 of them fixes, have no Python file, so their baseline score is always 0.
- **Possible fix:** run the real tool on the same commits, without the commit message (the model doesn't see it either), or say in the README that the baseline is simplified.

### 26. The same commits are used to choose settings and to report scores
- **Where:** [model_service.py:17](../code/model_service.py#L17), `W_LR`, and [train_model.py:265](../code/train_model.py#L265), `thresholds`
- **Problem:** no commits are kept aside for a final check. If we try many values of `C` or `min_df` and keep the best one, its score will look a little better than the model really is, because we picked it for doing well on these commits.
- **Effect:** probably small today, because only the blend, the token families and the thresholds were chosen this way.
- **Possible fix:** keep some repos aside until the final check. `python cli.py build --offset` was made for this.

### 27. The analyzer doesn't use the skip line (fixed 2027-01-01)
- **Where:** `commit_analyzer.py`, line 289 (deleted), `_apply_model`
- **Problem:** the model is a first filter: commits below the `skip` threshold should be skipped, and the rest forwarded to a stronger model. The analyzer still gives a final yes/no answer, `SECURITY_UPDATE` or `NOT_SECURITY`, with the `binary` threshold (0.455). That one has the best F1 on our dataset, where a third of the commits are fixes. In real repos, fixes are much rarer.
- **Effect:** none today, because there is no `model.joblib` (issue 14). With the current model, `binary` is wrong for both uses. As a filter, it loses 29% of the fixes, against 14% at the skip line (86% recall). As a final answer, it flags 19% of the ordinary commits, so if 2% of the commits are fixes, only about 7 of every 100 alerts would be real.
- **Fix:** `commit_analyzer.py` was replaced by `commit_filter.py`, which returns skip or forward. `binary` is still calculated for the table in the log.

### 28. An interrupted download looks complete
- **Where:** [download_osv.py:130](../code/download_osv.py#L130), `download_records`
- **Problem:** if it stops while extracting the records, the next run finds some of them and prints "nothing to do". It doesn't check `_source.txt`, which is written only at the end.
- **Effect:** none today: the current folder is complete (26,963 records). After an interrupted run, we would build a smaller dataset without knowing.
- **Possible fix:** count the folder as complete only when `_source.txt` exists.

### 29. An interrupted training can leave a broken cache
- **Where:** [train_model.py:104](../code/train_model.py#L104), `load`
- **Problem:** if it stops while writing `features_osv.pkl`, half a file stays on disk. The next runs try to read it and crash, until it is deleted.
- **Effect:** none today.
- **Possible fix:** write to a temporary file and rename it at the end, as `download_osv.py` does with the zip.

### 30. The lock file works only on Windows (fixed 2026-12-30)
- **Where:** [requirements-lock.txt](../code/requirements-lock.txt)
- **Problem:** it includes `pywin32`, which exists only for Windows, so installing from it fails on Linux and Mac. 44 of its 60 packages aren't needed by `requirements.txt`, for example the web server `uvicorn`; they look like leftovers from Semgrep. The file is also saved as UTF-16, so git treats it as binary and can't show its changes.
- **Effect:** none on Windows. It will matter for Docker, or for a teammate on Linux or Mac.
- **Fix:** the file was cut to the 16 packages that `requirements.txt` needed, with the same versions, and saved as UTF-8. Since 2027-01-01 it has 7, because the others were no longer used. Installing it was tested on Linux, but not yet on Windows or Mac.

### 31. One function does too many things (the `main` functions are split since 2027-01-02)
- **Where:** [features.py:147](../code/features.py#L147), `commit_features` (103 lines)
- **Problem:** it compares the files, makes the words of every family, counts the kinds of changed lines and runs the security rules, all in one loop. `main` in `build_dataset_osv.py` (133 lines) and in `train_model.py` (77 lines) had the same problem, and are now split into functions.
- **Effect:** none on the results, but changes and tests are harder than they need to be.
- **Possible fix:** split it when we have to change it anyway. Its tests cover the `base` and `path` words and `struct`, so the other words need tests first (issue 16).

### 32. Docs that are out of date (fixed 2027-01-02)
- **Where and problem:**
  - `Notes.MD`, line 28: commit `d35cdec` isn't in the git history any more. The same change is now `c2abc37`.
  - `build_dataset_osv.py` and `download_osv.py` mention `build_dataset.py`, which isn't in the repo.
- **Effect:** none on the results, but they can mislead a reader.
- **Fix:** all corrected, together with the READMEs and `commit_features.md`.

### 33. Small leftovers
- **Where and problem:**
  - [features.py:43](../code/features.py#L43): `LEGACY_FAMILIES` sounds old, but it is what we train on by default.
  - [features.py:198](../code/features.py#L198): each version of a Python file is parsed 5 times. It makes the features slower to build, but doesn't change them.
  - [train_model.py:254](../code/train_model.py#L254): all warnings are hidden during training, so we won't see it if training has a problem. The current text model did finish normally (6 steps of the 3,000 allowed).
  - Fixed 2027-01-02: a relative path in `--zip` worked only when you ran `run_osv_pipeline.py` from `research/code/`. `python cli.py run`, which replaced it, takes one from any folder.
- **Effect:** none on the results.
- **Possible fix:** clean each one when we work on that file.

### 38. No record of which features help
- **Where:** [cli.py:114](../code/cli.py#L114), `--families`, and [features.py:232](../code/features.py#L232), `struct`
- **Problem:** the help text says that `base,path` is "the best measured", but there are no scores for the other token families in the repo or its git history. That text is from 2026-11-17, before the current dataset was built. There are no separate scores for the four groups of `struct` either.
- **Effect:** none on the results, but we don't know which features help and which only add work. What we do know (measured 2026-12-15 on unseen repos, at 1% false alarms): the words alone catch 17.0% of the fixes, `struct` alone 18.4%, and both together 21.1%.
- **Possible fix:** train without one group at a time, compare the scores, and save them in the repo.

### 43. A new OSV download changes which repos are picked
- **Where:** [build_dataset_osv.py:125](../code/build_dataset_osv.py#L125), `random.Random(settings.seed).shuffle(repos)` in `choose_repos`
- **Problem:** `--max-repos` and `--offset` take repos from a shuffled list. The seed is fixed, but one new repo in OSV gives a completely different order, so the same command picks other repos after a new download.
- **Effect:** none on a full run, which uses all the repos. Two trials with `--max-repos 10` on 2026-12-30, from two downloads, shared only `onionshare/onionshare`. It matters for a hold-out set (issue 26): with `--offset 900` on the download of 2026-12-30, 208 of the 265 repos are among the first 900 of the download of 2026-11-17, so a model trained on those has already seen them.
- **Possible fix:** order the repos by a hash of their name, so a new repo doesn't move the others, or save the list of hold-out repos in a file.

### 44. The analyzer skips files with non-English names (fixed 2027-01-01)
- **Where:** `commit_analyzer.py`, line 184 (deleted), `_changed_files`
- **Problem:** git prints a name such as `café.py` in quotes, as `"caf\303\251.py"`. That doesn't end with `.py`, so the file is skipped as if it weren't code. The dataset builder turns this off (`core.quotepath=false` in `record`), but the analyzer doesn't.
- **Effect:** none on training. In a test commit that changed `café.py` and `plain.py`, the builder read both files and the analyzer only `plain.py`, with `files_skipped` = 1. Names like this are probably rare, and we haven't counted them.
- **Fix:** `commit_analyzer.py` was replaced by `commit_filter.py`, which passes `core.quotepath=false`.

### 45. Five `# type: ignore` hide wrong type stubs
- **Where:** [train_model.py:117](../code/train_model.py#L117) and [train_model.py:120](../code/train_model.py#L120), `fit_models`; [model_service.py:41](../code/model_service.py#L41) to [model_service.py:43](../code/model_service.py#L43), `predict`
- **Problem:** scikit-learn and scipy ship no type information (no `py.typed`). The checker uses the hand-written stubs bundled with Pylance (`stubs/sklearn`), and they are wrong in three places. `DictVectorizer.transform` is typed as not accepting a list of dicts, but it does. `predict_proba` and `fit` accept only the old `spmatrix`, but `hstack(...).tocsr()` returns `csr_array`. `DictVectorizer.transform` is typed as returning `ndarray | spmatrix`, so `.toarray()` looks like it doesn't exist. The five `# type: ignore` comments silence these errors, and they would also hide a real type mistake on the same lines.
- **Effect:** none on the results. The ignores are only comments.
- **Possible fix:** convert at the boundary with `csr_matrix(...)` and pass `iter(struct)` to `transform`, so that no ignore is needed. Or add a local stub file that corrects the three signatures.

### 47. The strongest words are ranked by weight only
- **Where:** [train_model.py:242](../code/train_model.py#L242), the two word lists of `print_top_words`, and [print_weights.py](../code/print_weights.py)
- **Problem:** a column adds `weight * value` to a commit's score, but the lists sort by the weight alone. Rare words have a higher `idf`, so a higher value, and `struct` columns are on a different scale from words. So a large weight can have a small effect, and the other way around.
- **Effect:** none on the results, but the order of the lists can mislead. In the `yaml.load` example of `feature_types.py`, `rule_total` has a weight of +3.44 and adds 1.28, while `rule:unsafe-yaml-load` has a weight of +1.65 and adds 1.65. `A:~redirect` (+3.07) and `A:~get` (-2.88) have weights of almost the same size, but with the same number of repeats in the same commit, `A:~redirect` pushes about 2.3 times harder. The lists are still good for the direction of a word, and for spotting strange words such as `P:fickle.py`.
- **Possible fix:** for each column, print the average `weight * value` in the commits that contain it, and the number of those commits. That also allows comparing words with `struct`, which the lists in the log leave out.

### 48. A fix in a very large file is skipped
- **Where:** [file_rules.py:32](../code/file_rules.py#L32), `select_files`
- **Problem:** files over 120,000 characters are left out, as in the dataset. If a commit changes only such files, nothing is left to score, and the commit is skipped with the reason "no code files to score", the same as a commit that changes only docs.
- **Effect:** none today, because nothing uses the filter yet. Later, a fix like this would be lost without anyone noticing. We haven't counted how many there are.
- **Possible fix:** forward these commits to the stronger model, with their own reason.

### 49. A file that git can't read is skipped without a message
- **Where:** [git_service.py:159](../code/git_service.py#L159), `read_code_files`
- **Problem:** if `git show` fails for a file, the file is left out and nothing is printed. This is right for a submodule with a name like `chart.js`, which has no text to read. But any other failure, such as a damaged repo, looks the same.
- **Effect:** none today. The dataset builder always did this, and nothing uses the filter yet. Later, a commit could be skipped as "no code files to score" because of a git error.
- **Possible fix:** skip only submodules (`git diff-tree --raw` shows them with mode 160000), and let every other error stop the check.

### 50. Fixes that the filter can lose because of merges and shallow clones
- **Where:** [commit_filter.py:40](../code/commit_filter.py#L40), `check_commit`
- **Problem:** a commit without exactly one parent is skipped. In a shallow clone (`git clone --depth 1`), the oldest downloaded commit looks like it has no parent, so a fix there is skipped as "merge or first commit". And a fix written inside the merge itself, while solving a conflict, isn't in any of the commits it brings in.
- **Effect:** none today, because nothing uses the filter yet. In a small test, the same `yaml.safe_load` fix was skipped with `--depth 1` and forwarded with `--depth 2`.
- **Possible fix:** the website downloads at least one commit more than it checks. In the filter, return a separate reason for a commit that is at the edge of a shallow clone (git lists these in `.git/shallow`).

### 51. The filter doesn't use the message "Merge commit from fork"
- **Where:** [commit_filter.py:36](../code/commit_filter.py#L36), the `ADVISORY_ID` check in `check_commit`
- **Problem:** GitHub seems to write this message by default when a fix made in a private copy of the repo is merged. It has no advisory ID, so a real merge with this message is skipped as "merge or first commit", and a squash merge depends only on the model's score. The older message, `Merge pull request from GHSA-...`, is already forwarded because of its ID.
- **Effect:** none today, because nothing uses the filter yet. In the dataset, 135 of the 2,531 fixes (5.3%) start with this message, and only 2 of the 5,046 ordinary commits. These are all squash merges, because the dataset drops real merges (issue 12). Our fixes come from published advisories, so the message may be less common in real traffic.
- **Possible fix:** next to the advisory ID check, forward a commit whose message starts with `Merge commit from fork`, with the reason "merged from a private fork".

### 52. The sha isn't checked before it goes to git (fixed 2027-01-01)
- **Where:** [commit_filter.py](../code/commit_filter.py), `check_github_commit`
- **Problem:** the sha is passed to `git fetch` as it is. Text that starts with `--`, such as `--upload-pack=...`, is read by git as an option and not as a commit.
- **Effect:** none today, because we choose the shas ourselves. In a test with `--upload-pack=...`, nothing ran and the check ended with a `RuntimeError`, but we tested only that option. It matters if the website takes a sha that a visitor typed.
- **Fix:** the download accepts only 40 characters of 0-9 and a-f, and raises a `ValueError` for anything else. Since 2027-01-02 the check is in `fetch_commit` in `git_service.py`, so the dataset builder uses it too.
