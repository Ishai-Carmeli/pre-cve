- commit_date (and published field returned by collect_fixes) may not be a good option to test negative day window
- excart fixes only ignores INTRODUCED, and not EVIDENCE': 3, 'ADVISORY': 1, 'PACKAGE': 1. The data is not entirely clean.
- => 1107 repos, 5319 unique fix commits   (evidence: {'web_ref': 5214, 'git_range': 1065, 'fix_ref': 1490}) : We should change such that when a commit has a fix evidence, it is a fix ref, else if it has a web_ref and not a fix_ref, it is a web_ref

- Some repos have the name apache/airflow. How do we know what is the same package? Can we be sure that repo name is the package name?


- Your dataset has 7,364 rows:

Label	Meaning	Count
1	Fix commits (positives)	2,460
0	Ordinary commits (negatives)	4,904

It may not be enough, and pysecdb could be a better choice.

- The same fix on several branches If one lands in training and the other in the test set, the test score is inflated.

Commit f6860f1 fixes the bug on the main branch.
Commit 5525f8c is probably the same change copied to a release branch. The diff is almost identical, with the same lines removed and added.

Solution: commits should be group by repositries.

- It seems like data is splitted by repositories and not commits

- We get atmost 12 commits out of every repository.

- Finally block in work_repo ignore errors deleting tmp git folders.
    - Fixed (commit d35cdec): rmtree clears the read-only flag and retries; folders it still cannot delete are counted in the summary.

- pos_full contains only the fixes handled so far. When Step 4 picks negatives right after the first successful fix, the repo's later fixes aren't in pos_full yet. The fixes are ordered by advisory date, not commit date. So a later fix could have been committed before the first one, appear in its history, and be picked as a negative. It would then also be added as a positive when the loop reaches it.
    - Fixed: work_repo also gets all the repo's known fixes (all_fixes), and none of them is picked as a negative. The last full run, built before the fix, had 22 such rows (check_labels.py: "also a label-1 row").

- Negatives come from the 120 commits before the fix with the earliest advisory, not before the oldest fix. we might be adding the same fix as negative and positive
    - Fixed: the same all_fixes check also covers fixes beyond the 12 (3 rows in the last full run: check_labels.py "only label 0"). The first fix is now the one with the strongest evidence, then the earliest advisory.

- work_repo: Failed repositories aren't retried between runs.

- Cherry-pick = copying one commit's change to another branch as a new commit (new sha). Projects do it to ship a security fix to every supported release (e.g. main + 1.x). Spot copies: same vuln + same author_date but different commit_date, or "(cherry picked from commit <sha>)" in the message.

- commit_date is not "when the fix landed on main". It is when this commit was created/re-created (rebase, squash, cherry-pick, amend). author_date = when the change was first written. For a PR merged with a merge commit, the landing time is the merge commit's date. Exact: git rev-list --first-parent --ancestry-path <sha>..origin/main | tail -1


- The file name filtering pontentially skips alot of important sample for the dataset
The mistake: it also throws away a code file if the file is named after one of these words:
doc docs example examples change changes changelog news license readme


- record: skips huge files instead of saving the diff.

- record: saves only at most 15 files with the most change in a commit.

- Currently, the code doesn't priorities download commits tags as fix_ref
    - Fixed: fixes are fetched strongest evidence first (git_range, then fix_ref, then web_ref), then the earliest advisory; web_ref fixes still fill the 12 when there are not enough stronger ones.



-----------------------------------------------------------------------------------
Model training:

- Find optimal C. It is esspeicaly important since we have more features than rows. 28,848
- Try to add "fix catgory" as another parameter:
    - Network, Physical, Local, UI, Auth....

- Why TF-IDF + Struct fits this projects

- The token are constructed based only only the the diff and file paths. Tokens in Added and Removed lines, and in the paths. What we might lose: maybe the change wasn't the fix itself, and it is somewhere else in the file (and hasn't changed, maybe choosing different function to call). CTX family could be more useful.

- How min-df and max-df chosen, and how to choose the optimal ones

- Is choosing a different ratio (prior) of fix to ordinary yields a different 
TF-IDF table, or is it staying the same? How does this affect the model? Is TF-IDF table created against all documents, just positives, just negatives... It might be beneficial to build IDF in relation the documents in the opposite label. Otherwise, important words that appear a lot in security fixes might get a lower score while they are unique to security fixes because they appear in many security fixes.

Answer: The IDF is calculated on all the training rows, fixes and ordinary commits together. The model can mostly make up for a low idf with a bigger weight, but not exactly: each commit is divided by its own length, and the idf is part of that length. The effect is biggest in short commits. Also, training penalizes big weights. Solutions exists: Delta TF-IDF and NB-SVM

- How does the model behaves using only struct vs only text?

- Do we train on comments in the code? they might contains commit description...

- Commit_features accepts any language, but the security rules and the before/after counts run only on Python files, and the line kinds use Python-style patterns. Commits without Python files (about 10%) get a weaker description. It affects struct as well (Kinds of changed lines)

- Commit_features d_isinstance and d_imports add almost nothing new in relation to kinds section

- Measure each part: train without one struct group at a time, then with each unused token family added. That shows which parts of step 4 are worth keeping.


- 39. Words from a single project get a column - Look into it, it sounds really important.

- Should log features creation numbers and columns number. Need to be able to compare how many conlumn we get with different filters (min_df, max_df)

- How many files of each file extenstions (.py, .c) there are in the dataset? 