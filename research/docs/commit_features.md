# `commit_features`: what it gets and what it returns

The model can't read code, so this function ([features.py](../code/features.py)) describes a commit in two ways that the model can use:

| Output | Answers | Type |
|---|---|---|
| `text` | **Which words** changed? | one string of tokens |
| `struct` | **What kind of change** was it? | a dictionary, `{name: number}` |

Both cover all the files of the commit together: there is **one `text` and one `struct` per commit**, not per file.

## Input

`files`: the files changed in one commit, each with its full content before and after.

```python
[{"path": "app/config.py", "before": "class Config: ...", "after": "class Config: ..."}]
```

`families` (optional): which groups of tokens to keep in `text`, for example `("base", "path")`. By default, all of them are kept.

## The example used below

One file, `app/config.py`:

```diff
 class Config:
     def read(self, path):
-        data = yaml.load(path)
+        if not path:
+            raise ValueError
+        data = yaml.safe_load(path)
         return data
```

## `toks` and `text`

Inside the function, the list `toks` collects the tokens of all the files. At the end it is joined with spaces, and that string is `text`.

A token is a word with a prefix that says where it comes from.

| Family | Prefix | Where the word comes from | Used in training by default |
|---|---|---|---|
| `base` | `A:` | an added line | yes |
| | `R:` | a removed line | yes |
| `path` | `P:` | the file path | yes |
| `ctx` | `X:` | an unchanged line near the change (up to 3 on each side) | no |
| | `F:` | the name of the function that contains the change | no |
| | `C:` | the name of the class that contains the change | no |
| `calls` | `K:` | a function call that appeared (`+`) or disappeared (`-`) | no |
| | `M:` | an import that appeared or disappeared | no |
| `ast` | `S:` | a piece of code structure that appeared or disappeared, such as `If>Raise` (a `raise` inside an `if`) | no |

`F:`, `C:`, `K:`, `M:` and `S:` exist only for Python files.

### All the tokens of the example

| Prefix | Tokens |
|---|---|
| `A:` | `A:if` `A:~if` `A:not` `A:~not` `A:path` `A:~path` `A:raise` `A:~raise` `A:valueerror` `A:~value` `A:~error` `A:data` `A:~data` `A:yaml.safe_load` `A:~yaml` `A:~safe` `A:~load` `A:path` `A:~path` |
| `R:` | `R:data` `R:~data` `R:yaml.load` `R:~yaml` `R:~load` `R:path` `R:~path` |
| `P:` | `P:app` `P:~app` `P:config.py` `P:~config` `P:~py` |
| `X:` | `X:class` `X:~class` `X:config` `X:~config` `X:def` `X:~def` `X:read` `X:~read` `X:self` `X:~self` `X:path` `X:~path` `X:return` `X:~return` `X:data` `X:~data` |
| `F:` | `F:read` `F:~read` |
| `C:` | `C:config` `C:~config` |
| `K:` | `K:-yaml.load` `K:+yaml.safe_load` `K:~-load` `K:~+safe_load` |
| `M:` | none, because no import changed |
| `S:` | `S:+If` `S:+If>Raise` `S:+If>UnaryOp` `S:+FunctionDef>If` `S:+Raise` `S:+Raise>Name` `S:+UnaryOp` `S:+UnaryOp>Name` `S:+UnaryOp>Not` `S:+Un:Not` `S:+Not` `S:+Name` (twice) `S:+Name>Load` (twice) `S:+Load` (twice) |

### Rules for tokens

- **`~` marks a piece of a longer name.** `yaml.safe_load` gives the full name `A:yaml.safe_load` and the pieces `A:~yaml`, `A:~safe` and `A:~load`. Full names are precise but rare. Pieces appear in many projects, so the model can learn from them.
- **In `K:`, `~` marks the last part of the call:** `K:~+safe_load`.
- **Repeats are kept,** because the model uses the count. `A:path` appears twice in the example. For each file, `K:` and `S:` keep a token at most 3 times, and `M:` keeps it once.
- **Only names are kept.** Symbols such as `<` and `=` are dropped, and so are plain numbers.
- **There are limits.** `A:` and `R:` stop after about 60,000 characters of changed lines in a commit, and `X:` after about 20,000 characters.

## `struct`

A dictionary with one number per measurement.

### Size of the commit

These 10 numbers are always present.

| Name | Meaning | Example | Stored as |
|---|---|---|---|
| `n_files` | files changed | 1 | 0.69 |
| `n_py` | how many of them are Python | 1 | 0.69 |
| `lines_added` | added lines in all the files | 3 | 1.39 |
| `lines_removed` | removed lines in all the files | 1 | 0.69 |
| `net_lines` | `lines_added` − `lines_removed` | 2 | 1.10 |
| `n_regions` | separate places changed in all the files | 1 | 0.69 |
| `sensitive_files` | files with a security-related name, such as `auth.py` | 0 | 0 |
| `sensitive_frac` | the fraction of the files that are sensitive | 0 | 0 |
| `small_change` | at most 30 lines added and removed in total? | yes | 1 |
| `tiny_change` | at most 8 lines? | yes | 1 |

**Why "stored as" is different:** the first seven are stored as `ln(1 + n)`, so 1 becomes 0.69 and 3 becomes 1.39. This keeps huge commits from dominating.

**`net_lines` can be negative,** and a negative number has no log. So the code takes the log of the size without the sign, `ln(1 + |n|)`, and then puts the sign back:

| Added | Removed | `net_lines` | Calculation | Stored as |
|---|---|---|---|---|
| 3 | 1 | 2 | ln(1 + 2) | 1.10 |
| 1 | 3 | −2 | −ln(1 + 2) | −1.10 |
| 2 | 2 | 0 | ln(1 + 0) | 0 |

**With several files, the numbers are added up.** For a commit that changes three files:

| File | Added | Removed | Places |
|---|---|---|---|
| `app/auth.py` | 10 | 2 | 2 |
| `app/utils.py` | 5 | 5 | 1 |
| `src/main.c` | 3 | 0 | 1 |
| **Commit** | **18** | **7** | **4** |

This gives `n_files` = 3, `n_py` = 2, `lines_added` = 18, `lines_removed` = 7, `net_lines` = 11, `n_regions` = 4, `sensitive_files` = 1 and `sensitive_frac` = 1/3 (before the `ln`), `small_change` = 1 and `tiny_change` = 0.

In the training data, a commit has at most 15 files, because the rules in `file_rules.py` keep only code files, without tests and docs, and no more than 15 of them.

### Kinds of changed lines

How many lines of each kind were added (`A:`) and removed (`R:`), in all the files of the commit. A security fix often adds a check, such as an `if` and a `raise`, and these numbers show that whatever the variables are called.

Every changed line is checked against all 21 kinds separately, so one line can count for several kinds, but only once for each. In the example:

| Changed line | Kinds it matches |
|---|---|
| `- data = yaml.load(path)` | `os` |
| `+ if not path:` | `if`, `os` |
| `+ raise ValueError` | `raise` |
| `+ data = yaml.safe_load(path)` | `os` |

The complete output of this group for the example:

| Name | Count | Stored as `ln(1 + count)` |
|---|---|---|
| `A:if` | 1 | 0.69 |
| `A:raise` | 1 | 0.69 |
| `A:os` | 2 | 1.10 |
| `R:os` | 1 | 0.69 |

A kind with no match isn't written to the dictionary, and the model treats it as 0.

**All 21 kinds.** Each can appear as `A:` and as `R:`, so there are 42 possible names.

| Name | The line... | Example |
|---|---|---|
| `if` | starts with `if` or `elif` | `if x > 3:` |
| `raise` | starts with `raise` | `raise ValueError` |
| `try` | starts with `try`, `except` or `finally` | `except KeyError:` |
| `assert` | starts with `assert` | `assert x` |
| `return` | starts with `return` | `return data` |
| `def` | starts with `def` or `async def` | `def read(self):` |
| `class` | starts with `class` | `class Config:` |
| `import` | starts with `import` or `from` | `import html` |
| `comment` | starts with `#` | `# check the path` |
| `len` | calls `len(` | `n = len(data)` |
| `isinstance` | calls `isinstance(` | `isinstance(x, str)` |
| `startswith` | calls `.startswith(` or `.endswith(` | `url.startswith("/")` |
| `regex` | calls `re.compile`, `re.match`, `re.search`, `re.sub` or `re.fullmatch` | `re.match(p, s)` |
| `in` | has the word `in` | `for x in items:` |
| `none` | has `is None` or `is not None` | `x is None` |
| `eq` | has `==` or `!=` | `a == b` |
| `string` | has a quote mark | `name = "bob"` |
| `limit` | has `max`, `limit`, `size`, `length`, `depth` or `timeout`, even inside another word | `max_size = 10` |
| `os` | has `os.`, the word `path`, or `Path(` | `os.remove(f)` |
| `bytes` | has a word starting with `bytes` or `buf`, or has `bytearray` or `memoryview` | `buf = bytes(8)` |
| `c_unsafe` | has a C memory function: `memcpy`, `strcpy`, `malloc`, `free` or `sizeof` | `free(ptr);` |

**Limits:**

- **It checks the text, not the meaning.** `resize(image)` counts as `limit` because it contains "size", and any variable called `path` counts as `os`.
- **The patterns are Python-style, but they run on every language.** In a C file, `#include` counts as a `comment`, while a real C comment (`// ...`) doesn't.
- **Huge commits are cut.** Counting stops after about 60,000 characters of changed lines, together with the `A:` and `R:` tokens.

### After minus before

These 6 numbers compare each **whole Python file** before and after, not only its changed lines. For each number, the code counts something before, counts it again after, and subtracts. The results are added up over all the Python files in the commit.

This group needs its own example, because the commit above changes only `d_guard`:

```python
# before
def save(name, data):
    write(name, data)
```

```python
# after
import html

def save(name, data):
    if not isinstance(name, str):
        raise TypeError
    if len(data) > 100:
        return None
    write(html.escape(name), data)
```

The complete output of this group for that change:

| Name | What it counts | Before | After | Difference | Stored as |
|---|---|---|---|---|---|
| `d_guard` | **guards**: `if`s that stop the function with `raise`, `return`, `abort()` or `exit()` | 0 | 2 | 2 | 1.10 |
| `d_len_checks` | comparisons that use `len(...)`, or a variable with `max`, `limit`, `size` or `length` in its name | 0 | 1 | 1 | 0.69 |
| `d_isinstance` | calls to `isinstance` or `issubclass` | 0 | 1 | 1 | 0.69 |
| `d_calls` | all function calls | 1 | 4 | 3 | 1.39 |
| `d_imports` | imports | 0 | 1 | 1 | 0.69 |
| `ast_same` | files where only comments, docstrings or formatting changed (not a subtraction) | | | 0 | 0 |

They are stored like `net_lines`: `ln(1 + |n|)`, with the sign put back. Removing two guards gives `d_guard` = −1.10. If a commit only adds a comment to a file, `ast_same` is 1, stored as 0.69.

**Why this is needed when the line kinds already count `if`:**

- **It understands the code.** Line kinds look at one line at a time, so they see an `if` and a `raise`. This group uses Python's own parser, so it knows the `raise` is inside the `if`.
- **Moved code cancels out.** If a guard moves to another place in the file, the line kinds see one `if` added and one removed. Here the count stays the same, so `d_guard` is 0.

**Does it help tell security fixes apart?** In our dataset, 33% of all commits are security fixes. That share changes once we know one of these numbers:

| Group of commits | Commits in the group | Share that are security fixes |
|---|---|---|
| All commits | 7,560 | 33% |
| Only those with `d_guard` ≠ 0 | 1,852 | 51% |
| Only those with `ast_same` ≠ 0 | 501 | 15% |

**Limits:**

- **Swaps are invisible here.** Replacing `yaml.load` with `yaml.safe_load` is one call before and one after, so `d_calls` is 0. `ast_same` is 0 too, which only says that the code really changed, not how. The swap isn't lost, because two other parts of the output catch it:
  - `text` always has it: `R:yaml.load` and `A:yaml.safe_load`. Only logistic regression (85% of the final score) sees `text`.
  - A security rule has it, if there is a rule for that swap. The tree model (15% of the score) sees only `struct`, so it misses swaps that no rule knows, such as `render(x)` to `render_safe(x)`.
- **"Couldn't read it" looks like "no change".** Only Python files that can be parsed are counted. In our dataset, 775 commits have no Python file, and 399 have at least one that can't be parsed.
- **Not every guard is a security check.** `if x: return y` is often ordinary logic, but it counts as a guard.
- **The style of an import changes the count.** `import html` counts as 1, but `from html import escape` counts as 2 (`html` and `html.escape`).

### Security rules

The groups above count general things, such as lines, `if`s and calls. This group checks whether the commit looks like a **known security fix**. It uses 42 rules, written by hand in [security_rules.py](../code/security_rules.py), and each rule that matches gives points.

The complete output of this group for the example at the top:

| Name | Why it matched | Points |
|---|---|---|
| `rule:unsafe-yaml-load` | `yaml.load`, which can run code hidden in the file it reads, was replaced by `yaml.safe_load` | 4.0 |
| `rule:new-input-guard` | there is a new `if` that raises `ValueError` | 2.0 |
| `rule_total` | 4.0 + 2.0 | 6.0 |

A rule that doesn't match isn't written to the dictionary, and the model treats it as 0. `rule_total` is always present. The points are stored as they are, without `ln`.

**How a rule is matched.** Nothing picks a rule for a commit: every rule is tried on every changed Python file.

1. Python's parser turns the file into a tree, before and after the commit, and the code counts what is in each tree. For the calls in the example: `{yaml.load: 1}` before, `{yaml.safe_load: 1}` after.
2. Each rule looks up its own names in both counts. `unsafe-yaml-load` has a list of dangerous calls (`yaml.load` and three others) and a list of safe ones (`yaml.safe_load` and `yaml.safe_load_all`).
3. The points depend on what changed:

| What happened | Points for `unsafe-yaml-load` |
|---|---|
| A dangerous call went down and a safe call went up | 4.0 |
| Only a dangerous call went down | 2.0 |
| Only a safe call went up | 0.5 |
| Neither | no match |

A name in a rule must be the full name of the call, such as `yaml.load`. If it starts with a dot, only the last part has to be the same: `.resolve` matches `Path(p).resolve()`.

**From rules to `rule_total`.** For each rule, only the highest score among the files is kept. Then the rules are added up. For a commit with two files:

| Rule | File 1 | File 2 | Kept |
|---|---|---|---|
| `unsafe-yaml-load` | 4.0 | 0.5 | 4.0 |
| `new-input-guard` | 2.0 | – | 2.0 |
| `shlex-quote` | – | 2.5 | 2.5 |
| **`rule_total`** | | | **8.5** |

- **Several calls can match one rule.** It still gives its points only once per file.
- **One call can match several rules.** All of them count. Changing `get(url, verify=False)` to `get(url, verify=True, timeout=5)` gives `tls-verify-disabled` 4.0 and `request-timeout` 1.0.

**The points are not the verdict.** They were chosen by hand, and training decides how much each rule really matters. `rule_total` is also used on its own, as the `hand-written rules` row in the training log, to check that the model does better than the rules alone.

**All 42 rules.** A dash means that the case can't happen or gives no points. In the current dataset, 33 of the rules matched at least once. The exact names that each rule looks for are in the code.

*Calls that were swapped (`_SWAP_RULES`, 16 rules):*

| Rule | Looks for | Both | Only dangerous gone | Only safe added |
|---|---|---|---|---|
| `unsafe-yaml-load` | `yaml.load` → `yaml.safe_load` | 4.0 | 2.0 | 0.5 |
| `unsafe-pickle` | `pickle` → `json` | 3.5 | 2.5 | – |
| `eval-exec` | `eval` or `exec` → `literal_eval` | 4.0 | 2.5 | 1.5 |
| `os-system` | `os.system` → `subprocess` | 3.5 | 2.0 | – |
| `weak-random` | `random` → `secrets` | 3.0 | 0.5 | 1.5 |
| `weak-hash` | MD5 or SHA1 → SHA-256 and similar | 2.5 | 0.5 | 0.5 |
| `tempfile-mktemp` | `mktemp` → `mkstemp` | 3.0 | 2.0 | – |
| `xml-xxe` | a regular XML parser → `defusedxml` | 3.5 | 0.5 | 2.5 |
| `html-escape` | `mark_safe` → `escape` | 3.0 | 2.0 | 2.5 |
| `csrf` | `csrf_exempt` → `csrf_protect` | 3.0 | 2.5 | 2.0 |
| `shlex-quote` | text for a shell command is escaped | – | – | 2.5 |
| `constant-time-compare` | secrets are compared with `compare_digest` | – | – | 3.5 |
| `path-traversal-guard` | a file path is cleaned, for example with `realpath` | – | – | 1.5 |
| `url-validation` | a URL is parsed or checked, for example with `urlparse` | – | – | 1.5 |
| `redos` | text is escaped with `re.escape` before it's used in a regex | – | – | 1.5 |
| `auth-check` | a login or permission check | – | – | 2.0 |

*Call settings that were changed (`_KWARG_RULES`, 10 rules):*

| Rule | Looks for | Both | Only dangerous gone | Only safe added |
|---|---|---|---|---|
| `subprocess-shell-true` | `shell=True` → `shell=False` | 4.5 | 4.0 | 2.4 |
| `tls-verify-disabled` | `verify=False` → `verify=True` | 4.0 | 3.5 | 2.1 |
| `jwt-verify-kw` | `jwt.decode` stops skipping the signature check, or fixes the allowed algorithms | 4.0 | 3.5 | 2.1 |
| `autoescape` | `autoescape=False` → `autoescape=True` | 3.5 | 3.0 | 1.8 |
| `debug-off` | `debug=True` → `debug=False` | 3.0 | 2.5 | 1.5 |
| `cookie-flags` | a cookie gets `secure`, `httponly` or `samesite` | 3.0 | 2.5 | 1.5 |
| `bind-all-interfaces` | `host='0.0.0.0'` → `host='127.0.0.1'` | 2.0 | 1.5 | 0.9 |
| `chmod-restrictive` | `mode=0o777` (open to everyone) is removed | – | 2.0 | – |
| `tar-filter` | `extractall` gets a safe `filter` | – | – | 3.5 |
| `request-timeout` | a network call gets a `timeout` | – | – | 1.0 |

*Separate checks (in `heuristic_evidence`, 8 rules):*

| Rule | Looks for | Points |
|---|---|---|
| `yaml-safeloader` | `yaml.load` now uses `SafeLoader` | 3.5 |
| `sql-parameterized` | fewer SQL queries built by joining strings | 4.0 |
| `secret-eq-removed` | `==` on a secret was replaced by `compare_digest` | 1.5 |
| `new-input-guard` | more guards than before | 0.75 for one and 1.5 for more; 2.0 and 3.0 if a new one raises a security-related error, such as `ValueError` |
| `new-size-limit` | a new length check, together with a new guard | 1.5 |
| `new-type-check` | a new `isinstance`, together with a new guard | 0.5 |
| `check-list-extended` | more strings in the file's comparisons, if there were any before | 1.0 |
| `security-vocabulary` | new names or strings with words such as `sanitize` or `csrf` | 0.5 each, at most 1.5 |

*Text search (`_TEXT_PATTERNS`, 8 rules).* These replace all the rules above when a Python file can't be parsed. Only `security-vocabulary` still works, on the added lines.

| Rule | Looks for | Points |
|---|---|---|
| `txt-eval` | `eval` or `exec` was removed | 2.0 |
| `txt-unsafe-c-string` | `strcpy` → `strncpy` and similar | 3.0, or 1.2 for one side |
| `txt-sanitize` | `sanitize` or `escape` was added | 2.0 |
| `txt-innerhtml` | `innerHTML` → `textContent` | 2.5, or 1.0 for one side |
| `txt-path` | `realpath`, `normalize` or similar was added | 1.0 |
| `txt-bounds-check` | an `if` on a length or size was added | 2.0 |
| `txt-weak-hash` | MD5 or SHA1 → SHA-256 and similar | 2.0, or 0.8 for one side |
| `txt-tls` | a disabled certificate check was removed | 3.0 |

**Limits:**

- **Some rules match unrelated calls.** `re.escape` is for regular expressions, but it also matches `html-escape`, so one fix gives 1.5 + 2.5 = 4.0 points. `queue.get(timeout=5)` counts as a network timeout.
- **Some calls are missed.** After `from pickle import loads`, the call is just `loads(x)`, so `unsafe-pickle` doesn't see it. Decorators without parentheses, such as `@login_required`, aren't calls, so they are missed too.
- **Moved code looks like a fix.** Each file is checked alone, so moving `yaml.load` to another file looks like removing it.
- **0 has several meanings.** `rule_total` is 0 when no rule matched, and also when the commit has no Python file.
