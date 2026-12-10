# Security self-assessment

This is a self-assessment carried out by Sebastian Perez. It is not a third-party audit or certification.

- Date of the assessment: 2026-12-09
- Commit assessed: `70e0deac54e535501242f1c6d1606966d0e68035` on `main` ("docs: add CI status badge")
- Scope: everything tracked in this repository and its full git history: the 14 Sigma rules, the test logs, the KQL output, the Python scripts, the pipeline file, the CI workflow and the documentation. The repository settings were read but not changed.

## Tools and versions

| Tool | Version | Where it ran |
|---|---|---|
| gitleaks | 8.30.1 | Locally (built with Go 1.27.4) and in CI (release binary, SHA-256 checked) |
| pip-audit | 2.10.1 | Locally with uvx and in CI |
| bandit | 1.9.4 | Locally with uvx and in CI |
| yamllint | 1.38.0 | Locally with uvx and in CI |
| zizmor | 1.33.1 | Locally with uvx and in CI (offline mode) |
| sigma-cli (`sigma check`) | 3.1.0 | Locally and in CI, from requirements.lock (compiled from requirements.txt) |
| Python | 3.12.14 locally, 3.12 in CI | uv 0.12.10 |
| gh | GitHub CLI, used to read repository settings | Locally |

## Checks run and results

| Check | Command | Result |
|---|---|---|
| Secret scan, full history, all branches | `gitleaks git --redact --log-opts="--all" -v .` | Clean. 9 commits scanned on `main`, no leaks found. 14 commits scanned in CI on this branch, no leaks found. |
| Env or key files ever committed | `git log --all --pretty=format: --name-only \| sort -u` and a search for `.env`, `.pem`, `.key`, `.p12`, `.pfx`, `id_rsa`, `id_ed25519`, `credentials`, `secret` | Clean. 67 paths in history, none of these. There is no `.env.example`. |
| Python dependency vulnerabilities | `uvx pip-audit -r requirements.txt --desc` | pip-audit prints "Found 2 known vulnerabilities in 1 package": two identical rows for diskcache 5.6.3, PYSEC-2026-2447. It is one advisory (pickle deserialization by anyone with write access to the cache directory). diskcache is pulled in by pysigma. No fixed version exists. Open finding 1. |
| npm audit, govulncheck | Not run | Not applicable: the repository has no JavaScript or Go code. |
| GitHub Actions pinning | Read `.github/workflows/ci.yml`; resolved each tag with `gh api repos/OWNER/REPO/git/ref/tags/TAG` | Clean. `actions/checkout` is pinned to the full commit SHA of v7.0.1 and `astral-sh/setup-uv` to the full commit SHA of v10.4.2. Both SHAs match the tags. |
| Workflow analysis | `uvx zizmor --offline .github/workflows` | Clean on `main` and on this branch. |
| Workflow token | Read the workflow and `gh api repos/Thewzrdz/detection-rules/actions/permissions/workflow` | Clean. `permissions: contents: read` at the top of the workflow; repository default is read; no secrets are used. |
| Python static analysis | `uvx bandit -r scripts` | 3 medium and 2 low on `main`. Medium: B310 in `check_references.py` (fixed, finding A), B608 in `run_tests.py` (fixed, finding B), B310 in `verify_attack.py` (reviewed, not exploitable, finding C). Low: B404 and B603 in `convert.py`, which runs `sigma convert` with a fixed argument list and no shell; accepted. On this branch bandit at medium severity reports 0 issues. |
| Shell static analysis (shellcheck) | Not run | Not applicable: there are no shell scripts in the repository. |
| PowerShell ScriptAnalyzer | Not run | Not applicable: there is no PowerShell code. PowerShell appears only as text inside rules and test logs. |
| Sigma validation | `sigma check rules` | Clean. 0 errors, 0 condition errors, 0 issues. |
| YAML lint | `uvx yamllint -d relaxed .` | Clean apart from line-length warnings in rules and the pipeline file. CI runs yamllint in strict mode with line-length disabled. |
| Rule tests | `python scripts/run_tests.py` | 14 passed, 0 failed. |
| Generated files up to date | `python scripts/convert.py` and `python scripts/gen_docs.py`, then `git status --porcelain` | Clean. 8 converted, 6 not converted, as before. |
| SECURITY.md | Read the file | Present, but it asked reporters to use the email address on the GitHub profile. Fixed, finding D. |
| Repository settings (read only) | `gh api` on the repository, branch and settings endpoints | Secret scanning and push protection are enabled. Private vulnerability reporting is disabled, `main` has no branch protection or ruleset, Dependabot alerts are disabled, and commits are not signed. Open findings 2 to 4. |

CI runs these checks on every push and every pull request (jobs `rules` and `security` in `.github/workflows/ci.yml`). The first CI run with the new jobs was run 48427850771 on this branch, and both jobs passed.

## NIST SP 800-218 SSDF v1.1 practices

Practice IDs and names are quoted from NIST SP 800-218, Secure Software Development Framework (SSDF) Version 1.1, February 2022 (https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-218.pdf). This is a one-person repository with no releases, so several practices are not met or not applicable.

| ID | Practice | Status | Evidence |
|---|---|---|---|
| PO.1 | Define Security Requirements for Software Development | Partly met | `SECURITY.md` and the README Limits section state what the project is and is not. There is no written list of security requirements for the scripts. |
| PO.2 | Implement Roles and Responsibilities | Not applicable | One maintainer holds every role. There is no team to assign roles to or train. |
| PO.3 | Implement Supporting Toolchains | Met | `.github/workflows/ci.yml` jobs `rules` and `security`; every tool version and Action is pinned. |
| PO.4 | Define and Use Criteria for Software Security Checks | Partly met | The criteria are encoded in CI: any gitleaks leak, any pip-audit finding that is not listed as open here, any bandit issue of medium or higher severity, any yamllint or zizmor finding fails the run. `main` has no branch protection, so a red run does not block a merge (open finding 3). |
| PO.5 | Implement and Maintain Secure Environments for Software Development | Partly met | CI runs on GitHub-hosted runners with `permissions: contents: read` and `persist-credentials: false`. The maintainer's workstation was not assessed. |
| PS.1 | Protect All Forms of Code from Unauthorized Access and Tampering | Partly met | GitHub access control, secret scanning and push protection are enabled. `main` is not protected and commits are not signed (open findings 3 and 4). |
| PS.2 | Provide a Mechanism for Verifying Software Release Integrity | Not met | There are no releases, tags or checksums. Users clone `main`; the commit hash is the only integrity reference. |
| PS.3 | Archive and Protect Each Software Release | Not met | No releases are made. The git history on GitHub is the only archive. No SBOM is produced. |
| PW.1 | Design Software to Meet Security Requirements and Mitigate Security Risks | Partly met | The threat model below was written in this assessment. It did not exist before. |
| PW.2 | Review the Software Design to Verify Compliance with Security Requirements and Risk Information | Partly met | This self-review. There is no review by a second person. |
| PW.4 | Reuse Existing, Well-Secured Software When Feasible Instead of Duplicating Functionality | Partly met | The scripts reuse pySigma and sigma-cli instead of writing a Sigma parser. Direct dependencies are pinned in `requirements.txt` and checked by pip-audit. Transitive dependencies are not pinned and sigma-cli is one major version behind (open findings 5 and 6). |
| PW.5 | Create Source Code by Adhering to Secure Coding Practices | Partly met | Fixes A and B in this assessment; bandit gates CI. There is no written coding standard. |
| PW.6 | Configure the Compilation, Interpreter, and Build Processes to Improve Executable Security | Not applicable | Nothing is compiled or built. The Python version is fixed to 3.12 in CI. |
| PW.7 | Review and/or Analyze Human-Readable Code to Identify Vulnerabilities and Verify Compliance with Security Requirements | Met | bandit, zizmor, yamllint and `sigma check` run on every push and pull request (job `security` and job `rules`). |
| PW.8 | Test Executable Code to Identify Vulnerabilities and Verify Compliance with Security Requirements | Partly met | `scripts/run_tests.py` tests every rule against positive and negative logs; `scripts/test_tooling.py` tests the two fixes. There is no fuzzing or other dynamic security testing. |
| PW.9 | Configure Software to Have Secure Settings by Default | Partly met | `check_references.py` now fetches only https URLs; the workflow token is read only. The rules themselves have no settings. |
| RV.1 | Identify and Confirm Vulnerabilities on an Ongoing Basis | Partly met | gitleaks and pip-audit run on every push. There is no scheduled run, Dependabot alerts are disabled, and private vulnerability reporting is disabled (open findings 2 and 7). |
| RV.2 | Assess, Prioritize, and Remediate Vulnerabilities | Partly met | Each finding below has a severity and is either fixed with a commit or listed as open with a reason. There is no written process for future reports. |
| RV.3 | Analyze Vulnerabilities to Identify Their Root Causes | Partly met | Each fix commit states the cause. After finding A the same class was checked in `verify_attack.py` (finding C). There is no recurring root cause review. |

## Threat model: MITRE ATT&CK techniques and MITRE D3FEND countermeasures

This models attacks on the repository as a software project. It is separate from the ATT&CK tags inside the Sigma rules, which this assessment did not change. ATT&CK IDs and names were checked on attack.mitre.org on 2026-12-09 (ATT&CK content v20.1); each page loaded without a redirect and was not marked deprecated or revoked. D3FEND IDs and names were checked on d3fend.mitre.org the same day.

| Threat to this repository | ATT&CK technique | D3FEND countermeasure in this repository |
|---|---|---|
| A compromised PyPI package (pySigma, sigma-cli, backends or their dependencies) or a compromised GitHub Action runs in CI or on a user's machine | T1195.001 Supply Chain Compromise: Compromise Software Dependencies and Development Tools (https://attack.mitre.org/techniques/T1195/001/) | D3-AVE Asset Vulnerability Enumeration (https://d3fend.mitre.org/technique/d3f:AssetVulnerabilityEnumeration/): pip-audit on every push. D3-FH File Hashing (https://d3fend.mitre.org/technique/d3f:FileHashing/): the gitleaks binary is checked against its SHA-256 before it runs. Actions are pinned to full commit SHAs, which has no D3FEND technique of its own. |
| A change to rules, test logs or scripts that users then copy into their SIEM or run | T1195.002 Supply Chain Compromise: Compromise Software Supply Chain (https://attack.mitre.org/techniques/T1195/002/) | Gap. `main` has no branch protection and commits are not signed. |
| A pull request that changes the workflow or the scripts so CI runs attacker code | T1677 Poisoned Pipeline Execution (https://attack.mitre.org/techniques/T1677/) | D3-UAP User Account Permissions (https://d3fend.mitre.org/technique/d3f:UserAccountPermissions/): the workflow token is limited to `contents: read`, the workflow uses `pull_request` and not `pull_request_target`, no secrets are passed, and the checkout does not keep the token. |
| A token or key committed by mistake and found in the public history | T1552.001 Unsecured Credentials: Credentials In Files (https://attack.mitre.org/techniques/T1552/001/) | D3-CS Credential Scrubbing (https://d3fend.mitre.org/technique/d3f:CredentialScrubbing/): gitleaks over the full history on every push, plus GitHub push protection. |

## Findings fixed

| ID | Severity | Finding | Fix |
|---|---|---|---|
| A | Low | `scripts/check_references.py` passed rule reference URLs to `urlopen`, which also accepts `file:` and other schemes (bandit B310). A reference such as `file:///etc/passwd` in a rule would make the script read a local file. The script is run by hand, not in CI. | `43f9da3`: only https URLs are fetched; `scripts/test_tooling.py` tests the check. |
| B | Low | `scripts/run_tests.py` built SQLite column names from test event keys without escaping double quotes (bandit B608). A key with a quote broke the statement and could change the SQL text. Values were already bound parameters. | `ae9eb60`: identifiers are quoted with `quote_ident`; `scripts/test_tooling.py` tests a quoted key and an injection-shaped key. The test failed before the fix. |
| C | Informational | bandit B310 in `scripts/verify_attack.py`. The URL is always `https://attack.mitre.org` plus a technique path, so it is not exploitable. | `3e9248c`: reviewed and marked with a reasoned `nosec` so bandit can gate CI. |
| D | Low | `SECURITY.md` asked reporters to use the email address on the GitHub profile instead of a private reporting channel. | `36342cc`: points to GitHub private vulnerability reporting for this repository. |
| E | Medium | CI ran the rule checks only. There was no secret scan, dependency audit, Python static analysis, YAML lint or workflow analysis. | `5f4f083`: new `security` job on every push and pull request, plus unit tests in the `rules` job. |
| F | Low | Only direct dependencies were pinned. Transitive dependencies resolved to whatever PyPI served at install time, without hashes (open finding 5 until 2026-12-09). | `8fbc899`, 2026-12-09: `requirements.lock` pins all 29 packages with hashes (`uv pip compile requirements.txt --universal --generate-hashes`). CI installs from it with `uv pip install --require-hashes` and pip-audit reads it. Versions are unchanged. |

## Findings still open

| ID | Severity | Finding | Why it is open |
|---|---|---|---|
| 1 | Low | diskcache 5.6.3 (via pysigma) has PYSEC-2026-2447: it unpickles cache entries, so anyone who can write to the cache directory can run code when the cache is read. | No fixed version exists. Exploiting it needs write access to the user's cache directory. CI ignores this one ID and fails on any other finding. Revisit when diskcache or pysigma ship a fix. |
| 2 | Medium | Private vulnerability reporting is disabled, so the link in `SECURITY.md` does not work yet. `SECURITY.md` gives a fallback. | Repository settings were out of scope for this change. The owner needs to enable it under Settings, Code security. |
| 3 | Medium | `main` has no branch protection or ruleset, so a failing CI run does not block a merge and history on `main` can be rewritten. | Repository setting; out of scope for this change. |
| 4 | Low | Commits are not signed. | Needs a signing key set up by the owner. |
| 6 | Low | sigma-cli is pinned to 3.1.0; PyPI has 4.1.2. pip-audit reports no known vulnerability in 3.1.0. | A major version update may change the KQL output and needs its own review. |
| 7 | Low | Dependabot alerts are disabled and nothing runs on a schedule, so a new advisory for a pinned package is only seen on the next push. | Repository setting, and a scheduled workflow was left out to keep this change small. |

## Review

Reviewer: Sebastian Perez, repository owner. No third party reviewed this work.
