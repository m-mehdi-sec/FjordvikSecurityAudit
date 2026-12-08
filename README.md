# FjordvikSecurityAudit

**Version 1.0.0**

## Project Overview

FjordvikSecurityAudit is a small security-auditing portfolio project that implements equivalent auditing logic in Bash and PowerShell. Both implementations read the same server inventory and authentication-event samples, validate their inputs, apply the same four detection rules, and produce structured findings and an execution log.

The project demonstrates scripting, input handling, security-rule implementation, cross-shell consistency, and verification of generated reports.

## Business Scenario

Fjordvik Solutions AB is a fictional company. Its IT team wants a simple way to review a server inventory alongside authentication events and identify a small set of potential security concerns.

The included [server inventory](input/servers.csv) and [authentication events](input/events.json) are simulated examples, not production telemetry. The scripts report conditions for investigation; they do not confirm an incident or take remediation actions.

## Features

- Bash and PowerShell implementations with equivalent finding contents.
- Input paths resolved relative to each script, so either script can be run from another working directory.
- Input checks for required files, readable inputs, valid JSON, and an `events` array.
- Four security rules with structured findings and HIGH or WARNING priorities.
- CSV findings exports and per-run execution logs.
- Failure reporting through non-zero exit codes and a FAILED execution status where logging is available.

## Project Structure

```text
FjordvikSecurityAudit/
├── bash/
│   └── audit.sh
├── powershell/
│   └── audit.ps1
├── input/
│   ├── servers.csv
│   └── events.json
├── output/
│   ├── bash/          # Generated findings.csv and execution.log
│   └── powershell/    # Generated findings.csv and execution.log
├── .gitattributes
├── .gitignore
└── README.md
```

### Project Files

| File | Description |
|---|---|
| [audit.sh](bash/audit.sh) | Bash security audit implementation. |
| [audit.ps1](powershell/audit.ps1) | PowerShell security audit implementation. |
| [servers.csv](input/servers.csv) | Simulated server inventory. |
| [events.json](input/events.json) | Simulated authentication events. |
| [.gitattributes](.gitattributes) | Git text normalization and LF line-ending configuration. |
| [.gitignore](.gitignore) | Git exclusion rules. |

`.gitattributes` enforces LF line endings for text files, preventing CRLF-related compatibility issues in Bash scripts.

Both scripts create their respective output subdirectories automatically when run. Generated reports and temporary report files are excluded by `.gitignore`.

## Prerequisites

- Bash. Git Bash is suitable on Windows.
- `jq` available on `PATH` when running the Bash implementation.
- PowerShell 7 or Windows PowerShell 5.1 when running the PowerShell implementation.
- No additional PowerShell modules are required.

The PowerShell implementation was verified with PowerShell 7.7 and Windows PowerShell 5.1.

## Usage

Run either the [Bash implementation](bash/audit.sh) or the [PowerShell implementation](powershell/audit.ps1) from the project root:

```bash
bash bash/audit.sh
```

```powershell
pwsh -NoProfile -File .\powershell\audit.ps1
```

Windows PowerShell 5.1 can be used with:

```powershell
powershell.exe -NoProfile -File .\powershell\audit.ps1
```

Both scripts resolve `input/` and `output/` relative to their own location. Their findings are displayed in the terminal and written to:

- `output/bash/findings.csv` and `output/bash/execution.log`
- `output/powershell/findings.csv` and `output/powershell/execution.log`

The CSV columns are `RuleID`, `Hostname`, `Priority`, and `Description`. The execution log records a UTC timestamp, validation status, input and finding counts, priority counts, and execution status. Each successful run replaces its findings CSV; each run replaces its execution log.

The PowerShell implementation uses `Export-Csv -NoTypeInformation`. A warning was observed in PowerShell 7.7 that this switch is unnecessary in newer PowerShell versions. It is retained because Windows PowerShell 5.1 otherwise writes a `#TYPE` row, and the switch keeps the CSV structure consistent across the supported versions.

## Detection Rules

| Rule | Condition | Priority |
|---|---|---|
| R1 | `endpoint_protection` is exactly `false`. | HIGH |
| R2 | `criticality` is exactly `high` and numeric `patch_age_days` is greater than 30. | HIGH |
| R3 | At least three events with `result` exactly `failed` are associated with the same hostname. One finding is reported per qualifying hostname. | WARNING |
| R4 | An event hostname is not present in the server inventory. One finding is reported per unique unknown hostname. | WARNING |

String comparisons follow the Bash implementation's case-sensitive semantics. More than one rule can produce a finding for the same server.

## Expected Results

The original sample contains six servers and ten authentication events. Each implementation produces six findings with identical contents:

| Rule | Hostname | Priority | Description |
|---|---|---|---|
| R1 | `srv-db-01` | HIGH | Endpoint protection is disabled. |
| R1 | `srv-app-01` | HIGH | Endpoint protection is disabled. |
| R2 | `srv-ad-01` | HIGH | Critical server patch age exceeds 30 days. |
| R2 | `srv-db-01` | HIGH | Critical server patch age exceeds 30 days. |
| R3 | `srv-ad-01` | WARNING | At least 3 failed events were recorded. |
| R4 | `srv-ghost-01` | WARNING | Hostname from event is not present in servers.csv. |

The sample totals are four HIGH findings and two WARNING findings. Finding order can differ between implementations; the finding contents are equivalent.

## Validation and Testing

### Manually verified results

The following results were manually verified against the project scripts:

| Scenario | Bash | PowerShell |
|---|---|---|
| Original sample: six servers, ten authentication events, six findings (four HIGH, two WARNING) | Passed | Passed |
| Finding contents compared across implementations | Identical | Identical |
| Missing `servers.csv` | Exit code 1 | Exit code 1 |
| Invalid JSON | Exit code 1 and FAILED execution status | Exit code 1 and FAILED execution status |
| Repeated execution | Six findings per run, without duplication | Six findings per run, without duplication |
| Add two failed authentication events for `srv-db-01` | Seven findings, including an additional R3 finding | Seven findings, including an additional R3 finding |
| Restore original sample data | Returned to six findings | Returned to six findings |

The original input files were restored after the additional-event test. Both implementations were then run successfully against the original sample again.

### Additional tests reported by GitHub Copilot

These are development checks reported during Copilot-assisted work and are distinct from the manually verified results above:

- Isolated R1 and R2 checks covered exact string comparisons and the numeric 30/31-day boundary.
- Isolated R3 and R4 checks covered hostname grouping, duplicate prevention, case-sensitive matches, and the Windows `jq` carriage-return correction.
- PowerShell checks covered missing files, malformed JSON, a non-array `events` property, empty event arrays, and execution from outside the project directory.
- PowerShell 7.7 and Windows PowerShell 5.1 checks covered sample findings and zero-finding CSV headers.
- Additional PowerShell 7.7 checks covered repeated-run replacement, CSV quoting, and export-failure status.

## AI-Assisted Development – Troubleshooting and Lessons Learned

GitHub Copilot assisted with implementation and troubleshooting. The following history distinguishes implementation issues from test and workflow issues:

### Implementation issues and corrections

- **Windows `jq` carriage returns:** On Windows, `jq` output included trailing carriage-return characters. This affected Bash hostname comparisons and could misclassify a known host. The Bash implementation now removes a trailing carriage return from each hostname read from `jq`. Isolated R4 checks and the combined sample were subsequently verified.
- **Numeric comparison consistency:** PowerShell's numeric parser can accept signs and surrounding whitespace that the Bash rule's digit-only check rejects. PowerShell was aligned with Bash by checking for digits before parsing the age numerically. Threshold tests verified that 30 does not match, 31 does, and non-digit forms do not.

### Test-harness issues

- Initial Bash validation commands did not provide conclusive verification; validation was subsequently checked with focused success and failure cases.
- PowerShell test harnesses encountered variable-interpolation errors. Those errors were in the harness, not the audit script, and the test commands were corrected.
- An isolated R3 test initially treated a valid R4 finding for a different unknown hostname as an R3 failure. The fixture and rule-specific assertions were corrected.
- A PowerShell assertion initially handled newline characters incorrectly. The assertion was corrected and the tests were rerun.
- A timestamp assertion initially failed because it did not allow Windows CRLF line endings. The assertion was updated; the UTC timestamp itself was not an implementation defect.
- The final documentation whitespace check initially used a regex that treated the letter `t` as whitespace, causing a false positive. The regex was corrected and the verification rerun successfully.

### Documentation workflow issue

A previous Copilot response described the C3 implementation instead of completing the requested documentation, and manual inspection found that `README.md` and `.gitignore` were still empty. This was a task-completion failure, not an audit-script defect. Checking the actual files and Git status caught the mismatch. It is a reminder to verify generated work rather than relying only on an assistant's completion summary.

## Known Limitations

- The input data is simulated and does not represent live monitoring or production evidence.
- Input validation is basic. The scripts check file availability/readability and JSON structure, but do not validate every CSV column or every event field and value.
- Bash reads `servers.csv` with `IFS` and `read`; it does not implement full CSV quoting rules, so fields containing quoted commas or embedded newlines are not supported reliably.
- R3 counts matching failed events across the entire input; it does not apply a time window.
- A failed run can leave the findings CSV from the previous successful run in place if the new export cannot replace it. Check the execution log's status before treating an existing findings file as current.
- Execution logs are overwritten for each run and are not an execution history.
- Findings identify conditions for review. The scripts do not confirm compromise, alert a SOC, or remediate systems.

## Author

**Muhammad Mehdi**

IT Security Developer Student

Focused on SOC operations, Blue Team security, threat detection, and security automation.

[![GitHub](https://img.shields.io/badge/GitHub-181717?style=flat-square&logo=github&logoColor=white)](https://github.com/m-mehdi-sec)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-0077B5?style=flat-square&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/m-mehdi-sec)
