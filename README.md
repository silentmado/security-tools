# CIS Benchmark audit and remediation for Enterprise Linux

Bash scripts for auditing Oracle Linux 10 (OL 10) and Red Hat Enterprise Linux 9 and 10 (RHEL 9 and 10) against their Center for Internet Security (CIS) Benchmarks. Run an audit to see which settings need attention, then use interactive remediation to apply supported fixes.

## Choose a script

| Target operating system | CIS Benchmark version | Script |
| --- | --- | --- |
| Oracle Linux 10 | v1.0.0 | [`cis_ol10_audit_remediate.sh`](cis_ol10_audit_remediate.sh) |
| Red Hat Enterprise Linux 9 | v3.0.1 | [`cis_rhel9_audit_remediate.sh`](cis_rhel9_audit_remediate.sh) |
| Red Hat Enterprise Linux 10 | v1.0.1 | [`cis_rhel10_audit_remediate.sh`](cis_rhel10_audit_remediate.sh) |

## Quick start

Use Bash on the matching target host. Run with root privileges via `sudo` so the audit can read protected system settings. Git is needed for the clone command.

```bash
git clone https://github.com/silentmado/security-tools.git
cd security-tools
```

Run the command for your distribution. `--audit-only` skips remediation and still writes an audit log.

```bash
# Oracle Linux 10
sudo bash ./cis_ol10_audit_remediate.sh --audit-only

# Red Hat Enterprise Linux 9
sudo bash ./cis_rhel9_audit_remediate.sh --audit-only

# Red Hat Enterprise Linux 10
sudo bash ./cis_rhel10_audit_remediate.sh --audit-only
```

By default, both scripts run Server recommendations across both CIS levels. Add `--include-workstation` to also include Workstation-only recommendations.

## Focus an audit

```bash
# Audit Level 1 Server recommendations in section 5 (Access Control)
sudo bash ./cis_rhel10_audit_remediate.sh --audit-only --level 1 --section 5

# Check whether SSH root login is disabled
sudo bash ./cis_ol10_audit_remediate.sh --audit-only --id 5.1.20
```

## Apply a fix interactively

Review the audit first. Test remediation on a disposable VM or staging host before applying it to production. Changes to SSH, authentication, firewall rules, or services can interrupt access.

Run the command for your distribution with no options to audit the default Server profile across both CIS levels and prompt for supported fixes as findings come up.

```bash
# Oracle Linux 10
sudo bash ./cis_ol10_audit_remediate.sh

# Red Hat Enterprise Linux 9
sudo bash ./cis_rhel9_audit_remediate.sh

# Red Hat Enterprise Linux 10
sudo bash ./cis_rhel10_audit_remediate.sh
```

To review and optionally apply only the SSH root-login fix on RHEL 10, run the check by ID.

```bash
sudo bash ./cis_rhel10_audit_remediate.sh --id 5.1.20
```

Keep a separate administrative session open when changing SSH settings. After applying a fix, repeat the check with `--audit-only` to verify the result.

## Command-line options

| Option | Effect |
| --- | --- |
| `-l`, `--level <1\|2\|all>` | Filter by CIS level. Defaults to `all`. |
| `-s`, `--section <1..7>` | Run a single top-level section. |
| `-i`, `--id <check_id>` | Run one recommendation by its exact ID. |
| `--include-workstation` | Include Workstation-only recommendations alongside Server recommendations. |
| `--audit-only` | Skip remediation. |
| `--auto-yes` | Automatically approve fixes that require no input. Some controls can still prompt for input. |
| `--log <file>` | Write the log to the specified file. |
| `-v`, `--verbose` | Log remediation output, errors, and exit codes. |
| `-h`, `--help` | Show usage and exit. |

## Read the results

The scripts print individual results and a summary. Review failures, manual checks, and policy choices against your organization's baseline. Some recommendations require administrator judgment or site-specific configuration. Use the summary and log to assess findings since a successful script exit can still include failed checks.

The default log is a timestamped `cis_ol10_audit_*.log`, `cis_rhel9_audit_*.log`, or `cis_rhel10_audit_*.log` in `/var/log` when writable, or in the current directory otherwise.

## Report an issue

Include the distribution and version, the script and options used, the CIS recommendation ID, and the expected and observed results. Remove sensitive host details and credentials from any log excerpts before sharing them.

## License

This repository is licensed under the GNU General Public License v3.0 (GPL-3.0). See <https://www.gnu.org/licenses/gpl-3.0.html> for details.
