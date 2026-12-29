# Changelog

## [0.4.19] 2026-12-29

### Changed

- Okta rate-limit retries now wait until the reset time that Okta sends in `X-Rate-Limit-Reset` (at most 60s), plus jitter. Without that header, the backoff starts at 3-6s (was 1-2s) and each wait is at most 30s. This stops many parallel `okta-awscli` processes from using up their retries before the limit resets.
- The CLI no longer sleeps after the last rate-limited attempt before it exits.
- The auth lock timeout is now 900s (was 600s), so it stays longer than the push-approval deadline plus the longer retry waits.

## [0.4.18] 2026-12-08

### Fixed

- Stored AWS credentials that STS rejects for any reason (e.g. `InvalidClientTokenId`, `SignatureDoesNotMatch`) are now refreshed. Previously only `ExpiredToken` triggered a refresh; any other STS error was reported as "AWS credentials are valid. Nothing to do." and the broken credentials were kept.
- When the role saved in `~/.okta-aws` is no longer assigned to you, a warning is printed and you are asked to choose a role, even if only one other role is available. Previously the only remaining role was picked silently, writing another account's credentials under the requested profile name.
- When Okta returns no AWS roles (or none in the account given by `--account`), the CLI exits with an error instead of repeating the role prompt forever.

## [0.4.17] 2026-08-28

### Fixed

- MFA factor selection now persists the chosen Okta factor's `id` (new `factor-id` key in `~/.okta-aws`) instead of just its `provider`. Previously, two enrolled factors of the same provider (e.g. two "Okta Verify - Push" entries after enrolling a new device) were indistinguishable once saved, so the tool could silently keep using a de-enrolled device's push factor. A stored `factor-id` no longer enrolled now falls back to a fresh prompt instead of crashing.
- The interactive MFA prompt now shows each push factor's device name (e.g. `Okta Verify - Push (Pixel 11 Pro XL)`) when Okta provides one, and appends a short factor-id suffix to disambiguate any labels that would otherwise still collide.
- `verify_single_factor`'s push-verification polling now goes through the same rate-limited, timeout-bounded request helper as other Okta API calls, so a malformed or rate-limited poll response can no longer crash the CLI with a `KeyError`.
- Selecting the sole remaining MFA factor no longer bypasses preference resolution: a stale `factor-id`/legacy `factor` value, or a `--reset-factor` re-selection, is now corrected even when there's only one enrolled factor to pick from (previously silently ignored, since there's nothing to prompt for).
- `--reset` now bypasses the cached Okta session and cached AWS STS credentials the same way `--reset-factor` does, so it actually reaches the MFA prompt instead of re-asking for base URL/username/app while silently keeping the old factor.
- A non-JSON reply from Okta (an HTML error page from a load balancer, proxy, or captive portal) now exits with a readable message instead of crashing with a raw `JSONDecodeError` traceback.
- A working MFA factor from a provider other than Okta or Google (e.g. a custom software token) is no longer mislabeled "Unsupported" in the selection prompt.
- The push-approval poll loop now checks its deadline before starting a new request (not only after one returns) and bounds each request's timeout to the remaining budget, so a slow or rate-limited poll can't silently overrun the deadline; the cross-process auth lock's timeout is now comfortably larger than the poll deadline plus its worst-case retry overhead.
- The two `requests.get` calls outside the shared Okta request helper (session-desync check, SAML assertion fetch) now carry the same timeout as every other Okta network call.

### Added

- `--reset-factor` CLI flag: forces re-selection of the MFA factor without resetting other cached `~/.okta-aws` values (base URL, app, etc.) like `--reset` does. Useful right after enrolling a new MFA device. Bypasses both a still-valid cached `~/.okta-token` Okta session (and a concurrently-refreshed one) and a still-valid cached AWS STS credentials file, so the flag reliably reaches the MFA prompt instead of silently no-oping whenever either cache is warm.

### Notes

Existing `~/.okta-aws` files with only the legacy `factor` (provider) key keep working: on the next run, that value is silently migrated to `factor-id` if it still resolves to exactly one enrolled factor, otherwise the user is prompted once to disambiguate. Once a profile has a legacy `factor` value, it stays in sync with every future selection -- written atomically alongside `factor-id` in a single locked transaction so a concurrent process can't observe one updated without the other -- including under `--reset`/`--reset-factor`, where the sync must not be skipped just because those flags also suppress the legacy value for migration purposes -- so an older okta-awscli version, or a parallel install, reading the same config file sees a consistent choice. A profile that never had one is not retroactively given one.

## [0.4.16] 2026-05-22

### Added

- `AwsAuth` now honors the `AWS_SHARED_CREDENTIALS_FILE` environment variable when resolving the credentials write path, matching how boto3 and the AWS CLI locate the shared credentials file. Falls back to `~/.aws/credentials` when unset. `creds_dir` is derived from the resolved file's parent so directory creation works for any override path.

## [0.4.15] 2026-05-16

### Added

- `.pre-commit-config.yaml` with the org-standard hooks (universal pre-commit-hooks set, yamllint/yamlfmt, mdformat, isort, black, mypy, pylint) and a single consolidated `PR check` workflow that runs pre-commit then tox on every PR.
- Supporting configs: `.yamllint.yml`, `mypy.ini`, `pylintrc`.

### Changed

- Removed the unused `six` dependency from `requirements.txt`, `setup.py`, and `oktaawscli/aws_auth.py`.
- `setup.py` now imports `__version__` directly from `oktaawscli.version` instead of `exec`-ing the source file.
- Five legacy multi-line log strings in `aws_auth.py` and `okta_auth.py` are now single-line messages; the prior triple-quoted and backslash-continued forms were leaking embedded indentation into the user-visible output. Log content is otherwise unchanged.

## [0.4.14] 2026-05-13

### Changed

- Version bump only. Republish of 0.4.13 — the 0.4.13 deploy build failed with HTTP 409 from CodeArtifact because that version had already been published from an earlier in-PR build.

## [0.4.13] 2026-05-11

### Changed

- Cross-process file locking and atomic-rename writes for `~/.aws/credentials`, `~/.okta-aws`, and `~/.okta-alias-info`. Multiple `okta-awscli` processes can now run in parallel against the same dotfiles without clobbering each other.
- `OktaAuth.primary_auth` now acquires a 300-second lock around the Okta authentication flow. Parallel runs serialize through a single MFA prompt; the rest pick up the freshly-cached session and skip auth entirely.
- Okta API error responses (`errorCode` dicts) surface as a one-line exit message with the error code and id, instead of `TypeError: string indices must be integers, not 'str'`.
- Okta rate-limit responses (`errorCode: E0000047`) are retried with proportional-jitter exponential backoff (up to 5 attempts, ~62s worst case).
- `~/.okta-token` is written atomically; partial-file corruption from a process killed mid-write no longer breaks the cached-session reader path.
- `filelock.Timeout` from the locking helpers is caught at the CLI entry point and surfaces as a one-line error message instead of a stack trace.
- Latent `NoSectionError` in `copy_to_default` (raised against a credentials file with a populated source profile but no pre-existing `[default]` section) is fixed.

### Added

- `oktaawscli/_locking.py` exposing `locked(path, timeout=...)` and `atomic_write(path)` primitives, plus `LOCK_TIMEOUT_SECONDS` (60s default) and `INTERACTIVE_LOCK_TIMEOUT_SECONDS` (300s for auth flow) constants.
- `tox.ini` and a `tests/` unittest-based test suite covering the locking, atomic-write, merge-on-write, and rate-limit behaviors.
- `filelock` runtime dependency.

## [0.4.8] 2024-05-02

### Changed

- Log exception when encountering unknown ClientError error while listing AWS account aliases.

## [0.4.5] 2023-03-10

### Changed

- Added handling of Okta authentication status for `MFA_ENROLL` and `LOCKED_OUT`
- Added handling of unknown Okta authentication status
- Formatted code with Python black

## [0.4.0] 2019-05-02

### Changed

- Added region override parameter for write_sts_token method
- Export Profile usage message will not print if using account (-a) argument

## [0.3.6] 2018-12-07

### Changed

- Sorted role options by role name after sorting by account alias

## [0.3.5] 2018-09-28

### Changed

- Fixed exception that would break program when OKTA was configured with accounts that did not give OKTA permissions to login

## [0.3.4] 2018-09-18

### Changed:

- Fixed exception handling of missing credentials exception for Python 3

## [0.3.3] 2018-09-12

### Added:

- Add parameter `-a, --account` to okta-awscli

  - Filters and lists or chooses AWS roles for account
  - Creates/updates Okta profile and AWS profile named from account

- Add parameter `-w, --write-default` to okta-awscli

  - When authenticating with AWS role, the STS credentials will be written to both the AWS account and default profiles

### Changed:

- Fix input requirement of user credentials when Okta token is still valid

## [0.3.2] 2018-08-31

### Changed:

- Fix datetime parsing of expiration date for Okta token

## [0.3.1] 2018-08-23

### Changed:

- Better error handling for selection of roles

## [0.3.0] 2018-08-16

### Added:

- Select app specified by `app` field in config if `app` field exists

- Graciously reprompt for role index on bad selection

- Add export flag to print creds to console

- Add reset flag to reset fields in `~/.okta-aws` for current okta-profile

- Stores factor for default okta profiles

- Add usage message when storing credentials in `/.aws/credentials`

- Use system username if `username` not set in `~/.okta-aws` and no username given when prompted

- Display account aliases when prompting for role selection

  - create a `~/.okta-alias-info` file to store account aliases
  - fetch account aliases to display in list of roles
  - cache account aliases in `~/.okta-alias-info` along with time last updated
  - refresh account alias if last updated over a week ago

- Add config option `auto-write-profile` to `~/.okta-aws`

  - if "True" and no `--profile` specified, will write aws creds to profile named for the account alias for the chosen role
    - if account alias for the chosen role is unknown, will write to `default` aws profile
  - modifies existing functionality if `--profile` specified - will write to the specified profile unless `--export` flag set
  - if `--export` flag set, will not write aws creds, will only display to console
  - defaults to "False" to maintain existing functionality if option not set

- Add config option `store-role` to `~/.okta-aws`

  - if "False", will not store role upon selection for the chosen `okta-profile`
  - Will use `role` is already defined for the chosen `okta-profile`
  - defaults to "True" to maintain existing functionality if option not set

- Add config option `check-valid-creds` to `~/.okta-aws`

  - if "False", will skip making sure credentials are valid and automatically get new credentials
  - if "True", will refresh credentials only if `--profile` and `--force` are both specified
  - Defaults to True to maintain existing behavior

- Cache okta session id to avoid re-authenticating with Okta when switching token

  - stores session id and expiration timestamp in `~/.okta-token`
  - if session id is expired, will re-authenticate

- Add config option `session-duration` to `~/.okta-aws`

  - takes in session duration in seconds
  - to be valid, must be between 3600 and 43200 (1 hour to 12 hours)
  - if invalid or not specified, defaults to 3600 (1 hour)

- Add config option `region` to `~/.okta-aws`

  - specifies the region to access resources in
  - defaults to `us-east-1`

### Changed:

- Exports `aws_security_token` variable as well in order to supportM with `boto` library calls
- Update RESUME

## [0.2.3] 2018-07-21

### Added:

- Travis CI builds to run linting tests for branches and PRs.

### Fixed:

- Python3 Compatibility issues.

## [0.2.2] 2018-07-18

### Fixed:

- Python3 Compatibility. (#38)

## [0.2.1] 2018-02-14

### Fixed:

- Issue where secondary auth would fail when only a single factor is enrolled for the user. (#27)

## [0.2.0] 2018-02-11

### Added:

- Ability to store MFA factor choice in `~/.okta-aws`. (#3)
- Flag to output the version.
- Ability to store AWS Role choice in `~/.okta-aws`. (#4)
- Ability to pass in TOTP token as a command-line argument. (#13)
- Support for MFA push notifications. Thanks Justin! (#10)
- Support for caching credentials to use in other sessions. Thanks Justin! (#6, #7)

### Fixed:

- Issue #14. Fixed a bug where okta-awscli wasn't connecting to the STS API endpoint in us-gov-west-1 when trying to obtain credential for GovCloud.
- Improved sorting in the app list to be more consistent. Thanks Justin!
- Cleaned up README to improve clarity. Thanks Justin!

## [0.1.5] 2017-11-15

### Fixed:

- Issue #8. Another pass at trying to fix the MFA list. Factor chosen was being pulled from list which included unsupported factors.

## [0.1.4] 2017-08-27

### Added:

- This CHANGELOG!

### Fixed:

- Issue #1. Bug where MFA factor selected isn't always the one passed to Okta for verification.

## [0.1.3] 2017-08-17

### Added:

- Prompts for a username and password if omitted from `.okta-aws`

### Changed:

- Spelling fix
- Change `--okta_profile` flag to be `--okta-profile` instead.

## [0.1.2] 2017-07-25

### Added:

- Support for flag to force new credentials.

### Changed

- Handles no profile provided.
- Handles no awscli args provided (authenticate only).

## [0.1.1] 2017-07-25

- Initial release. Updated for PyPi.
