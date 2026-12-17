# plimsoll/smt/policy

Self-verified Z3 resolution precedence, download policy, HTTPS URL guard, safe archive path/DLL classifiers, and bounded archive extraction admission rules.

## Permissions
- Only: `pure`

## Constants
- `MAX_ARCHIVE_BYTES = 268435456`
- `MAX_TOTAL_EXTRACTED_BYTES = 268435456`
- `MAX_EXTRACTED_ENTRY_BYTES = 134217728`
- `MAX_EXTRACTED_ENTRIES = 16`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `decide_download_policy(allow_download: bool, force_install: bool) -> DownloadPolicy`

Classifies the effective download mode from CLI flags and `PLIMSOLL_NO_DOWNLOAD`, ensuring a forced install never falls back silently when downloads are disabled.

- When `force_install and allow_download`, returns `result == DownloadPolicy::Force`
- When `force_install and not allow_download`, returns `result == DownloadPolicy::ForceBlocked`
- When `not force_install and allow_download`, returns `result == DownloadPolicy::Auto`
- When `not force_install and not allow_download`, returns `result == DownloadPolicy::Offline`

| allow_download | force_install | returns |
| --- | --- | --- |
| false | false | DownloadPolicy::Offline |
| true | false | DownloadPolicy::Auto |
| true | true | DownloadPolicy::Force |
| false | true | DownloadPolicy::ForceBlocked |

### `decide_z3_action(has_env_override: bool, on_path: bool, in_managed_cache: bool, download_policy: DownloadPolicy) -> Z3ResolutionAction`

Determines how Plimsoll resolves or provisions the `z3` executable (`PLIMSOLL_Z3` > `PATH` > managed cache > pinned download), honoring `DownloadPolicy::Force` and failing closed on `DownloadPolicy::ForceBlocked`.

- When `download_policy == DownloadPolicy::Force`, returns `result == Z3ResolutionAction::Download`
- When `download_policy == DownloadPolicy::ForceBlocked`, returns `result == Z3ResolutionAction::Unavailable`
- When `(download_policy == DownloadPolicy::Auto or download_policy == DownloadPolicy::Offline) and has_env_override`, returns `result == Z3ResolutionAction::UseEnv`
- When `(download_policy == DownloadPolicy::Auto or download_policy == DownloadPolicy::Offline) and not has_env_override and on_path`, returns `result == Z3ResolutionAction::UsePath`
- When `(download_policy == DownloadPolicy::Auto or download_policy == DownloadPolicy::Offline) and not has_env_override and not on_path and in_managed_cache`, returns `result == Z3ResolutionAction::UseManagedCache`
- When `download_policy == DownloadPolicy::Auto and not has_env_override and not on_path and not in_managed_cache`, returns `result == Z3ResolutionAction::Download`
- When `download_policy == DownloadPolicy::Offline and not has_env_override and not on_path and not in_managed_cache`, returns `result == Z3ResolutionAction::Unavailable`

| has_env_override | on_path | in_managed_cache | download_policy | returns |
| --- | --- | --- | --- | --- |
| true | true | true | DownloadPolicy::Auto | Z3ResolutionAction::UseEnv |
| false | true | true | DownloadPolicy::Auto | Z3ResolutionAction::UsePath |
| false | false | true | DownloadPolicy::Auto | Z3ResolutionAction::UseManagedCache |
| false | false | false | DownloadPolicy::Auto | Z3ResolutionAction::Download |
| false | false | false | DownloadPolicy::Offline | Z3ResolutionAction::Unavailable |
| true | true | true | DownloadPolicy::Force | Z3ResolutionAction::Download |
| false | true | true | DownloadPolicy::ForceBlocked | Z3ResolutionAction::Unavailable |

### `can_accept_archive_bytes(archive_bytes: u64, max_bytes: u64) -> bool`

Returns `true` if and only if an archive size fits within the configured byte budget.

- When `archive_bytes <= max_bytes`, returns `result == true`
- When `archive_bytes > max_bytes`, returns `result == false`

| archive_bytes | max_bytes | returns |
| --- | --- | --- |
| 0 | MAX_ARCHIVE_BYTES | true |
| MAX_ARCHIVE_BYTES | MAX_ARCHIVE_BYTES | true |
| 268435457 | MAX_ARCHIVE_BYTES | false |

### `can_extract_next_entry(extracted_entries: u32, max_entries: u32, total_bytes: u64, entry_bytes: u64, max_entry_bytes: u64, max_total_bytes: u64) -> bool`

Returns `true` if and only if extracting one more archive entry stays within entry count, per-entry size, and cumulative extracted byte limits without integer overflow.

- Given `total_bytes <= max_total_bytes`
- When `extracted_entries >= max_entries`, returns `result == false`
- When `entry_bytes > max_entry_bytes`, returns `result == false`
- When `entry_bytes > max_total_bytes - total_bytes`, returns `result == false`
- When `extracted_entries < max_entries and entry_bytes <= max_entry_bytes and entry_bytes <= max_total_bytes - total_bytes`, returns `result == true`

| extracted_entries | max_entries | total_bytes | entry_bytes | max_entry_bytes | max_total_bytes | returns |
| --- | --- | --- | --- | --- | --- | --- |
| 0 | 16 | 0 | 1024 | 134217728 | 268435456 | true |
| 16 | 16 | 0 | 1024 | 134217728 | 268435456 | false |
| 0 | 16 | 0 | 134217729 | 134217728 | 268435456 | false |
| 1 | 16 | 200000000 | 68435457 | 134217728 | 268435456 | false |
| 1 | 16 | 200000000 | 68435456 | 134217728 | 268435456 | true |

### `is_https_url(url: &str) -> bool`

Returns `true` if and only if `url` uses the `https://` scheme.

- When `starts_with(url, "https://")`, returns `result == true`
- When `not starts_with(url, "https://")`, returns `result == false`

| url | returns |
| --- | --- |
| "https://github.com/Z3Prover/z3/releases/download/z3-5.4.1/z3.zip" | true |
| "http://github.com/Z3Prover/z3/releases/download/z3-5.4.1/z3.zip" | false |
| "" | false |

### `is_safe_archive_path(normalized: &str) -> bool`

Returns `true` if and only if a slash-normalized ZIP entry path is non-empty, relative, non-directory, and free of traversal (`..`), drive prefixes (`:`), backslashes, and NUL bytes.

- When `is_empty(normalized)`, returns `result == false`
- When `starts_with(normalized, "/")`, returns `result == false`
- When `ends_with(normalized, "/")`, returns `result == false`
- When `contains(normalized, "..")`, returns `result == false`
- When `contains(normalized, ":")`, returns `result == false`
- When `contains(normalized, "\\")`, returns `result == false`
- When `contains(normalized, "\0")`, returns `result == false`
- When `not is_empty(normalized) and not starts_with(normalized, "/") and not ends_with(normalized, "/") and not contains(normalized, "..") and not contains(normalized, ":") and not contains(normalized, "\\") and not contains(normalized, "\0")`, returns `result == true`

| normalized | returns |
| --- | --- |
| "z3-5.4.1-x64-glibc-2.39/bin/z3" | true |
| "" | false |
| "/bin/z3" | false |
| "bin/z3/" | false |
| "../bin/z3" | false |
| "C:bin/z3" | false |
| "bin\\z3" | false |

### `is_windows_runtime_dll_lower(lower_name: &str) -> bool`

Returns `true` if and only if a pre-lowercased filename is an allowlisted Windows VC++ runtime DLL (`msvcp*.dll`, `vcruntime*.dll`, or `vcomp*.dll`).

- When `not ends_with(lower_name, ".dll")`, returns `result == false`
- When `ends_with(lower_name, ".dll") and (starts_with(lower_name, "msvcp") or starts_with(lower_name, "vcruntime") or starts_with(lower_name, "vcomp"))`, returns `result == true`
- When `not starts_with(lower_name, "msvcp") and not starts_with(lower_name, "vcruntime") and not starts_with(lower_name, "vcomp")`, returns `result == false`

| lower_name | returns |
| --- | --- |
| "vcruntime140.dll" | true |
| "msvcp140.dll" | true |
| "vcomp140.dll" | true |
| "untrusted.dll" | false |
| "vcruntime140.exe" | false |
