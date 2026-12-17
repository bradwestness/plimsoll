# plimsoll/smt/policy

Self-verified Z3 resolution precedence and bounded archive extraction admission rules.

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

### `decide_z3_action(has_env_override: bool, on_path: bool, in_managed_cache: bool, allow_download: bool, force_install: bool) -> Z3ResolutionAction`

Determines how Plimsoll resolves or provisions the `z3` executable (`PLIMSOLL_Z3` > `PATH` > managed cache > pinned download), with `--force` overriding cached/system locations when downloads are permitted.

- When `force_install and allow_download`, returns `result == Z3ResolutionAction::Download`
- When `force_install and not allow_download`, returns `result == Z3ResolutionAction::Unavailable`
- When `not force_install and has_env_override`, returns `result == Z3ResolutionAction::UseEnv`
- When `not force_install and not has_env_override and on_path`, returns `result == Z3ResolutionAction::UsePath`
- When `not force_install and not has_env_override and not on_path and in_managed_cache`, returns `result == Z3ResolutionAction::UseManagedCache`
- When `not force_install and not has_env_override and not on_path and not in_managed_cache and allow_download`, returns `result == Z3ResolutionAction::Download`
- When `not force_install and not has_env_override and not on_path and not in_managed_cache and not allow_download`, returns `result == Z3ResolutionAction::Unavailable`

| has_env_override | on_path | in_managed_cache | allow_download | force_install | returns |
| --- | --- | --- | --- | --- | --- |
| true | true | true | true | false | Z3ResolutionAction::UseEnv |
| false | true | true | true | false | Z3ResolutionAction::UsePath |
| false | false | true | true | false | Z3ResolutionAction::UseManagedCache |
| false | false | false | true | false | Z3ResolutionAction::Download |
| false | false | false | false | false | Z3ResolutionAction::Unavailable |
| true | true | true | true | true | Z3ResolutionAction::Download |
| false | true | true | false | true | Z3ResolutionAction::Unavailable |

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
