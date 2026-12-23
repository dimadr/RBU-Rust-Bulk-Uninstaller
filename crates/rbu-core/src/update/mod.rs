//! Update planning that does not touch the network.
//!
//! Everything here is pure or plain filesystem work, so the asset rules, the
//! `SHA256SUMS.txt` grammar and the archive path checks can be tested without a
//! release being published.

mod archive;
mod assets;
mod checksums;
mod digest;
mod redirect;
mod release;
mod swap;

pub use archive::{extract_zip, is_safe_entry_path, staging_target, ExtractError, ExtractSummary};
pub use assets::{
    asset_name, detect_install_mode, detect_scope, is_trusted_download_url, select_assets, Arch,
    AssetKind, InstallMode, InstallScope, PlanError, ReleaseAsset, UpdatePlan, CHECKSUMS_ASSET,
};
pub use checksums::{expected_digest, parse_checksums};
pub use digest::{sha256_file, sha256_reader, Sha256Digest};
pub use redirect::{is_redirect_status, resolve_redirect, RedirectError, MAX_REDIRECT_HOPS};
pub use release::{
    parse_latest_release, valid_release_url, ReleaseFeedError, UpdateInfo, Version, RELEASES_URL,
    RELEASE_API_URL,
};
pub use swap::{
    apply_portable_swap, list_verified_entries, rollback_portable_swap, SwapEntry, SwapError,
    SwapReport,
};
