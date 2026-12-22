//! Release-feed rules shared by the GUI update modal and `rbu update`.
//!
//! The payload comes from GitHub, so everything here is defensive: a release
//! only counts when it is a stable, newer version served from RBU's own release
//! page, and the notes are only ever displayed, never executed.

use std::fmt;

use serde::Deserialize;

use super::assets::ReleaseAsset;

/// Endpoint that returns the newest published release.
pub const RELEASE_API_URL: &str =
    "https://api.github.com/repos/5wi5wi/RBU-Rust-Bulk-Uninstaller/releases/latest";

/// Prefix every release page URL must carry.
pub const RELEASES_URL: &str = "https://github.com/5wi5wi/RBU-Rust-Bulk-Uninstaller/releases/";

/// A strictly numeric `major.minor.patch` version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    major: u64,
    minor: u64,
    patch: u64,
}

impl Version {
    pub fn parse(raw: &str) -> Option<Self> {
        let raw = raw
            .strip_prefix('v')
            .or_else(|| raw.strip_prefix('V'))
            .unwrap_or(raw);
        let mut parts = raw.split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next()?.parse().ok()?;
        let patch = parts.next()?.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
        })
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// A release that is newer than the running copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateInfo {
    pub latest: Version,
    pub html_url: String,
    /// Release body, shown verbatim by the caller.
    pub notes: String,
    pub assets: Vec<ReleaseAsset>,
}

impl UpdateInfo {
    /// Release notes trimmed to what a dialog or a terminal should show.
    pub fn summary(&self, limit: usize) -> String {
        let notes = self.notes.trim();
        if notes.chars().count() <= limit {
            return notes.to_owned();
        }
        let clipped: String = notes.chars().take(limit).collect();
        format!("{clipped}…")
    }
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    body: String,
    #[serde(default)]
    assets: Vec<ReleaseAsset>,
}

/// Accept only release pages on RBU's own repository.
pub fn valid_release_url(url: &str) -> bool {
    url.starts_with(RELEASES_URL)
        && !url
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
}

/// Why the release feed could not be read as a release at all.
///
/// These are failures, distinct from a feed that was read and holds no newer
/// version: a parse failure must never be reported as "up to date".
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReleaseFeedError {
    #[error("the release feed was not a valid release object: {0}")]
    Malformed(String),
    #[error("the latest release is a draft or a pre-release, not a stable release")]
    NotStable,
    #[error("the latest release is not published on RBU's own release page")]
    UntrustedSource,
    #[error("the latest release tag {0:?} is not a version this build understands")]
    BadTag(String),
}

/// Parse a GitHub "latest release" payload.
///
/// `Ok(None)` means the feed was read and the latest stable release is not
/// newer than `current`. Anything that prevents reading the feed — malformed
/// JSON, a missing or non-numeric tag, a foreign release page, a draft or
/// pre-release — is an error, so a broken feed is never mistaken for an
/// up-to-date installation.
pub fn parse_latest_release(
    json: &str,
    current: Version,
) -> Result<Option<UpdateInfo>, ReleaseFeedError> {
    let release: Release = serde_json::from_str(json)
        .map_err(|error| ReleaseFeedError::Malformed(error.to_string()))?;
    if release.draft || release.prerelease {
        return Err(ReleaseFeedError::NotStable);
    }
    if !valid_release_url(&release.html_url) {
        return Err(ReleaseFeedError::UntrustedSource);
    }
    let latest = Version::parse(&release.tag_name)
        .ok_or_else(|| ReleaseFeedError::BadTag(release.tag_name.clone()))?;
    Ok((latest > current).then_some(UpdateInfo {
        latest,
        html_url: release.html_url,
        notes: release.body,
        assets: release.assets,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(raw: &str) -> Version {
        Version::parse(raw).expect("valid version")
    }

    fn release_json(tag: &str, url: &str, draft: bool, prerelease: bool) -> String {
        serde_json::json!({
            "tag_name": tag,
            "html_url": url,
            "draft": draft,
            "prerelease": prerelease,
            "body": "Fixes and improvements",
            "assets": [
                {
                    "name": "rbu-0.4.0-x86_64-setup.exe",
                    "browser_download_url": "https://github.com/5wi5wi/RBU-Rust-Bulk-Uninstaller/releases/download/v0.4.0/rbu-0.4.0-x86_64-setup.exe"
                }
            ],
        })
        .to_string()
    }

    const RELEASE_URL: &str =
        "https://github.com/5wi5wi/RBU-Rust-Bulk-Uninstaller/releases/tag/v0.3.0";

    #[test]
    fn parses_versions_with_and_without_prefix() {
        assert_eq!(version("0.2.1"), version("v0.2.1"));
        assert_eq!(version("v0.2.1"), version("V0.2.1"));
    }

    #[test]
    fn compares_numeric_components() {
        assert!(version("0.2.0") < version("0.2.1"));
        assert!(version("0.2.9") < version("0.2.10"));
        assert!(version("0.10.0") > version("0.2.0"));
        assert_eq!(version("0.2.1"), version("0.2.1"));
    }

    #[test]
    fn formats_the_parsed_version() {
        assert_eq!(version("v1.2.3").to_string(), "1.2.3");
    }

    #[test]
    fn rejects_malformed_versions() {
        for raw in [
            "",
            "v",
            "0.2",
            "0.2.0.1",
            "0.2.0-beta",
            "0.2.x",
            "abc",
            " 0.2.0",
            "0.2.0 ",
            "0.2.99999999999999999999",
        ] {
            assert!(Version::parse(raw).is_none(), "accepted {raw:?}");
        }
    }

    #[test]
    fn accepts_newer_release() {
        let json = release_json("v0.3.0", RELEASE_URL, false, false);
        let info = parse_latest_release(&json, version("0.2.1"))
            .expect("release feed is valid")
            .expect("newer release");
        assert_eq!(info.latest, version("0.3.0"));
        assert_eq!(info.html_url, RELEASE_URL);
        assert_eq!(info.assets.len(), 1);
        assert_eq!(info.notes, "Fixes and improvements");
    }

    #[test]
    fn keeps_release_notes_within_the_summary_limit() {
        let info = UpdateInfo {
            latest: version("0.3.0"),
            html_url: RELEASE_URL.to_owned(),
            notes: "abcdef".to_owned(),
            assets: Vec::new(),
        };
        assert_eq!(info.summary(6), "abcdef");
        assert_eq!(info.summary(3), "abc…");
    }

    #[test]
    fn a_draft_or_prerelease_is_an_error_not_up_to_date() {
        let current = version("0.2.1");
        for json in [
            release_json("v0.3.0", RELEASE_URL, true, false),
            release_json("v0.3.0", RELEASE_URL, false, true),
        ] {
            assert_eq!(
                parse_latest_release(&json, current),
                Err(ReleaseFeedError::NotStable),
                "{json}"
            );
        }
    }

    #[test]
    fn an_equal_or_older_release_is_a_successful_no_update() {
        let current = version("0.2.1");
        for tag in ["v0.2.1", "v0.2.0", "v0.1.9"] {
            let json = release_json(tag, RELEASE_URL, false, false);
            assert_eq!(
                parse_latest_release(&json, current),
                Ok(None),
                "accepted {tag}"
            );
        }
    }

    #[test]
    fn a_foreign_or_unsafe_release_url_is_an_error() {
        let current = version("0.2.1");
        for url in [
            "https://example.com/releases/tag/v0.3.0",
            "https://github.com/5wi5wi/RBU-Rust-Bulk-Uninstaller/releases-evil/tag/v0.3.0",
            "https://github.com/5wi5wi/RBU-Rust-Bulk-Uninstaller/releases/tag/v0.3.0\n",
            "https://github.com/5wi5wi/RBU-Rust-Bulk-Uninstaller/releases/tag/v0.3.0 extra",
        ] {
            let json = release_json("v0.3.0", url, false, false);
            assert_eq!(
                parse_latest_release(&json, current),
                Err(ReleaseFeedError::UntrustedSource),
                "accepted {url:?}"
            );
        }
    }

    #[test]
    fn a_malformed_payload_or_tag_is_a_diagnostic_error() {
        let current = version("0.2.1");
        assert!(matches!(
            parse_latest_release("not json", current),
            Err(ReleaseFeedError::Malformed(_))
        ));
        // An empty object parses as JSON but is not a release: never "up to date".
        assert!(matches!(
            parse_latest_release("{}", current),
            Err(ReleaseFeedError::Malformed(_))
        ));
        let json = release_json("0.3", RELEASE_URL, false, false);
        assert_eq!(
            parse_latest_release(&json, current),
            Err(ReleaseFeedError::BadTag("0.3".into()))
        );
        for tag in ["v0.3.0-beta", "release-0.3.0"] {
            let json = release_json(tag, RELEASE_URL, false, false);
            assert_eq!(
                parse_latest_release(&json, current),
                Err(ReleaseFeedError::BadTag(tag.into()))
            );
        }
    }

    #[test]
    fn accepts_only_the_public_releases_url() {
        assert!(valid_release_url(RELEASE_URL));
        assert!(!valid_release_url(
            "https://github.com/5wi5wi/RBU-Rust-Bulk-Uninstaller"
        ));
    }
}
