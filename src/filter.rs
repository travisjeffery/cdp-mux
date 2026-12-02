use regex::Regex;

/// Compiled `--include-url` and `--exclude-url` filters.
///
/// Semantics:
/// - If any `--include-url` regex is configured, a URL must match at least one.
/// - If any `--exclude-url` regex matches, the URL is excluded (exclude wins).
#[derive(Debug, Clone, Default)]
pub struct UrlFilter {
    include: Vec<Regex>,
    exclude: Vec<Regex>,
}

impl UrlFilter {
    pub fn new(include: &[String], exclude: &[String]) -> Result<Self, regex::Error> {
        let include = include
            .iter()
            .map(|p| Regex::new(p))
            .collect::<Result<Vec<_>, _>>()?;
        let exclude = exclude
            .iter()
            .map(|p| Regex::new(p))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { include, exclude })
    }

    pub fn is_active(&self) -> bool {
        !self.include.is_empty() || !self.exclude.is_empty()
    }

    pub fn is_allowed(&self, url: &str) -> bool {
        if !self.include.is_empty() && !self.include.iter().any(|re| re.is_match(url)) {
            return false;
        }
        if self.exclude.iter().any(|re| re.is_match(url)) {
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_filter_allows_all() {
        let f = UrlFilter::default();
        assert!(!f.is_active());
        assert!(f.is_allowed("https://example.com"));
        assert!(f.is_allowed("about:blank"));
    }

    #[test]
    fn exclude_blocks_matching_urls() {
        let f = UrlFilter::new(
            &[],
            &[r"mail\.google\.com".into(), r"^https://bank\.".into()],
        )
        .expect("valid regex");
        assert!(f.is_active());
        assert!(!f.is_allowed("https://mail.google.com/mail/u/0/"));
        assert!(!f.is_allowed("https://bank.example.com/login"));
        assert!(f.is_allowed("https://docs.rs/tokio"));
    }

    #[test]
    fn include_and_exclude_combine_with_exclude_precedence() {
        let f = UrlFilter::new(&[r"^https://.*\.example\.com".into()], &[r"/admin".into()])
            .expect("valid regex");
        assert!(f.is_allowed("https://app.example.com/dashboard"));
        assert!(!f.is_allowed("https://app.example.com/admin/users"));
        assert!(!f.is_allowed("https://other.org/"));
    }
}
