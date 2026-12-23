use std::{
    collections::{HashSet, VecDeque},
    io::{BufRead, Cursor},
    net::{Ipv4Addr, Ipv6Addr},
};

use landscape_common::domain::dns::rule::DomainMatchType;
use landscape_common::domain::geo::{
    GEO_SITE_EXCEPTION_ATTRIBUTE, GeoError, GeoServiceError, GeoSiteFileConfig,
};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AdguardRule {
    /// `Regex` stands for a hostname with `*` wildcards or a `/pattern/`.
    pub match_type: DomainMatchType,
    /// As written in the list; hostnames are in lowercase.
    pub value: String,
}

impl AdguardRule {
    fn domain_or_wildcard(value: &str) -> Self {
        let match_type =
            if value.contains('*') { DomainMatchType::Regex } else { DomainMatchType::Domain };
        Self { match_type, value: value.to_ascii_lowercase() }
    }

    /// What every matched name ends with.
    fn tail(&self) -> &str {
        match self.match_type {
            DomainMatchType::Regex if self.value.starts_with('/') => "",
            DomainMatchType::Regex => self.value.rsplit('*').next().unwrap_or_default(),
            _ => &self.value,
        }
    }

    fn into_site_config(self, attributes: HashSet<String>) -> GeoSiteFileConfig {
        let value = match self.match_type {
            DomainMatchType::Regex => match self.value.strip_prefix('/') {
                // Names are matched in lowercase.
                Some(pattern) => format!("(?i){}", pattern.trim_end_matches('/')),
                None => wildcard_to_regex(&self.value),
            },
            _ => self.value,
        };
        GeoSiteFileConfig { match_type: self.match_type, value, attributes }
    }
}

/// `*` stands for any characters, dots included. Like a plain `||` rule, the
/// pattern may start at any label.
fn wildcard_to_regex(pattern: &str) -> String {
    let (start, pattern) = match pattern.strip_prefix('*') {
        Some(rest) => ("", rest),
        None => ("(^|\\.)", pattern),
    };
    let body = pattern.replace('.', "\\.").replace('*', "[a-z0-9_.-]*");
    format!("{start}{body}$")
}

/// Rules that cancel blocking rules anywhere in the same list.
#[derive(Debug, Default)]
pub struct AdguardNegativeRules {
    /// `@@` rules.
    exceptions: Vec<AdguardRule>,
    /// Blocking rules turned off by `$badfilter`.
    disabled: HashSet<AdguardRule>,
    /// Whether the list holds anything but `@@` rules.
    has_other_rules: bool,
}

fn adguard_modifier_name(modifier: &str) -> Option<String> {
    let modifier = modifier.trim().trim_start_matches('$').trim_start_matches('~').trim();
    if modifier.is_empty() {
        return None;
    }

    let name_end = modifier.find('=').unwrap_or(modifier.len());
    let name = modifier[..name_end].trim();
    if name.is_empty() { None } else { Some(name.to_ascii_lowercase()) }
}

fn modifier_names(modifiers: &str) -> Option<Vec<String>> {
    let mut names = Vec::new();
    for modifier in modifiers.split(',') {
        names.push(adguard_modifier_name(modifier)?);
    }
    Some(names)
}

fn modifiers_contain_badfilter(modifiers: &str) -> bool {
    modifier_names(modifiers)
        .map(|names| names.iter().any(|name| name == "badfilter"))
        .unwrap_or(false)
}

/// Only modifiers that do not narrow the matched address set or change the action
/// can be preserved at DNS domain level.
fn modifiers_are_dns_safe(modifiers: &str) -> bool {
    let Some(names) = modifier_names(modifiers) else {
        return false;
    };

    names.iter().all(|name| matches!(name.as_str(), "important" | "reason" | "noop" | "badfilter"))
}

fn extract_adguard_modifiers(line: &str) -> Option<&str> {
    let (_, modifiers) = line.rsplit_once('$')?;
    Some(modifiers)
}

fn line_contains_badfilter(line: &str) -> bool {
    extract_adguard_modifiers(line).map(modifiers_contain_badfilter).unwrap_or(false)
}

fn is_blocking_hosts_ip(ip_part: &str) -> bool {
    matches!(ip_part, "0.0.0.0" | "127.0.0.1" | "::" | "::1")
}

/// Extract domains from a hosts-format line:
/// `0.0.0.0 domain`, `127.0.0.1 domain`, `:: domain`, `::1 domain`.
fn parse_hosts_line_domains(line: &str) -> Vec<&str> {
    let line = line.trim();
    let Some((ip_part, rest)) = line.split_once(|c: char| c.is_ascii_whitespace()) else {
        return Vec::new();
    };

    if !is_blocking_hosts_ip(ip_part) {
        return Vec::new();
    }

    let rest = rest.split_once('#').map(|(before, _)| before).unwrap_or(rest);
    rest.split(|c: char| c.is_ascii_whitespace())
        .filter(|domain| is_valid_dns_domain(domain))
        .collect()
}

/// Extract domain from `||domain^...` rules.
/// Returns (domain, optional_modifiers_string).
fn parse_adguard_domain_rule(line: &str) -> Option<(&str, Option<&str>)> {
    parse_domain_and_modifiers(line.strip_prefix("||")?)
}

fn parse_domain_and_modifiers(line: &str) -> Option<(&str, Option<&str>)> {
    let domain_end = line.find(['^', '$']).unwrap_or(line.len());
    let domain = &line[..domain_end];

    if !is_valid_dns_domain(domain) && !is_valid_wildcard(domain) {
        return None;
    }

    let modifiers = if domain_end < line.len() && line.as_bytes()[domain_end] == b'^' {
        let after_caret = &line[domain_end + 1..];
        // A hostname always ends at `^`, so an end anchor adds nothing.
        let after_caret = after_caret.strip_prefix('|').unwrap_or(after_caret);
        if after_caret.is_empty() { None } else { Some(after_caret.strip_prefix('$')?) }
    } else if domain_end < line.len() && line.as_bytes()[domain_end] == b'$' {
        Some(&line[domain_end + 1..])
    } else {
        None
    };

    if modifiers == Some("") {
        return None;
    }

    Some((domain, modifiers))
}

/// Extract domain from `|https://domain|` rules (exact/full match).
fn parse_adguard_full_rule(line: &str) -> Option<&str> {
    let line = line.strip_prefix('|')?;
    let line = line.strip_prefix("https://").or_else(|| line.strip_prefix("http://"))?;
    let domain = line.strip_suffix('|')?;

    if domain.contains('/') || domain.contains('?') || domain.contains('#') || domain.contains(':')
    {
        return None;
    }

    if is_valid_dns_domain(domain) {
        return Some(domain);
    }
    None
}

fn parse_bare_domain_rule(line: &str) -> Option<(&str, Option<&str>)> {
    let (domain, modifiers) = match line.split_once('$') {
        Some((domain, modifiers)) => {
            if modifiers.is_empty() {
                return None;
            }
            (domain, Some(modifiers))
        }
        None => (line, None),
    };

    // Without `||`, a pattern such as `*.zip` may be meant for a file name.
    let is_bare_wildcard = || {
        let tail = domain
            .trim_end_matches('*')
            .rsplit('*')
            .next()
            .unwrap_or_default()
            .trim_start_matches('.');
        is_valid_wildcard(domain) && tail.contains('.')
    };
    if is_bare_domain(domain) || is_bare_wildcard() { Some((domain, modifiers)) } else { None }
}

/// Parse a `/pattern/` rule. A pattern with a slash is meant for a URL.
fn parse_adguard_regex_rule(line: &str) -> Option<(AdguardRule, Option<&str>)> {
    let (pattern, rest) = line.strip_prefix('/')?.rsplit_once('/')?;
    if pattern.is_empty() || pattern.contains('/') {
        return None;
    }
    let modifiers = if rest.is_empty() { None } else { Some(rest.strip_prefix('$')?) };
    let rule = AdguardRule {
        match_type: DomainMatchType::Regex,
        value: format!("/{pattern}/"),
    };
    Some((rule, modifiers))
}

/// Parse a negative rule that covers whole hostnames. Rules narrowed by a path
/// or by a request-context modifier have no DNS equivalent and yield `None`.
fn parse_adguard_hostname_rule(line: &str) -> Option<AdguardRule> {
    if let Some((rule, modifiers)) = parse_adguard_regex_rule(line) {
        return modifiers.is_none_or(modifiers_are_dns_safe).then_some(rule);
    }
    let (anchored, line) = if let Some(rest) = line.strip_prefix("||") {
        (false, rest)
    } else if let Some(rest) = line.strip_prefix('|') {
        // A single `|` anchors the start of the hostname, excluding subdomains.
        (true, rest)
    } else {
        (false, line)
    };
    let (domain, modifiers) = parse_domain_and_modifiers(line)?;
    if !modifiers.is_none_or(modifiers_are_dns_safe) {
        return None;
    }
    if !anchored {
        return Some(AdguardRule::domain_or_wildcard(domain));
    }
    (!domain.contains('*')).then(|| AdguardRule {
        match_type: DomainMatchType::Full,
        value: domain.to_ascii_lowercase(),
    })
}

/// A hostname with at least one `*`, for example `*.example.com` or
/// `ads*.example.com`.
fn is_valid_wildcard(pattern: &str) -> bool {
    pattern.contains('*')
        && pattern.contains('.')
        && pattern.len() <= 253
        && pattern.bytes().any(|b| b.is_ascii_alphanumeric())
        && pattern
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'*' | b'.' | b'-' | b'_'))
        && pattern
            .split('.')
            .all(|label| !label.is_empty() && !label.starts_with('-') && !label.ends_with('-'))
}

fn is_valid_dns_domain(line: &str) -> bool {
    if !line.contains('.') {
        return false;
    }

    if line.len() > 253 {
        return false;
    }

    if line.parse::<Ipv4Addr>().is_ok() || line.parse::<Ipv6Addr>().is_ok() {
        return false;
    }

    line.split('.').all(|label| {
        if label.is_empty() || label.len() > 63 {
            return false;
        }

        !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    })
}

/// Check if a line is a bare domain (e.g. "example.com" with no prefix/suffix).
/// Used as a fallback after all other parsers have been tried.
fn is_bare_domain(line: &str) -> bool {
    if line.contains(|c: char| {
        c.is_ascii_whitespace() || matches!(c, '/' | '?' | '#' | ':' | '@' | '$' | '^' | '|' | '*')
    }) {
        return false;
    }

    is_valid_dns_domain(line)
}

fn domain_is_equal_or_subdomain(domain: &str, base: &str) -> bool {
    domain == base || domain.strip_suffix(base).map(|prefix| prefix.ends_with('.')).unwrap_or(false)
}

/// Whether every name matched by `inner` is also matched by `outer`.
fn adguard_rule_covers(outer: &AdguardRule, inner: &AdguardRule) -> bool {
    match (&outer.match_type, &inner.match_type) {
        (DomainMatchType::Domain, DomainMatchType::Regex) => {
            inner.tail().strip_suffix(&outer.value).is_some_and(|rest| rest.ends_with('.'))
        }
        (DomainMatchType::Domain, _) => domain_is_equal_or_subdomain(&inner.value, &outer.value),
        (DomainMatchType::Full, DomainMatchType::Full)
        | (DomainMatchType::Regex, DomainMatchType::Regex) => outer.value == inner.value,
        _ => false,
    }
}

/// Whether an exception may match part of what `rule` matches. With wildcards
/// this can be true for rules that share no name, which does no harm.
fn adguard_exception_applies(rule: &AdguardRule, exception: &AdguardRule) -> bool {
    if ![rule, exception].iter().any(|rule| rule.match_type == DomainMatchType::Regex) {
        return adguard_rule_covers(rule, exception);
    }
    rule.tail().ends_with(exception.tail()) || exception.tail().ends_with(rule.tail())
}

/// Parse AdGuard Home format rules into GeoSiteFileConfig domain list.
///
/// Conversion rules:
/// - `||domain^` -> Domain match (subdomain-aware)
/// - `||domain^$important` -> Domain match
/// - resource/request-context/rewrite modifiers -> skipped
/// - `0.0.0.0 domain` / `127.0.0.1 domain` / `:: domain` / `::1 domain` -> Full exact match
/// - Bare domain lines (e.g. "example.com") -> Domain match
/// - Hostnames with `*` (e.g. `||*.example.com^`) -> Regex match
/// - `@@...` -> removes the rules it fully covers; an exception for part of a
///   kept rule is emitted with [`GEO_SITE_EXCEPTION_ATTRIBUTE`]
/// - A list of nothing but `@@` rules -> the names they cover, for allow rules
/// - `/pattern/` without a slash inside -> Regex match
/// - `$badfilter` -> removes the rule it repeats
/// - Rules with paths -> skipped
/// - Cosmetic rules -> skipped
/// - Comments (`!`/`#`) and rules shorter than 4 chars -> skipped
pub fn parse_adguard_rules(contents: &[u8]) -> Vec<GeoSiteFileConfig> {
    parse_adguard_rules_with(contents, &|| false).unwrap_or_default()
}

pub fn parse_adguard_rules_with(
    contents: &[u8],
    should_stop: &dyn Fn() -> bool,
) -> Result<Vec<GeoSiteFileConfig>, GeoError> {
    let negative_rules = parse_adguard_negative_rules(Cursor::new(contents), should_stop)?;
    stream_adguard_rules(Cursor::new(contents), negative_rules, should_stop).collect()
}

/// First pass for AdGuard input: collect only rules that can cancel positive
/// candidates (`@@` exceptions and `$badfilter` rules). This pass keeps at
/// most the negative-rule set in memory, not the full candidate list.
pub fn parse_adguard_negative_rules<R, F>(
    mut reader: R,
    should_stop: F,
) -> Result<AdguardNegativeRules, GeoError>
where
    R: BufRead,
    F: Fn() -> bool,
{
    let mut line_bytes = Vec::new();
    let mut negative_rules = AdguardNegativeRules::default();
    let mut disabled_exceptions = HashSet::new();
    loop {
        if should_stop() {
            return Err(GeoError::Service(GeoServiceError::TaskCancelled));
        }
        line_bytes.clear();
        let read = reader.read_until(b'\n', &mut line_bytes).map_err(|error| {
            GeoError::Service(GeoServiceError::raw_dat_read_failed(format_args!(
                "adguard read failed: {error}"
            )))
        })?;
        if read == 0 {
            break;
        }
        trim_line_ending(&mut line_bytes);
        let line = String::from_utf8_lossy(&line_bytes);
        let Some(line) = preprocess_adguard_line(&line) else {
            continue;
        };
        let (exception, pattern) = match line.strip_prefix("@@") {
            Some(pattern) => (true, pattern),
            None => (false, line),
        };
        // `[Adblock Plus 2.0]` is a header.
        negative_rules.has_other_rules |= !exception && !line.starts_with('[');
        let badfilter = line_contains_badfilter(pattern);
        if !exception && !badfilter {
            continue;
        }
        let Some(rule) = parse_adguard_hostname_rule(pattern) else {
            continue;
        };
        match (exception, badfilter) {
            (true, true) => {
                disabled_exceptions.insert(rule);
            }
            (true, false) => negative_rules.exceptions.push(rule),
            (false, _) => {
                negative_rules.disabled.insert(rule);
            }
        }
    }
    negative_rules.exceptions.retain(|rule| !disabled_exceptions.contains(rule));
    Ok(negative_rules)
}

/// Second pass for AdGuard input. Positive rules are parsed and emitted one at
/// a time while applying the negative rules and deduplication, followed by the
/// exceptions for part of an emitted rule. Only the seen set and a single hosts
/// line's candidates are retained.
pub struct AdguardRuleStream<R, F> {
    reader: R,
    negative_rules: AdguardNegativeRules,
    /// Exceptions narrowing an emitted rule, yielded last.
    partial_exceptions: HashSet<AdguardRule>,
    seen: HashSet<AdguardRule>,
    pending: VecDeque<AdguardRule>,
    should_stop: F,
    line_bytes: Vec<u8>,
    finished: bool,
}

pub fn stream_adguard_rules<R, F>(
    reader: R,
    mut negative_rules: AdguardNegativeRules,
    should_stop: F,
) -> AdguardRuleStream<R, F>
where
    R: BufRead,
    F: Fn() -> bool,
{
    let pending = if negative_rules.has_other_rules {
        VecDeque::new()
    } else {
        std::mem::take(&mut negative_rules.exceptions).into()
    };
    AdguardRuleStream {
        reader,
        negative_rules,
        partial_exceptions: HashSet::new(),
        seen: HashSet::new(),
        pending,
        should_stop,
        line_bytes: Vec::new(),
        finished: false,
    }
}

impl<R, F> Iterator for AdguardRuleStream<R, F>
where
    R: BufRead,
    F: Fn() -> bool,
{
    type Item = Result<GeoSiteFileConfig, GeoError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if (self.should_stop)() {
                self.finished = true;
                return Some(Err(GeoError::Service(GeoServiceError::TaskCancelled)));
            }

            while let Some(candidate) = self.pending.pop_front() {
                let AdguardNegativeRules { exceptions, disabled, .. } = &self.negative_rules;
                if disabled.contains(&candidate)
                    || exceptions.iter().any(|rule| adguard_rule_covers(rule, &candidate))
                {
                    continue;
                }
                if !self.seen.insert(candidate.clone()) {
                    continue;
                }
                self.partial_exceptions.extend(
                    exceptions
                        .iter()
                        .filter(|rule| adguard_exception_applies(&candidate, rule))
                        .cloned(),
                );
                return Some(Ok(candidate.into_site_config(HashSet::new())));
            }

            if self.finished {
                // Walk the list, not the set: the content hash needs a stable order.
                let exceptions = &mut self.negative_rules.exceptions;
                while let Some(rule) = exceptions.pop() {
                    if self.partial_exceptions.remove(&rule) {
                        let attribute = GEO_SITE_EXCEPTION_ATTRIBUTE.to_string();
                        return Some(Ok(rule.into_site_config(HashSet::from([attribute]))));
                    }
                }
                return None;
            }

            self.line_bytes.clear();
            let read = match self.reader.read_until(b'\n', &mut self.line_bytes) {
                Ok(read) => read,
                Err(error) => {
                    self.finished = true;
                    return Some(Err(GeoError::Service(GeoServiceError::raw_dat_read_failed(
                        format_args!("adguard read failed: {error}"),
                    ))));
                }
            };
            if read == 0 {
                self.finished = true;
                continue;
            }
            trim_line_ending(&mut self.line_bytes);
            let line = String::from_utf8_lossy(&self.line_bytes);
            let Some(line) = preprocess_adguard_line(&line) else {
                continue;
            };
            let candidates = parse_adguard_candidate_line(line);
            self.pending.extend(candidates);
        }
    }
}

fn trim_line_ending(line: &mut Vec<u8>) {
    if line.last() == Some(&b'\n') {
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
    }
}

fn preprocess_adguard_line(line: &str) -> Option<&str> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('!') || line.starts_with('#') || line.len() < 4 {
        return None;
    }
    Some(line)
}

fn parse_adguard_candidate_line(line: &str) -> Vec<AdguardRule> {
    if line.starts_with("@@") || line_contains_badfilter(line) {
        return Vec::new();
    }
    if line.contains("##") || line.contains("#@#") || line.contains("#?#") {
        return Vec::new();
    }
    if let Some((rule, modifiers)) = parse_adguard_regex_rule(line) {
        let applies = modifiers.is_none_or(modifiers_are_dns_safe);
        return if applies { vec![rule] } else { Vec::new() };
    }

    let hosts_domains = parse_hosts_line_domains(line);
    if !hosts_domains.is_empty() {
        return hosts_domains
            .into_iter()
            .map(|domain| AdguardRule {
                match_type: DomainMatchType::Full,
                value: domain.to_ascii_lowercase(),
            })
            .collect();
    }

    if let Some((domain, modifiers)) = parse_adguard_domain_rule(line) {
        if let Some(mods) = modifiers
            && (modifiers_contain_badfilter(mods) || !modifiers_are_dns_safe(mods))
        {
            return Vec::new();
        }
        return vec![AdguardRule::domain_or_wildcard(domain)];
    }

    // Exact URL rules only match a specific URL, not every path on the host.
    // DNS domain rules cannot preserve that safely.
    if parse_adguard_full_rule(line).is_some() {
        return Vec::new();
    }

    if let Some((domain, modifiers)) = parse_bare_domain_rule(line) {
        if let Some(mods) = modifiers
            && (modifiers_contain_badfilter(mods) || !modifiers_are_dns_safe(mods))
        {
            return Vec::new();
        }
        return vec![AdguardRule::domain_or_wildcard(domain)];
    }

    Vec::new()
}

#[cfg(test)]
mod tests {
    use landscape_common::domain::dns::rule::DomainMatchType;
    use landscape_common::domain::geo::{GEO_SITE_EXCEPTION_ATTRIBUTE, GeoSiteFileConfig};

    use super::parse_adguard_rules;

    #[test]
    fn parse_adguard_basic_domain_rules() {
        let input = b"||ads.example.com^
||tracker.com^
||doubleclick.net^
";
        let result = parse_adguard_rules(input);
        assert_eq!(result.len(), 3);
        assert_eq!(result[0].match_type, DomainMatchType::Domain);
        assert_eq!(result[0].value, "ads.example.com");
        assert_eq!(result[1].match_type, DomainMatchType::Domain);
        assert_eq!(result[1].value, "tracker.com");
        assert_eq!(result[2].match_type, DomainMatchType::Domain);
        assert_eq!(result[2].value, "doubleclick.net");
    }

    #[test]
    fn parse_adguard_skips_comments_and_short_rules() {
        let input = b"! This is a comment
# Another comment
a
||valid.com^
";
        let result = parse_adguard_rules(input);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].value, "valid.com");
    }

    #[test]
    fn parse_adguard_skips_exception_rules() {
        let input = b"||ads.example.com^
@@||whitelist.com^
||tracker.com^
";
        let result = parse_adguard_rules(input);
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].value, "ads.example.com");
        assert_eq!(result[1].value, "tracker.com");
    }

    fn parse(input: &str) -> (Vec<String>, Vec<String>) {
        let (exceptions, blocks): (Vec<_>, Vec<_>) = parse_adguard_rules(input.as_bytes())
            .into_iter()
            .partition(|rule| rule.attributes.contains(GEO_SITE_EXCEPTION_ATTRIBUTE));
        let names = |rules: Vec<GeoSiteFileConfig>| {
            rules.into_iter().map(|rule| format!("{:?}:{}", rule.match_type, rule.value)).collect()
        };
        (names(blocks), names(exceptions))
    }

    #[test]
    fn exceptions_only_unblock_the_names_they_cover() {
        for (input, blocks, exceptions) in [
            // Part of a blocked domain.
            ("||ads.com^\n@@||good.ads.com^", vec!["Domain:ads.com"], vec!["Domain:good.ads.com"]),
            (
                "@@|ads.com^|\n||ads.com^\n0.0.0.0 ads.com",
                vec!["Domain:ads.com"],
                vec!["Full:ads.com"],
            ),
            // The whole rule, with or without an end anchor.
            ("||a.ads.com^\n0.0.0.0 b.ads.com\n@@||ads.com^|", vec![], vec![]),
            ("||ads.com^$important\n@@||ads.com^$important", vec![], vec![]),
            ("||ads.com^|\n@@other.com", vec!["Domain:ads.com"], vec![]),
            // Exceptions that depend on more than the name.
            (
                "||ads.com^\n@@||ads.com/player.js\n@@||ads.com^$domain=site.com\n@@||ads.com^$document",
                vec!["Domain:ads.com"],
                vec![],
            ),
        ] {
            let (actual_blocks, actual_exceptions) = parse(input);
            assert_eq!(actual_blocks, blocks, "{input}");
            assert_eq!(actual_exceptions, exceptions, "{input}");
        }
    }

    #[test]
    fn badfilter_only_disables_the_rule_it_repeats() {
        let (blocks, exceptions) = parse(
            "||ads.com^\n||x.ads.com^\n||x.ads.com^$badfilter\n\
             @@||good.ads.com^\n@@||y.ads.com^\n@@||good.ads.com^$badfilter\n\
             ||ads.com^$third-party,badfilter",
        );
        assert_eq!(blocks, ["Domain:ads.com"]);
        assert_eq!(exceptions, ["Domain:y.ads.com"]);
    }

    #[test]
    fn parse_adguard_skips_context_dependent_modifiers() {
        let input = b"||tracker.com^$third-party
||analytics.com^$domain=site.com
||ads.com^$3p
||evil.com^$denyallow=good.com
||beacon.com^$to=example.com
||not-third-party.com^$~third-party
||not-domain.com^$~domain=site.com
||image-only.com^$image
||method-only.com^$method=get
||header-only.com^$header=set-cookie
||app-only.com^$app=org.example.app
||rewrite.com^$dnsrewrite=NOERROR;A;192.0.2.1
||safe.com^$important
||ok.com^$document
bare-safe.com$important
bare-image.com$image
";
        let result = parse_adguard_rules(input);
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].value, "safe.com");
        assert_eq!(result[1].value, "bare-safe.com");
    }

    #[test]
    fn parse_adguard_hosts_format_to_full_match() {
        let input = b"0.0.0.0 blocked.com
127.0.0.1 malware.com
:: ipv6-tracker.com
::1 loopback-v6.com
0.0.0.0 first.com second.com # inline comment
1.2.3.4 not-a-block-entry.com
";
        let result = parse_adguard_rules(input);
        assert_eq!(result.len(), 6);
        for item in &result {
            assert_eq!(item.match_type, DomainMatchType::Full);
        }
        assert_eq!(result[0].value, "blocked.com");
        assert_eq!(result[1].value, "malware.com");
        assert_eq!(result[2].value, "ipv6-tracker.com");
        assert_eq!(result[3].value, "loopback-v6.com");
        assert_eq!(result[4].value, "first.com");
        assert_eq!(result[5].value, "second.com");
    }

    #[test]
    fn parse_adguard_skips_full_url_rule_to_avoid_path_broadening() {
        let input = b"|https://exact.example.com|
|http://another.example.com|
|https://example.com/path|
|https://example.com?query=1|
|https://example.com:8443|
";
        let result = parse_adguard_rules(input);
        assert!(result.is_empty());
    }

    #[test]
    fn parse_adguard_skips_rules_with_path() {
        let input = b"||example.com/ads/banner^
||example.com^
";
        let result = parse_adguard_rules(input);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].value, "example.com");
    }

    #[test]
    fn parse_adguard_skips_cosmetic_and_url_regex_rules() {
        let input = b"example.com##.ad-banner
example.com#@#.whitelisted
/example\\.com\\/ads\\/
||real-domain.com^
";
        let result = parse_adguard_rules(input);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].value, "real-domain.com");
    }

    #[test]
    fn parse_adguard_case_normalization() {
        let input = b"||Example.COM^
0.0.0.0 BLOCKED.COM
BARE.EXAMPLE.Com
";
        let result = parse_adguard_rules(input);
        assert_eq!(result.len(), 3);
        for item in &result {
            assert_eq!(item.value, item.value.to_lowercase());
        }
    }

    #[test]
    fn parse_adguard_deduplicates_same_match_type_and_domain() {
        let input = b"||example.com^
||Example.COM^
0.0.0.0 exact.example.com
|https://exact.example.com|
";
        let result = parse_adguard_rules(input);
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].match_type, DomainMatchType::Domain);
        assert_eq!(result[0].value, "example.com");
        assert_eq!(result[1].match_type, DomainMatchType::Full);
        assert_eq!(result[1].value, "exact.example.com");
    }

    #[test]
    fn parse_adguard_complex_real_world_ruleset() {
        let input = b"! Title: AdGuard DNS filter
! Homepage: https://github.com/AdguardTeam
# License: https://github.com/AdguardTeam/AdguardSDNSFilter/blob/master/LICENSE

||ad.doubleclick.net^
||pagead2.googlesyndication.com^$third-party
||adservice.google.com^
@@||googleadservices.com^$document
0.0.0.0 telemetry.example.org
||malware.example.com^$important
/example\\.com\\/popup/\\
example.com##.ad-container
||cdn.example.com/banners^
|https://tracking.pixel.io|
||safe-analytics.net^$domain=trusted.com
||simple-tracker.io^
! End of filter
";
        let result = parse_adguard_rules(input);
        let domains: Vec<&str> = result.iter().map(|d| d.value.as_str()).collect();

        // Should include:
        assert!(domains.contains(&"ad.doubleclick.net"));
        assert!(domains.contains(&"adservice.google.com"));
        assert!(domains.contains(&"malware.example.com"));
        assert!(domains.contains(&"simple-tracker.io"));

        // telemetry.example.org is hosts format → Full match
        let telemetry = result.iter().find(|d| d.value == "telemetry.example.org").unwrap();
        assert_eq!(telemetry.match_type, DomainMatchType::Full);

        // Should NOT include:
        assert!(!domains.contains(&"pagead2.googlesyndication.com")); // $third-party
        assert!(!domains.contains(&"googleadservices.com")); // @@ exception
        assert!(!domains.contains(&"cdn.example.com")); // has path
        assert!(!domains.contains(&"tracking.pixel.io")); // exact URL rule
        assert!(!domains.contains(&"safe-analytics.net")); // $domain=
    }

    #[test]
    fn parse_adguard_bare_domain_lines() {
        let input = b"example.com
ads.tracker.com
cdn.example.org
xn--fiqs8s.example
invalid
example.com/path
example.com$third-party
0.0.0.0
127.0.0.1
192.168.1.1
::1
fe80::1
user@domain.com
.example.com
";
        let result = parse_adguard_rules(input);
        let domains: Vec<&str> = result.iter().map(|d| d.value.as_str()).collect();

        // Should include bare domains
        assert!(domains.contains(&"example.com"));
        assert!(domains.contains(&"ads.tracker.com"));
        assert!(domains.contains(&"cdn.example.org"));
        assert!(domains.contains(&"xn--fiqs8s.example"));
        assert_eq!(result.len(), 4);

        // All should be Domain match type
        for item in &result {
            assert_eq!(item.match_type, DomainMatchType::Domain);
        }

        // Should NOT include:
        assert!(!domains.contains(&"invalid")); // no dot
        assert!(!domains.contains(&"example.com/path")); // has path
        assert!(!domains.contains(&"example.com$third-party")); // has modifier
        assert!(!domains.contains(&"0.0.0.0")); // bare IPv4
        assert!(!domains.contains(&"127.0.0.1")); // bare IPv4
        assert!(!domains.contains(&"192.168.1.1")); // bare IPv4
        assert!(!domains.contains(&"::1")); // bare IPv6
        assert!(!domains.contains(&"fe80::1")); // bare IPv6
        assert!(!domains.contains(&"user@domain.com")); // email
        assert!(!domains.contains(&".example.com")); // leading dot
    }

    #[test]
    fn parse_adguard_rejects_invalid_bare_domain_syntax() {
        let input = b"example.com^
|example.com
example..com
-example.com
example-.com
*.zip
*.zip*
example.com.
example.com|$important
valid-example.com
sub.valid-example.com
";
        let result = parse_adguard_rules(input);
        let domains: Vec<&str> = result.iter().map(|d| d.value.as_str()).collect();

        assert_eq!(domains, vec!["valid-example.com", "sub.valid-example.com"]);
        assert!(!domains.contains(&"example.com^"));
        assert!(!domains.contains(&"|example.com"));
        assert!(!domains.contains(&"example..com"));
        assert!(!domains.contains(&"-example.com"));
        assert!(!domains.contains(&"example-.com"));
        assert!(!domains.contains(&"example.com."));
        assert!(!domains.contains(&"example.com|$important"));
    }

    #[test]
    fn parse_adguard_rejects_invalid_domain_rule_syntax() {
        let input = b"||*.*^
||*-.example.com^
||*.example..com^
||example..com^
||-example.com^
||example-.com^
||example.com^foo
||example.com:443^
||valid.example.com^$important
";
        let result = parse_adguard_rules(input);
        let domains: Vec<&str> = result.iter().map(|d| d.value.as_str()).collect();

        assert_eq!(domains, vec!["valid.example.com"]);
    }

    #[test]
    fn parse_adguard_converts_wildcards_to_regex() {
        let input = b"||*.example.com^
||ADS*.shop.test^$important
||*serror*.wo.com.cn^
*.bare.test.org
||ad.*^
||*.off.test^
||*.off.test^$badfilter
||page.test^*/ads
||cdn*.test/ads
";
        let result = parse_adguard_rules(input);
        assert!(result.iter().all(|d| d.match_type == DomainMatchType::Regex));
        let values: Vec<&str> = result.iter().map(|d| d.value.as_str()).collect();
        assert_eq!(
            values,
            vec![
                r"\.example\.com$",
                r"(^|\.)ads[a-z0-9_.-]*\.shop\.test$",
                r"serror[a-z0-9_.-]*\.wo\.com\.cn$",
                r"\.bare\.test\.org$",
                r"(^|\.)ad\.[a-z0-9_.-]*$",
            ]
        );
    }

    #[test]
    fn parse_adguard_keeps_hostname_regexes() {
        let (blocks, exceptions) = parse(
            r"/^(.+)-p2p\.(video|live)-CDN\.com$/
/pcdn.*test\.com/$important
/tracker[0-9]\.com/$third-party
/off\.com/
/off\.com/$badfilter
/ads/banner/
//
||plain.test^
@@/^ok[0-9]\.plain\.test$/",
        );
        assert_eq!(
            blocks,
            [
                r"Regex:(?i)^(.+)-p2p\.(video|live)-CDN\.com$",
                r"Regex:(?i)pcdn.*test\.com",
                "Domain:plain.test"
            ]
        );
        assert_eq!(exceptions, [r"Regex:(?i)^ok[0-9]\.plain\.test$"]);
    }

    #[test]
    fn parse_adguard_keeps_trailing_wildcards_and_underscores() {
        let (blocks, _) = parse(
            "*-ad.sm.cn*\n||dl_dir.example.com^\n||_sips._tcp.example.com^\n\
             ||up_*.example.com^\n0.0.0.0 host_1.example.com",
        );
        assert_eq!(
            blocks,
            [
                r"Regex:-ad\.sm\.cn[a-z0-9_.-]*$",
                "Domain:dl_dir.example.com",
                "Domain:_sips._tcp.example.com",
                r"Regex:(^|\.)up_[a-z0-9_.-]*\.example\.com$",
                "Full:host_1.example.com"
            ]
        );
    }

    #[test]
    fn a_list_of_exceptions_only_yields_the_names_it_allows() {
        let allow_list = "[Adblock Plus 2.0]\n! Title: allow\n@@||a.com^\n@@||a.com^$important\n\
             @@|b.com^|\n@@||img*.c.com^\n@@||d.com/path\n@@||e.com^$domain=x.com\n\
             @@||f.com^\n@@||f.com^$badfilter";
        let names = ["Domain:a.com", "Full:b.com", r"Regex:(^|\.)img[a-z0-9_.-]*\.c\.com$"];
        assert_eq!(parse(allow_list), (names.map(String::from).to_vec(), vec![]));

        // A blocking list must never turn its exceptions into blocked names,
        // even when none of its own rules can be used.
        for other in ["||z.com/ads^", "z.com##.ad", "||z.com^$script", "||z.com^$badfilter"] {
            assert_eq!(parse(&format!("{allow_list}\n{other}")), (vec![], vec![]), "{other}");
        }
    }

    #[test]
    fn parse_adguard_wildcards_work_with_exceptions() {
        let input = b"||ads*.shop.test^
@@||ads-ok.shop.test^
||*.gone.test^
@@||gone.test^
||plain.test^
@@||img*.plain.test^
@@||unrelated.org^
";
        let result = parse_adguard_rules(input);
        let (exceptions, rules): (Vec<_>, Vec<_>) =
            result.iter().partition(|d| d.attributes.contains(GEO_SITE_EXCEPTION_ATTRIBUTE));
        let values = |rules: Vec<&GeoSiteFileConfig>| {
            rules.into_iter().map(|d| d.value.clone()).collect::<Vec<_>>()
        };
        assert_eq!(values(rules), [r"(^|\.)ads[a-z0-9_.-]*\.shop\.test$", "plain.test"]);
        assert_eq!(
            values(exceptions),
            [r"(^|\.)img[a-z0-9_.-]*\.plain\.test$", "ads-ok.shop.test"]
        );
    }

    #[test]
    fn parse_adguard_ignores_exceptions_for_paths_and_requests() {
        let input = b"||example.com^
@@||ads.example.com^
||safe.com^
0.0.0.0 exact.example.com
@@|https://exact.example.com/path
||parent.test^
@@||parent.test^$document
";
        let result = parse_adguard_rules(input);
        let domains: Vec<&str> = result.iter().map(|d| d.value.as_str()).collect();

        // The exception for `ads.example.com` comes last, marked as such.
        assert_eq!(
            domains,
            vec!["example.com", "safe.com", "exact.example.com", "parent.test", "ads.example.com"]
        );
        assert!(result[4].attributes.contains(GEO_SITE_EXCEPTION_ATTRIBUTE));
    }

    #[test]
    fn parse_adguard_badfilter_needs_the_same_modifiers() {
        let input = b"||bad.example.com^
||bad.example.com^$badfilter
||also-bad.example.com^
||also-bad.example.com^$image,badfilter
||ok.example.com^
";
        let result = parse_adguard_rules(input);
        let domains: Vec<&str> = result.iter().map(|d| d.value.as_str()).collect();

        assert_eq!(domains, vec!["also-bad.example.com", "ok.example.com"]);
    }

    #[test]
    fn parse_adguard_skips_unparseable_exception_rules() {
        let input = b"||example.com^
@@/example\\.com\\/ads/
||other.example.com^
";
        let result = parse_adguard_rules(input);
        let domains: Vec<&str> = result.iter().map(|d| d.value.as_str()).collect();

        // Unparseable exceptions (URL patterns, etc.) are skipped silently;
        // they no longer drop everything.
        assert_eq!(domains, vec!["example.com", "other.example.com"]);
    }

    #[test]
    fn parse_adguard_bare_domain_dedup_with_other_formats() {
        let input = b"||example.com^
0.0.0.0 example.com
example.com
|https://full.example.com|
full.example.com
";
        let result = parse_adguard_rules(input);

        // example.com appears as both Domain(||example.com^) and Full(0.0.0.0 example.com),
        // bare "example.com" de-duplicates with the Domain one.
        // Total: Domain("example.com"), Full("example.com"), Domain("full.example.com")
        assert_eq!(result.len(), 3);

        let domain_items: Vec<_> = result.iter().filter(|d| d.value == "example.com").collect();
        assert_eq!(domain_items.len(), 2);
        assert!(domain_items.iter().any(|d| d.match_type == DomainMatchType::Domain));
        assert!(domain_items.iter().any(|d| d.match_type == DomainMatchType::Full));

        let full_items: Vec<_> = result.iter().filter(|d| d.value == "full.example.com").collect();
        assert_eq!(full_items.len(), 1);
        assert!(full_items.iter().any(|d| d.match_type == DomainMatchType::Domain));
    }
    #[test]
    fn streaming_rules_match_buffered_parser_semantics() {
        let input = b"||ads.example.com^
0.0.0.0 blocked.example tracker.example # hosts
@@||allowed.example^
bare.example.com
bare.example.com
! comment
";
        let expected = parse_adguard_rules(input);
        let negatives =
            super::parse_adguard_negative_rules(std::io::Cursor::new(input), || false).unwrap();
        let actual: Vec<_> =
            super::stream_adguard_rules(std::io::Cursor::new(input), negatives, || false)
                .collect::<Result<_, _>>()
                .unwrap();
        let actual = actual
            .into_iter()
            .map(|rule| (rule.match_type, rule.value, rule.attributes))
            .collect::<Vec<_>>();
        let expected = expected
            .into_iter()
            .map(|rule| (rule.match_type, rule.value, rule.attributes))
            .collect::<Vec<_>>();
        assert_eq!(actual, expected);
    }
}
