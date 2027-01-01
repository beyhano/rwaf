// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
//! Pure-Rust bot classification, custom override matching, and bounded live
//! telemetry for incoming HTTP `User-Agent` headers.
use crate::logs::LogAction;
use crate::state::{BotAction, BotCategory, BotSettings};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use arc_swap::ArcSwap;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const MAX_TRACKED_BOTS: usize = 256;

/// Built-in bot signatures: `(pattern, display_name, category)`.
/// Matched case-insensitively using `LeftmostLongest` semantics so more
/// specific signatures (e.g. `applebot-extended`, `google-extended`) win over
/// shorter prefixes (`applebot`).
pub const BUILTIN_BOTS: &[(&str, &str, BotCategory)] = &[
    // AI crawlers & LLM fetchers
    ("gptbot", "GPTBot", BotCategory::AiCrawler),
    ("oai-searchbot", "OAI-SearchBot", BotCategory::AiCrawler),
    ("chatgpt-user", "ChatGPT-User", BotCategory::AiCrawler),
    ("claudebot", "ClaudeBot", BotCategory::AiCrawler),
    ("claude-web", "Claude-Web", BotCategory::AiCrawler),
    ("anthropic-ai", "Anthropic-AI", BotCategory::AiCrawler),
    ("perplexitybot", "PerplexityBot", BotCategory::AiCrawler),
    ("perplexity-user", "Perplexity-User", BotCategory::AiCrawler),
    ("google-extended", "Google-Extended", BotCategory::AiCrawler),
    ("bytespider", "Bytespider", BotCategory::AiCrawler),
    ("ccbot", "CCBot", BotCategory::AiCrawler),
    (
        "meta-externalagent",
        "Meta-ExternalAgent",
        BotCategory::AiCrawler,
    ),
    (
        "meta-externalfetcher",
        "Meta-ExternalFetcher",
        BotCategory::AiCrawler,
    ),
    ("facebookbot", "FacebookBot", BotCategory::AiCrawler),
    ("amazonbot", "Amazonbot", BotCategory::AiCrawler),
    (
        "applebot-extended",
        "Applebot-Extended",
        BotCategory::AiCrawler,
    ),
    ("cohere-ai", "Cohere-AI", BotCategory::AiCrawler),
    ("diffbot", "Diffbot", BotCategory::AiCrawler),
    ("youbot", "YouBot", BotCategory::AiCrawler),
    ("mistralai-user", "MistralAI-User", BotCategory::AiCrawler),
    ("deepseekbot", "DeepSeekBot", BotCategory::AiCrawler),
    ("duckassistbot", "DuckAssistBot", BotCategory::AiCrawler),
    ("timpibot", "TimpiBot", BotCategory::AiCrawler),
    ("imagesiftbot", "ImagesiftBot", BotCategory::AiCrawler),
    ("omgilibot", "Omgilibot", BotCategory::AiCrawler),
    ("webz.io", "Webz.io", BotCategory::AiCrawler),
    // Search engines
    ("googlebot", "Googlebot", BotCategory::SearchEngine),
    ("bingbot", "Bingbot", BotCategory::SearchEngine),
    ("yandexbot", "YandexBot", BotCategory::SearchEngine),
    ("duckduckbot", "DuckDuckBot", BotCategory::SearchEngine),
    ("baiduspider", "Baiduspider", BotCategory::SearchEngine),
    ("applebot", "Applebot", BotCategory::SearchEngine),
    ("yahoo! slurp", "Yahoo Slurp", BotCategory::SearchEngine),
    ("sogou", "Sogou", BotCategory::SearchEngine),
    ("yeti/", "Naver Yeti", BotCategory::SearchEngine),
    ("seznambot", "SeznamBot", BotCategory::SearchEngine),
    ("qwantify", "Qwantify", BotCategory::SearchEngine),
    ("mojeekbot", "MojeekBot", BotCategory::SearchEngine),
    ("petalbot", "PetalBot", BotCategory::SearchEngine),
    // Social & link previews
    ("twitterbot", "Twitterbot", BotCategory::SocialPreview),
    (
        "facebookexternalhit",
        "Facebook Preview",
        BotCategory::SocialPreview,
    ),
    ("linkedinbot", "LinkedInBot", BotCategory::SocialPreview),
    ("slackbot", "Slackbot", BotCategory::SocialPreview),
    ("discordbot", "Discordbot", BotCategory::SocialPreview),
    ("telegrambot", "TelegramBot", BotCategory::SocialPreview),
    ("whatsapp", "WhatsApp", BotCategory::SocialPreview),
    ("pinterestbot", "Pinterestbot", BotCategory::SocialPreview),
    (
        "skypeuripreview",
        "Skype Preview",
        BotCategory::SocialPreview,
    ),
    ("vkshare", "VK Share", BotCategory::SocialPreview),
    ("mastodon", "Mastodon", BotCategory::SocialPreview),
    ("bluesky", "Bluesky", BotCategory::SocialPreview),
    // SEO & marketing crawlers
    ("ahrefsbot", "AhrefsBot", BotCategory::SeoCrawler),
    ("semrushbot", "SemrushBot", BotCategory::SeoCrawler),
    ("mj12bot", "MJ12bot", BotCategory::SeoCrawler),
    ("dotbot", "DotBot", BotCategory::SeoCrawler),
    ("dataforseobot", "DataForSeoBot", BotCategory::SeoCrawler),
    ("blexbot", "BLEXBot", BotCategory::SeoCrawler),
    ("screaming frog", "Screaming Frog", BotCategory::SeoCrawler),
    ("rogerbot", "Rogerbot", BotCategory::SeoCrawler),
    ("barkrowler", "Barkrowler", BotCategory::SeoCrawler),
    ("megaindex", "MegaIndex", BotCategory::SeoCrawler),
    ("serpstatbot", "Serpstatbot", BotCategory::SeoCrawler),
    ("siteauditbot", "SiteAuditBot", BotCategory::SeoCrawler),
    // Uptime & monitoring
    ("uptimerobot", "UptimeRobot", BotCategory::Monitoring),
    ("pingdom", "Pingdom", BotCategory::Monitoring),
    ("datadog", "Datadog", BotCategory::Monitoring),
    ("better stack", "Better Stack", BotCategory::Monitoring),
    ("betterstack", "Better Stack", BotCategory::Monitoring),
    ("statuscake", "StatusCake", BotCategory::Monitoring),
    ("site24x7", "Site24x7", BotCategory::Monitoring),
    ("prometheus/", "Prometheus", BotCategory::Monitoring),
    ("zabbix", "Zabbix", BotCategory::Monitoring),
    ("newrelicpinger", "NewRelic", BotCategory::Monitoring),
    ("checkly", "Checkly", BotCategory::Monitoring),
    ("freshping", "Freshping", BotCategory::Monitoring),
    ("uptime-kuma", "Uptime Kuma", BotCategory::Monitoring),
    (
        "blackbox exporter",
        "Blackbox Exporter",
        BotCategory::Monitoring,
    ),
    ("hetrixtools", "HetrixTools", BotCategory::Monitoring),
    ("kube-probe", "kube-probe", BotCategory::Monitoring),
    // Security scanners
    ("sqlmap", "sqlmap", BotCategory::SecurityScanner),
    ("nikto", "Nikto", BotCategory::SecurityScanner),
    ("nuclei", "Nuclei", BotCategory::SecurityScanner),
    ("nmap", "Nmap", BotCategory::SecurityScanner),
    ("masscan", "Masscan", BotCategory::SecurityScanner),
    ("wpscan", "WPScan", BotCategory::SecurityScanner),
    ("gobuster", "Gobuster", BotCategory::SecurityScanner),
    ("dirbuster", "DirBuster", BotCategory::SecurityScanner),
    ("feroxbuster", "Feroxbuster", BotCategory::SecurityScanner),
    ("ffuf", "ffuf", BotCategory::SecurityScanner),
    ("acunetix", "Acunetix", BotCategory::SecurityScanner),
    ("nessus", "Nessus", BotCategory::SecurityScanner),
    ("zgrab", "ZGrab", BotCategory::SecurityScanner),
    ("censysinspect", "Censys", BotCategory::SecurityScanner),
    ("shodan", "Shodan", BotCategory::SecurityScanner),
    ("qualys", "Qualys", BotCategory::SecurityScanner),
    ("owasp zap", "OWASP ZAP", BotCategory::SecurityScanner),
    // Automation & HTTP clients
    ("headlesschrome", "HeadlessChrome", BotCategory::Automation),
    ("playwright", "Playwright", BotCategory::Automation),
    ("puppeteer", "Puppeteer", BotCategory::Automation),
    ("selenium", "Selenium", BotCategory::Automation),
    ("phantomjs", "PhantomJS", BotCategory::Automation),
    ("scrapy", "Scrapy", BotCategory::Automation),
    ("curl/", "curl", BotCategory::Automation),
    ("wget/", "Wget", BotCategory::Automation),
    (
        "python-requests",
        "python-requests",
        BotCategory::Automation,
    ),
    ("python-urllib", "python-urllib", BotCategory::Automation),
    ("aiohttp", "aiohttp", BotCategory::Automation),
    ("httpx", "httpx", BotCategory::Automation),
    ("go-http-client", "Go-http-client", BotCategory::Automation),
    ("axios/", "axios", BotCategory::Automation),
    ("node-fetch", "node-fetch", BotCategory::Automation),
    ("undici", "undici", BotCategory::Automation),
    (
        "apache-httpclient",
        "Apache-HttpClient",
        BotCategory::Automation,
    ),
    ("java/", "Java HTTP", BotCategory::Automation),
    ("libwww-perl", "libwww-perl", BotCategory::Automation),
    ("postmanruntime", "Postman", BotCategory::Automation),
    ("insomnia/", "Insomnia", BotCategory::Automation),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BotVerdict {
    pub name: String,
    pub category: BotCategory,
    pub action: BotAction,
    pub matched_rule_id: Option<String>,
    pub is_custom: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BotCategoryStat {
    pub category: String,
    pub total: u64,
    pub allowed: u64,
    pub monitored: u64,
    pub challenged: u64,
    pub honeypot: u64,
    pub blocked: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BotEntryStat {
    pub name: String,
    pub category: String,
    pub total: u64,
    pub allowed: u64,
    pub monitored: u64,
    pub challenged: u64,
    pub honeypot: u64,
    pub blocked: u64,
    pub last_seen_unix: i64,
    pub last_ip: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BotStatsSnapshot {
    pub total_requests: u64,
    pub bot_requests: u64,
    pub human_requests: u64,
    pub by_category: Vec<BotCategoryStat>,
    pub bots: Vec<BotEntryStat>,
}

struct CompiledCustomRule {
    id: String,
    name: String,
    pattern_lower: String,
    category: BotCategory,
    action: BotAction,
}

struct CompiledBotMatcher {
    enabled: bool,
    settings: BotSettings,
    custom_rules: Vec<CompiledCustomRule>,
    builtin_ac: Option<AhoCorasick>,
}

impl CompiledBotMatcher {
    fn from_settings(settings: &BotSettings) -> Self {
        let patterns: Vec<&str> = BUILTIN_BOTS.iter().map(|(pat, _, _)| *pat).collect();
        let builtin_ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::LeftmostLongest)
            .build(patterns)
            .ok();
        let custom_rules = settings
            .custom_rules
            .iter()
            .filter(|rule| rule.enabled)
            .map(|rule| CompiledCustomRule {
                id: rule.id.trim().to_string(),
                name: rule.name.trim().to_string(),
                pattern_lower: rule.pattern.trim().to_ascii_lowercase(),
                category: rule.category,
                action: rule.action,
            })
            .collect();
        Self {
            enabled: settings.enabled,
            settings: settings.clone(),
            custom_rules,
            builtin_ac,
        }
    }

    fn classify(&self, user_agent: Option<&str>) -> Option<BotVerdict> {
        let trimmed = user_agent.map(str::trim).unwrap_or("");
        if trimmed.is_empty() {
            return Some(BotVerdict {
                name: "Empty User-Agent".to_string(),
                category: BotCategory::EmptyUa,
                action: self.settings.action_for(BotCategory::EmptyUa),
                matched_rule_id: None,
                is_custom: false,
            });
        }

        let ua_lower = trimmed.to_ascii_lowercase();
        for rule in &self.custom_rules {
            if !rule.pattern_lower.is_empty() && ua_lower.contains(&rule.pattern_lower) {
                return Some(BotVerdict {
                    name: rule.name.clone(),
                    category: rule.category,
                    action: rule.action,
                    matched_rule_id: Some(rule.id.clone()),
                    is_custom: true,
                });
            }
        }

        let ac = self.builtin_ac.as_ref()?;
        let matched = ac.find(trimmed)?;
        let idx = matched.pattern().as_usize();
        let (_, display_name, category) = *BUILTIN_BOTS.get(idx)?;
        Some(BotVerdict {
            name: display_name.to_string(),
            category,
            action: self.settings.action_for(category),
            matched_rule_id: None,
            is_custom: false,
        })
    }
}

#[derive(Default)]
struct ActionCounters {
    total: u64,
    allowed: u64,
    monitored: u64,
    challenged: u64,
    honeypot: u64,
    blocked: u64,
}

impl ActionCounters {
    fn record(&mut self, action: LogAction) {
        self.total = self.total.saturating_add(1);
        match action {
            LogAction::Allow => self.allowed = self.allowed.saturating_add(1),
            LogAction::Monitor => self.monitored = self.monitored.saturating_add(1),
            LogAction::Challenge => self.challenged = self.challenged.saturating_add(1),
            LogAction::Honeypot => self.honeypot = self.honeypot.saturating_add(1),
            LogAction::Block => self.blocked = self.blocked.saturating_add(1),
        }
    }
}

struct BotEntryCounter {
    name: String,
    category: BotCategory,
    counts: ActionCounters,
    last_seen_unix: i64,
    last_ip: String,
}

#[derive(Default)]
struct BotTelemetry {
    total_requests: u64,
    bot_requests: u64,
    human_requests: u64,
    by_category: HashMap<BotCategory, ActionCounters>,
    by_bot: HashMap<String, BotEntryCounter>,
}

impl BotTelemetry {
    fn observe(
        &mut self,
        category: Option<BotCategory>,
        bot_name: Option<&str>,
        action: LogAction,
        client_ip: &str,
        now_unix: i64,
    ) {
        self.total_requests = self.total_requests.saturating_add(1);
        let Some(cat) = category else {
            self.human_requests = self.human_requests.saturating_add(1);
            return;
        };
        self.bot_requests = self.bot_requests.saturating_add(1);
        self.by_category.entry(cat).or_default().record(action);

        let name = bot_name
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| cat.as_str());
        if !self.by_bot.contains_key(name) && self.by_bot.len() >= MAX_TRACKED_BOTS {
            let victim = self
                .by_bot
                .iter()
                .min_by_key(|(_, entry)| (entry.counts.total, entry.last_seen_unix))
                .map(|(k, _)| k.clone());
            if let Some(old_key) = victim {
                self.by_bot.remove(&old_key);
            }
        }
        let entry = self
            .by_bot
            .entry(name.to_string())
            .or_insert_with(|| BotEntryCounter {
                name: name.to_string(),
                category: cat,
                counts: ActionCounters::default(),
                last_seen_unix: now_unix,
                last_ip: client_ip.to_string(),
            });
        entry.category = cat;
        entry.counts.record(action);
        if now_unix >= entry.last_seen_unix {
            entry.last_seen_unix = now_unix;
            entry.last_ip = client_ip.to_string();
        }
    }

    fn snapshot(&self) -> BotStatsSnapshot {
        let by_category = BotCategory::ALL
            .into_iter()
            .map(|cat| {
                let counts = self.by_category.get(&cat);
                BotCategoryStat {
                    category: cat.as_str().to_string(),
                    total: counts.map_or(0, |c| c.total),
                    allowed: counts.map_or(0, |c| c.allowed),
                    monitored: counts.map_or(0, |c| c.monitored),
                    challenged: counts.map_or(0, |c| c.challenged),
                    honeypot: counts.map_or(0, |c| c.honeypot),
                    blocked: counts.map_or(0, |c| c.blocked),
                }
            })
            .collect();

        let mut bots: Vec<BotEntryStat> = self
            .by_bot
            .values()
            .map(|entry| BotEntryStat {
                name: entry.name.clone(),
                category: entry.category.as_str().to_string(),
                total: entry.counts.total,
                allowed: entry.counts.allowed,
                monitored: entry.counts.monitored,
                challenged: entry.counts.challenged,
                honeypot: entry.counts.honeypot,
                blocked: entry.counts.blocked,
                last_seen_unix: entry.last_seen_unix,
                last_ip: entry.last_ip.clone(),
            })
            .collect();
        bots.sort_by(|a, b| {
            b.total
                .cmp(&a.total)
                .then_with(|| b.last_seen_unix.cmp(&a.last_seen_unix))
                .then_with(|| a.name.cmp(&b.name))
        });

        BotStatsSnapshot {
            total_requests: self.total_requests,
            bot_requests: self.bot_requests,
            human_requests: self.human_requests,
            by_category,
            bots,
        }
    }

    fn clear(&mut self) {
        self.total_requests = 0;
        self.bot_requests = 0;
        self.human_requests = 0;
        self.by_category.clear();
        self.by_bot.clear();
    }
}

pub struct BotEngine {
    matcher: ArcSwap<CompiledBotMatcher>,
    stats: Arc<Mutex<BotTelemetry>>,
}

impl BotEngine {
    pub fn new(settings: &BotSettings) -> Self {
        Self {
            matcher: ArcSwap::from_pointee(CompiledBotMatcher::from_settings(settings)),
            stats: Arc::new(Mutex::new(BotTelemetry::default())),
        }
    }

    pub fn apply_settings(&self, settings: &BotSettings) {
        self.matcher
            .store(Arc::new(CompiledBotMatcher::from_settings(settings)));
    }

    /// Evaluates a request `User-Agent` against active bot policy.
    /// Returns `None` when bot classification is disabled or the client looks
    /// like a normal browser.
    pub fn evaluate(&self, user_agent: Option<&str>) -> Option<BotVerdict> {
        let matcher = self.matcher.load();
        if !matcher.enabled {
            return None;
        }
        matcher.classify(user_agent)
    }

    /// Dry-run classification helper that evaluates regardless of `enabled`.
    pub fn test_user_agent(&self, user_agent: Option<&str>) -> Option<BotVerdict> {
        let matcher = self.matcher.load();
        matcher.classify(user_agent)
    }

    pub fn observe(
        &self,
        category: Option<BotCategory>,
        bot_name: Option<&str>,
        action: LogAction,
        client_ip: &str,
        now_unix: i64,
    ) {
        let mut stats = self
            .stats
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        stats.observe(category, bot_name, action, client_ip, now_unix);
    }

    pub fn snapshot(&self) -> BotStatsSnapshot {
        let stats = self
            .stats
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        stats.snapshot()
    }

    pub fn clear_stats(&self) {
        let mut stats = self
            .stats
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        stats.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::BotRuleConfig;

    #[test]
    fn classifies_known_bots_and_ignores_regular_browsers() {
        let engine = BotEngine::new(&BotSettings::default());

        let cases = [
            (
                Some("Mozilla/5.0 AppleWebKit/537.36 (compatible; GPTBot/1.2)"),
                Some(("GPTBot", BotCategory::AiCrawler)),
            ),
            (
                Some("ClaudeBot/1.0 (+https://anthropic.com)"),
                Some(("ClaudeBot", BotCategory::AiCrawler)),
            ),
            (
                Some("PerplexityBot/1.0"),
                Some(("PerplexityBot", BotCategory::AiCrawler)),
            ),
            (
                Some("Mozilla/5.0 (compatible; Google-Extended/1.0)"),
                Some(("Google-Extended", BotCategory::AiCrawler)),
            ),
            (
                Some("Mozilla/5.0 AppleWebKit/605.1.15 (compatible; Applebot-Extended/0.3)"),
                Some(("Applebot-Extended", BotCategory::AiCrawler)),
            ),
            (
                Some("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"),
                Some(("Googlebot", BotCategory::SearchEngine)),
            ),
            (
                Some("Mozilla/5.0 (compatible; Bingbot/2.0)"),
                Some(("Bingbot", BotCategory::SearchEngine)),
            ),
            (
                Some("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7; Applebot/0.1)"),
                Some(("Applebot", BotCategory::SearchEngine)),
            ),
            (
                Some("Slackbot-LinkExpanding 1.0"),
                Some(("Slackbot", BotCategory::SocialPreview)),
            ),
            (
                Some("Twitterbot/1.0"),
                Some(("Twitterbot", BotCategory::SocialPreview)),
            ),
            (
                Some("Mozilla/5.0 (compatible; AhrefsBot/7.0)"),
                Some(("AhrefsBot", BotCategory::SeoCrawler)),
            ),
            (
                Some("Mozilla/5.0 (compatible; UptimeRobot/2.0)"),
                Some(("UptimeRobot", BotCategory::Monitoring)),
            ),
            (
                Some("sqlmap/1.7.2#stable"),
                Some(("sqlmap", BotCategory::SecurityScanner)),
            ),
            (
                Some("Mozilla/5.0 X11 HeadlessChrome/121.0"),
                Some(("HeadlessChrome", BotCategory::Automation)),
            ),
            (Some("curl/8.5.0"), Some(("curl", BotCategory::Automation))),
            (
                Some("python-requests/2.31.0"),
                Some(("python-requests", BotCategory::Automation)),
            ),
            (Some(""), Some(("Empty User-Agent", BotCategory::EmptyUa))),
            (None, Some(("Empty User-Agent", BotCategory::EmptyUa))),
            (
                Some(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                ),
                None,
            ),
            (
                Some("Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"),
                None,
            ),
        ];

        for (ua, expected) in cases {
            let verdict = engine.evaluate(ua);
            match expected {
                Some((name, cat)) => {
                    let v = verdict.unwrap_or_else(|| panic!("expected match for {ua:?}"));
                    assert_eq!(v.name, name, "ua={ua:?}");
                    assert_eq!(v.category, cat, "ua={ua:?}");
                }
                None => assert!(
                    verdict.is_none(),
                    "unexpected bot match for {ua:?}: {verdict:?}"
                ),
            }
        }
    }

    #[test]
    fn custom_rules_override_category_policy_and_disabled_engine_skips_evaluate() {
        let mut settings = BotSettings {
            enabled: true,
            ai_crawler: BotAction::Block,
            ..BotSettings::default()
        };
        settings.custom_rules.push(BotRuleConfig {
            id: "allow-oai-search".to_string(),
            name: "Allow OpenAI Search".to_string(),
            pattern: "OAI-SearchBot".to_string(),
            category: BotCategory::AiCrawler,
            action: BotAction::Allow,
            enabled: true,
        });
        let engine = BotEngine::new(&settings);

        let gpt = engine.evaluate(Some("GPTBot/1.0")).unwrap();
        assert_eq!(gpt.action, BotAction::Block);
        assert!(!gpt.is_custom);

        let oai = engine.evaluate(Some("OAI-SearchBot/1.0")).unwrap();
        assert_eq!(oai.action, BotAction::Allow);
        assert!(oai.is_custom);
        assert_eq!(oai.matched_rule_id.as_deref(), Some("allow-oai-search"));

        settings.enabled = false;
        engine.apply_settings(&settings);
        assert!(engine.evaluate(Some("GPTBot/1.0")).is_none());
        // Dry-run still classifies when disabled.
        let dry = engine.test_user_agent(Some("GPTBot/1.0")).unwrap();
        assert_eq!(dry.name, "GPTBot");
        assert_eq!(dry.action, BotAction::Block);
    }

    #[test]
    fn telemetry_tracks_counts_caps_distinct_bots_and_clears() {
        let engine = BotEngine::new(&BotSettings::default());
        engine.observe(None, None, LogAction::Allow, "198.51.100.1", 100);
        engine.observe(
            Some(BotCategory::AiCrawler),
            Some("GPTBot"),
            LogAction::Block,
            "203.0.113.5",
            105,
        );
        engine.observe(
            Some(BotCategory::AiCrawler),
            Some("GPTBot"),
            LogAction::Honeypot,
            "203.0.113.6",
            110,
        );

        let snap = engine.snapshot();
        assert_eq!(snap.total_requests, 3);
        assert_eq!(snap.human_requests, 1);
        assert_eq!(snap.bot_requests, 2);
        assert_eq!(snap.bots.len(), 1);
        assert_eq!(snap.bots[0].name, "GPTBot");
        assert_eq!(snap.bots[0].total, 2);
        assert_eq!(snap.bots[0].blocked, 1);
        assert_eq!(snap.bots[0].honeypot, 1);
        assert_eq!(snap.bots[0].last_ip, "203.0.113.6");

        // Cap distinct tracked bots at MAX_TRACKED_BOTS.
        for i in 0..(MAX_TRACKED_BOTS + 10) {
            engine.observe(
                Some(BotCategory::Automation),
                Some(&format!("bot-{i}")),
                LogAction::Allow,
                "192.0.2.1",
                200 + i as i64,
            );
        }
        assert_eq!(engine.snapshot().bots.len(), MAX_TRACKED_BOTS);

        engine.clear_stats();
        let cleared = engine.snapshot();
        assert_eq!(cleared.total_requests, 0);
        assert_eq!(cleared.bot_requests, 0);
        assert!(cleared.bots.is_empty());
    }
}
