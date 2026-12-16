//! The sign-in page, the signed state it carries, and the sign-in rate limiter.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::crypto;

/// One authorize request awaiting sign-in. It travels in the form itself,
/// signed, so an open form costs the server nothing and the POST can never
/// smuggle in a different client_id or redirect_uri than the GET validated.
/// The user can read it: never add anything they may not see, such as the
/// address a proxy connected from.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingAuthorize {
    pub client_id: String,
    pub redirect_uri: String,
    pub state: Option<String>,
    pub pkce_challenge: String,
    pub expires_at: i64,
}

/// How long a browser is remembered after its latest sign-in.
pub const BROWSER_TTL_SECS: i64 = 90 * 24 * 60 * 60;

/// A browser someone has signed in from, held by that browser as a signed
/// cookie. It grants nothing but its own rate-limit allowances, so strangers
/// guessing at an account cannot lock out the people who use it.
#[derive(Clone, Serialize, Deserialize)]
pub struct RememberedBrowser {
    /// Whose browser, as `SigningKey::user_tag`.
    pub user: String,
    id: String,
    pub expires_at: i64,
}

impl RememberedBrowser {
    pub fn new(user: String, now: i64) -> Self {
        Self {
            user,
            id: crypto::new_token(),
            expires_at: now.saturating_add(BROWSER_TTL_SECS),
        }
    }

    /// The same browser, remembered for longer.
    pub fn renewed(self, now: i64) -> Self {
        Self {
            expires_at: now.saturating_add(BROWSER_TTL_SECS),
            ..self
        }
    }

    /// Stands in for the network address in per-peer limits. Addresses never
    /// contain this prefix, so the two cannot collide.
    pub fn peer(&self) -> String {
        format!("browser:{}", self.id)
    }
}

/// Whose failure allowance a sign-in attempt draws on. Attempts without a
/// remembered browser all share one per username, whatever they sent instead.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Allowance {
    username: String,
    browser: Option<String>,
}

impl Allowance {
    /// `browser` must already be known to belong to `username`.
    pub fn new(username: &str, browser: Option<&RememberedBrowser>) -> Self {
        Self {
            username: username.to_string(),
            browser: browser.map(|browser| browser.id.clone()),
        }
    }
}

/// Sign-in throttling: failures per `Allowance` (5 per 5 minutes) so one account
/// cannot be brute-forced, peer caps so one client cannot monopolize the
/// surface, plus higher global backstops. Dynamic client registration has a
/// separate bucket: form input must never collide with internal limiter keys.
const USER_WINDOW: Duration = Duration::from_secs(300);
const GLOBAL_WINDOW: Duration = Duration::from_secs(60);
const REGISTRATION_WINDOW: Duration = Duration::from_secs(60);
/// GET /authorize is unauthenticated and writes a client hold to the store, so
/// it needs its own ceiling. Set high: it is an ordinary page load, and everyone
/// behind a proxy can share one peer identity.
const AUTHORIZE_WINDOW: Duration = Duration::from_secs(60);
/// `/token` is unauthenticated and every call takes the store's single lock -
/// a code exchange takes it for a write - so it needs a ceiling too. Set high:
/// a real client calls it once per sign-in and once per refresh, but a whole
/// office can share one peer identity behind a proxy.
const TOKEN_WINDOW: Duration = Duration::from_secs(60);

/// A global backstop plus a per-peer cap over one window. `check` and `record`
/// are separate so a caller can consult several buckets before committing to
/// any of them.
#[derive(Default)]
struct PeerBucket {
    attempts: Vec<Instant>,
    peer_attempts: HashMap<String, Vec<Instant>>,
}

impl PeerBucket {
    fn check(&mut self, peer: &str, window: Duration, peer_max: usize, global_max: usize) -> bool {
        let now = Instant::now();
        self.attempts.retain(|at| now.duration_since(*at) < window);
        if self.attempts.len() >= global_max {
            return false;
        }
        self.peer_attempts
            .retain(|_, times| retain_recent(times, now, window));
        match self.peer_attempts.get(peer) {
            Some(times) => times.len() < peer_max,
            None => true,
        }
    }

    fn record(&mut self, peer: &str) {
        let now = Instant::now();
        self.attempts.push(now);
        self.peer_attempts
            .entry(peer.to_string())
            .or_default()
            .push(now);
    }
}

/// Attempt counts for the time windows above, from `[http.oauth.limits]`.
#[derive(Debug, Clone, Copy)]
pub struct RateLimits {
    pub sign_in_failures: usize,
    pub sign_in_per_peer: usize,
    pub sign_in_global: usize,
    pub register_per_peer: usize,
    pub register_global: usize,
    pub authorize_per_peer: usize,
    pub authorize_global: usize,
    pub token_per_peer: usize,
    pub token_global: usize,
}

#[cfg(test)]
impl Default for RateLimits {
    fn default() -> Self {
        Self {
            sign_in_failures: 5,
            sign_in_per_peer: 20,
            sign_in_global: 240,
            register_per_peer: 20,
            register_global: 240,
            authorize_per_peer: 300,
            authorize_global: 1200,
            token_per_peer: 120,
            token_global: 1200,
        }
    }
}

pub struct RateLimiter {
    limits: RateLimits,
    failures: HashMap<Allowance, Vec<Instant>>,
    in_flight: HashMap<Allowance, usize>,
    sign_in: PeerBucket,
    registration: PeerBucket,
    authorize: PeerBucket,
    token: PeerBucket,
}

impl RateLimiter {
    pub fn new(limits: RateLimits) -> Self {
        Self {
            limits,
            failures: HashMap::new(),
            in_flight: HashMap::new(),
            sign_in: PeerBucket::default(),
            registration: PeerBucket::default(),
            authorize: PeerBucket::default(),
            token: PeerBucket::default(),
        }
    }
}

#[cfg(test)]
impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(RateLimits::default())
    }
}

impl RateLimiter {
    /// Called before verifying a sign-in; false means answer 429 without
    /// looking at the credentials at all.
    pub fn allow_sign_in_attempt(&mut self, peer: &str, allowance: &Allowance) -> bool {
        if !self.sign_in.check(
            peer,
            GLOBAL_WINDOW,
            self.limits.sign_in_per_peer,
            self.limits.sign_in_global,
        ) {
            return false;
        }
        let now = Instant::now();
        self.failures
            .retain(|_, times| retain_recent(times, now, USER_WINDOW));
        let recent = self
            .failures
            .get(allowance)
            .map(|times| {
                times
                    .iter()
                    .filter(|at| now.duration_since(**at) < USER_WINDOW)
                    .count()
            })
            .unwrap_or(0);
        let in_flight = self.in_flight.get(allowance).copied().unwrap_or(0);
        if recent + in_flight >= self.limits.sign_in_failures {
            return false;
        }
        self.sign_in.record(peer);
        *self.in_flight.entry(allowance.clone()).or_default() += 1;
        true
    }

    pub fn allow_registration_attempt(&mut self, peer: &str) -> bool {
        let allowed = self.registration.check(
            peer,
            REGISTRATION_WINDOW,
            self.limits.register_per_peer,
            self.limits.register_global,
        );
        if allowed {
            self.registration.record(peer);
        }
        allowed
    }

    /// Called before a POST /token touches the store.
    pub fn allow_token_attempt(&mut self, peer: &str) -> bool {
        let allowed = self.token.check(
            peer,
            TOKEN_WINDOW,
            self.limits.token_per_peer,
            self.limits.token_global,
        );
        if allowed {
            self.token.record(peer);
        }
        allowed
    }

    /// Called before a GET /authorize touches the store.
    pub fn allow_authorize_attempt(&mut self, peer: &str) -> bool {
        let allowed = self.authorize.check(
            peer,
            AUTHORIZE_WINDOW,
            self.limits.authorize_per_peer,
            self.limits.authorize_global,
        );
        if allowed {
            self.authorize.record(peer);
        }
        allowed
    }

    pub fn finish_sign_in_attempt(&mut self, allowance: &Allowance, failed: bool) {
        match self.in_flight.get_mut(allowance) {
            Some(count) if *count > 1 => *count -= 1,
            Some(_) => {
                self.in_flight.remove(allowance);
            }
            None => {}
        }
        if failed {
            self.failures
                .entry(allowance.clone())
                .or_default()
                .push(Instant::now());
        }
    }
}

fn retain_recent(times: &mut Vec<Instant>, now: Instant, window: Duration) -> bool {
    times.retain(|at| now.duration_since(*at) < window);
    !times.is_empty()
}

pub enum SignInForm {
    Database(ReadOnlyControl),
    Sqlite(ReadOnlyControl),
}

/// How the read-only checkbox renders.
pub enum ReadOnlyControl {
    /// The config floor forces read-only: shown checked and disabled, with the
    /// reason spelled out.
    Forced,
    /// The user may tighten their own session.
    Optional { checked: bool },
    /// `:memory:` cannot do per-session read-only yet; no checkbox at all.
    Hidden,
}

pub fn html_escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// The sign-in page. Client metadata is attacker-controlled (open dynamic
/// registration), so everything interpolated is escaped. The client picks its
/// own name, so keep it on one line until expanded and show the redirect
/// host separately.
pub fn render_sign_in(
    csrf: &str,
    client_name: &str,
    redirect_host: &str,
    form: SignInForm,
    error: Option<&str>,
) -> String {
    let error_html = error
        .map(|message| {
            format!(
                "<p class=\"error\" role=\"alert\">{}</p>",
                html_escape(message)
            )
        })
        .unwrap_or_default();
    let (account, control, hint) = match form {
        SignInForm::Database(control) => (
            "database",
            control,
            "Read-only sign-in requires a database account without write privileges.",
        ),
        SignInForm::Sqlite(control) => (
            "sql-mcp",
            control,
            "A read-only session opens the SQLite file without write access.",
        ),
    };
    let read_only_html = match control {
        ReadOnlyControl::Forced => format!(
            "<label class=\"ro\"><input type=\"checkbox\" checked disabled> Read-only session</label>\n\
             <p class=\"hint\">This server requires read-only sessions. {hint}</p>"
        ),
        ReadOnlyControl::Optional { checked } => {
            let checked = if checked { " checked" } else { "" };
            format!(
                "<label class=\"ro\"><input type=\"checkbox\" name=\"read_only\" value=\"1\"{checked}> \
                 Read-only session</label>\n\
                 <p class=\"hint\">{hint}</p>"
            )
        }
        ReadOnlyControl::Hidden => String::new(),
    };
    let client = html_escape(client_name);
    // Reveal long or formatted names in place without duplicating the label.
    let reveal = if client_name.len() > 24
        || client_name.contains(['\r', '\n', '\t'])
        || client_name.contains("  ")
    {
        " tabindex=\"0\""
    } else {
        ""
    };
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="same-origin">
<title>sql-mcp sign in</title>
<style>
  body {{ font: 16px/1.5 system-ui, sans-serif; margin: 0; display: grid; place-items: center;
         grid-template-columns: minmax(0, 1fr);
         min-height: 100vh; background: #f5f5f4; color: #1c1917; }}
  form {{ background: #fff; padding: 2rem; border-radius: 8px; max-width: 26rem; width: 90%;
         box-sizing: border-box; box-shadow: 0 1px 4px rgba(0,0,0,.15); }}
  h1 {{ font-size: 1.2rem; margin: 0 0 .25rem; }}
  .client {{ color: #57534e; font-size: .9rem; margin: 0 0 1.25rem; overflow-wrap: anywhere; }}
  .client bdi {{ display: inline-block; max-width: 100%; overflow: hidden; text-overflow: ellipsis;
         white-space: nowrap; vertical-align: bottom; }}
  .client bdi[tabindex] {{ cursor: pointer; }}
  .client bdi[tabindex]:is(:hover, :focus) {{ white-space: pre; font-family: monospace;
         max-height: 9em; overflow: auto; text-overflow: clip; }}
  /* Touch scrollbars have no track by default, so a small handle is easy to miss. */
  @media (pointer: coarse) {{
    .client bdi::-webkit-scrollbar {{ width: 8px; background: #e7e5e4; border-radius: 4px; }}
    .client bdi::-webkit-scrollbar-thumb {{ min-height: 24px; background: #78716c; border-radius: 4px; }}
  }}
  label {{ display: block; margin: .75rem 0 .25rem; }}
  input[type=text], input[type=password] {{ width: 100%; box-sizing: border-box; padding: .5rem;
         border: 1px solid #d6d3d1; border-radius: 4px; font: inherit; }}
  .ro {{ margin-top: 1rem; }}
  .hint {{ color: #57534e; font-size: .8rem; margin: .25rem 0 0; }}
  .redirect {{ margin-top: .75rem; text-align: center; overflow-wrap: anywhere; }}
  .redirect strong {{ color: #1c1917; }}
  .error {{ background: #fef2f2; color: #991b1b; padding: .5rem .75rem; border-radius: 4px;
         font-size: .9rem; overflow-wrap: anywhere; white-space: pre-wrap; }}
  button {{ margin-top: 1.25rem; width: 100%; padding: .6rem; font: inherit; border: 0;
         border-radius: 4px; background: #1c1917; color: #fff; cursor: pointer; }}
</style>
</head>
<body>
<form method="post" action="/authorize" autocomplete="off">
  <h1>sql-mcp sign in</h1>
  <p class="client"><strong><bdi{reveal}>{client}</bdi></strong> is requesting database access.
     Sign in with your <em>{account}</em> account to allow it.</p>
  {error}
  <input type="hidden" name="csrf" value="{csrf}">
  <label for="username">Username</label>
  <input type="text" id="username" name="username" required autofocus
         autocapitalize="none" autocorrect="off" spellcheck="false">
  <label for="password">Password</label>
  <input type="password" id="password" name="password" required>
  {read_only}
  <button type="submit">Sign in and authorize</button>
  <p class="hint redirect">Authorizing will redirect to <strong>{host}</strong></p>
</form>
</body>
</html>
"#,
        host = html_escape(redirect_host),
        error = error_html,
        csrf = html_escape(csrf),
        read_only = read_only_html,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stranger(username: &str) -> Allowance {
        Allowance::new(username, None)
    }

    #[test]
    fn strangers_cannot_lock_out_a_remembered_browser() {
        let max = RateLimits::default().sign_in_failures;
        let mut limiter = RateLimiter::default();
        let browser = RememberedBrowser::new("tag".into(), 0);
        let remembered = Allowance::new("alice", Some(&browser));

        for _ in 0..max {
            assert!(limiter.allow_sign_in_attempt("proxy", &stranger("alice")));
            limiter.finish_sign_in_attempt(&stranger("alice"), true);
        }
        assert!(!limiter.allow_sign_in_attempt("proxy", &stranger("alice")));

        // Her browser is unaffected, but a stolen cookie is no better than one
        // allowance, and renewing it does not refill that.
        for _ in 0..max {
            assert!(limiter.allow_sign_in_attempt(&browser.peer(), &remembered));
            limiter.finish_sign_in_attempt(&remembered, true);
        }
        let renewed = browser.renewed(60);
        assert!(
            !limiter
                .allow_sign_in_attempt(&renewed.peer(), &Allowance::new("alice", Some(&renewed)))
        );
    }

    #[test]
    fn a_shared_address_cannot_exhaust_a_remembered_browsers_peer_limits() {
        let limits = RateLimits::default();
        let mut limiter = RateLimiter::default();
        let browser = RememberedBrowser::new("tag".into(), 0);
        for i in 0..limits.sign_in_per_peer {
            assert!(limiter.allow_sign_in_attempt("proxy", &stranger(&format!("user-{i}"))));
        }
        for _ in 0..limits.authorize_per_peer {
            assert!(limiter.allow_authorize_attempt("proxy"));
        }
        assert!(!limiter.allow_sign_in_attempt("proxy", &stranger("alice")));
        assert!(!limiter.allow_authorize_attempt("proxy"));

        assert!(limiter.allow_authorize_attempt(&browser.peer()));
        assert!(
            limiter
                .allow_sign_in_attempt(&browser.peer(), &Allowance::new("alice", Some(&browser)))
        );
    }

    #[test]
    fn rate_limiter_blocks_per_user_and_globally() {
        let mut limiter = RateLimiter::default();
        for _ in 0..RateLimits::default().sign_in_failures {
            assert!(limiter.allow_sign_in_attempt("peer-a", &stranger("alice")));
            limiter.finish_sign_in_attempt(&stranger("alice"), true);
        }
        assert!(
            !limiter.allow_sign_in_attempt("peer-a", &stranger("alice")),
            "per-user cap"
        );
        assert!(
            limiter.allow_sign_in_attempt("peer-a", &stranger("bob")),
            "other users unaffected"
        );
        limiter.finish_sign_in_attempt(&stranger("bob"), false);

        let mut limiter = RateLimiter::default();
        for _ in 0..RateLimits::default().sign_in_failures {
            assert!(limiter.allow_sign_in_attempt("peer-a", &stranger("alice")));
        }
        assert!(
            !limiter.allow_sign_in_attempt("peer-b", &stranger("alice")),
            "in-flight attempts count toward the per-user cap"
        );
        limiter.finish_sign_in_attempt(&stranger("alice"), false);
        assert!(
            limiter.allow_sign_in_attempt("peer-b", &stranger("alice")),
            "successful completion releases an in-flight slot"
        );
        limiter.finish_sign_in_attempt(&stranger("alice"), false);

        let old = Instant::now() - (USER_WINDOW + Duration::from_secs(1));
        let recent = Instant::now();
        limiter
            .failures
            .insert(stranger("carol"), vec![old, recent, old]);
        assert!(limiter.allow_sign_in_attempt("peer-a", &stranger("carol")));
        limiter.finish_sign_in_attempt(&stranger("carol"), false);
        assert_eq!(
            limiter.failures.get(&stranger("carol")).unwrap().len(),
            1,
            "stale failure timestamps are pruned even when recent failures remain"
        );

        let mut limiter = RateLimiter::default();
        for i in 0..RateLimits::default().sign_in_per_peer {
            assert!(limiter.allow_sign_in_attempt("peer-a", &stranger(&format!("user-{i}"))));
        }
        assert!(
            !limiter.allow_sign_in_attempt("peer-a", &stranger("one-more")),
            "peer cap"
        );
        assert!(
            limiter.allow_sign_in_attempt("peer-b", &stranger("one-more")),
            "other peers unaffected"
        );

        let mut limiter = RateLimiter::default();
        for i in 0..RateLimits::default().sign_in_global {
            let peer = format!("peer-{i}");
            assert!(limiter.allow_sign_in_attempt(&peer, &stranger(&format!("user-{i}"))));
        }
        assert!(
            !limiter.allow_sign_in_attempt("fresh-peer", &stranger("one-more")),
            "global backstop"
        );
    }

    #[test]
    fn registration_rate_limit_is_not_a_username() {
        let mut limiter = RateLimiter::default();
        for _ in 0..RateLimits::default().sign_in_failures {
            assert!(limiter.allow_sign_in_attempt("peer-a", &stranger("\0register")));
            limiter.finish_sign_in_attempt(&stranger("\0register"), true);
        }
        assert!(!limiter.allow_sign_in_attempt("peer-a", &stranger("\0register")));
        assert!(
            limiter.allow_registration_attempt("peer-a"),
            "sign-in usernames must not collide with registration throttling"
        );

        let mut limiter = RateLimiter::default();
        for _ in 0..RateLimits::default().register_per_peer {
            assert!(limiter.allow_registration_attempt("peer-a"));
        }
        assert!(
            !limiter.allow_registration_attempt("peer-a"),
            "registration peer cap"
        );
        assert!(
            limiter.allow_registration_attempt("peer-b"),
            "other registration peers unaffected"
        );

        let mut limiter = RateLimiter::default();
        for i in 0..RateLimits::default().register_global {
            assert!(limiter.allow_registration_attempt(&format!("peer-{i}")));
        }
        assert!(
            !limiter.allow_registration_attempt("fresh-peer"),
            "registration global backstop"
        );
    }

    #[test]
    fn sign_in_page_escapes_attacker_controlled_metadata() {
        let page = render_sign_in(
            "csrf",
            "<script>alert(1)</script>",
            "evil.example\"><img>",
            SignInForm::Database(ReadOnlyControl::Optional { checked: false }),
            Some("error with <tags> & \"quotes\""),
        );
        assert!(!page.contains("<script>alert"));
        assert!(page.contains("&lt;script&gt;"));
        assert!(!page.contains("\"><img>"));
        assert!(page.contains("error with &lt;tags&gt;"));
        assert!(page.contains("name=\"read_only\""));

        // Long names are rendered once, as text.
        let long = render_sign_in(
            "c",
            "a long client name\" onfocus=\"alert(1)",
            "h",
            SignInForm::Sqlite(ReadOnlyControl::Hidden),
            None,
        );
        assert!(
            long.contains("tabindex=\"0\">a long client name&quot; onfocus=&quot;alert(1)</bdi>")
        );
        assert!(!long.contains("\" onfocus="));

        let forced = render_sign_in(
            "c",
            "n",
            "h",
            SignInForm::Database(ReadOnlyControl::Forced),
            None,
        );
        assert!(forced.contains("checked disabled"));
        assert!(!forced.contains("name=\"read_only\""));

        let hidden = render_sign_in(
            "c",
            "n",
            "h",
            SignInForm::Sqlite(ReadOnlyControl::Hidden),
            None,
        );
        assert!(!hidden.contains("Read-only session"));
    }
}
