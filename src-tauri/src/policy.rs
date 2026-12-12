// The policy: what the AI and plugins may send to a device.
//
// A list of rules, checked from the top down for every line; the FIRST rule that matches decides, and a line no rule matches gets the
// policy's default. A rule allows, asks the user to confirm (the line goes to an editable box), or blocks (nothing is sent and the user
// is shown which rule did it). A rule matches by glob (`show *`, `*` is any text, `?` one character) or by regular expression, and may
// apply only to what the AI sends or only to what plugins build. This replaces the old Read-only / Review / Read-write switch: those three
// are now presets (see Policy::preset), and the old read-only gate is one of the rules.
//
// Matching ignores case and runs of spaces (a tab is not a space). Rust regular expressions are searched ANYWHERE in the line (pin with ^ and $) and cannot
// backtrack badly. A device's own abbreviations (`conf t`, `sh run`, `rel`) are different text: write the abbreviations a rule must catch,
// and prefer an allow-list with a default that confirms or blocks over a list of things to block.
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Confirm,
    Block,
}

impl Action {
    pub fn name(self) -> &'static str {
        match self { Action::Allow => "allow", Action::Confirm => "confirm", Action::Block => "block" }
    }
    fn rank(self) -> u8 {
        match self { Action::Allow => 0, Action::Confirm => 1, Action::Block => 2 }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Glob,
    Regex,
}

/// Who a rule is for.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Applies {
    Any,
    Ai,
    Plugin,
}

/// Where a line came from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    Ai,
    Plugin,
}

impl Source {
    pub fn parse(s: &str) -> Option<Source> {
        match s { "ai" => Some(Source::Ai), "plugin" => Some(Source::Plugin), _ => None }
    }
}

fn yes() -> bool { true }
fn any() -> Applies { Applies::Any }
fn confirm() -> Action { Action::Confirm }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Rule {
    #[serde(default)]
    pub id: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    pub action: Action,
    #[serde(rename = "match")]
    pub kind: Kind,
    pub pattern: String,
    #[serde(default = "any")]
    pub source: Applies,
    /// Why the rule exists; shown to the user when it blocks or asks, and to the AI when it blocks.
    #[serde(default)]
    pub note: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default)]
    pub rules: Vec<Rule>,
    /// What a line gets when no rule matches it.
    #[serde(default = "confirm")]
    pub default: Action,
    #[serde(default, rename = "defaultNote")]
    pub default_note: String,
    /// Counts saves, so two windows cannot silently overwrite each other.
    #[serde(default)]
    pub rev: u64,
}

const MAX_RULES: usize = 500;
const MAX_TEXT: usize = 500;

// ---------- the built-in rules: what the old three modes did ----------

/// Control characters (except tab) would hide what is really sent: the review box cannot show them. Nor can it show invisible format
/// characters (bidi overrides that reorder what the box displays, zero-width spaces) or the Unicode line and paragraph separators.
const CONTROL: &str = r"[\x00-\x08\x0B-\x1F\x7F-\x9F\p{Cf}\x{2028}\x{2029}]";
/// The old read-only gate: show, display or ping, with nothing that chains, redirects or substitutes, and nothing but printable ASCII (a
/// 7-bit serial line drops the high bit, so `Í` arrives as `C` and a carriage return). A pipe is allowed only into a word that filters
/// output (an allow-list: on a Unix shell `| sh` or `| rm` would run), so `| include a|b` asks. Ignoring case, Unicode folds `ſ` to `s`
/// and the Kelvin sign to `k`: so the words fold ASCII only (`?-u`), and the classes are case-sensitive (`?-i`), or excluding non-ASCII
/// would exclude `s` and `k` too.
const READ_ONLY: &str = r"^(?-u:show|display|ping)\b(?-i:[^;&`$<>|\x00-\x1F\x7F-\x{10FFFF}])*(\| *(?-u:include|inc|exclude|exc|begin|beg|section|sec|count|grep|egrep)\b(?-i:[^;&`$<>|\x00-\x1F\x7F-\x{10FFFF}])*)*$";

/// A pipe into a command that writes the output to a file or a URL: Cisco `| redirect tftp://host/x`, `| append flash:x`, `| tee x`,
/// Junos `| save x`. These start with `show`, so the read-only rule below would otherwise let them run unasked and copy a config to
/// another host. A device accepts a unique prefix of each word (`| redir`, `| app`, `| a`), so the prefixes are matched too.
const PIPE_WRITES: &str = r"\|\s*(a|ap\w*|red\w*|te\w*|sav\w*)\b";

fn rule(id: &str, action: Action, kind: Kind, pattern: &str, source: Applies, note: &str) -> Rule {
    Rule { id: id.into(), enabled: true, action, kind, pattern: pattern.into(), source, note: note.into() }
}

impl Policy {
    fn base() -> Vec<Rule> {
        vec![
            rule("control-characters", Action::Block, Kind::Regex, CONTROL, Applies::Any,
                 "Control characters could hide what is really sent, and the review box cannot show them."),
            rule("secret-placeholders", Action::Block, Kind::Glob, "*{{secret:*", Applies::Ai,
                 "The app fills in secrets only when the user pastes. The AI sends commands with placeholders through propose_commands."),
            // before read-only-commands: the first matching rule decides
            rule("pipe-writes", Action::Confirm, Kind::Regex, PIPE_WRITES, Applies::Any,
                 "A pipe that saves the output to a file or URL (redirect, append, tee, save) can copy a config to another host or write to the device's flash, so it is asked about even after show."),
            rule("read-only-commands", Action::Allow, Kind::Regex, READ_ONLY, Applies::Any,
                 "show, display and ping, with no ; & ` $ < > in them, are read-only and run at once."),
        ]
    }

    /// The three presets that replace the old AI access switch. "review" is the starting policy.
    pub fn preset(name: &str) -> Option<Policy> {
        let (default, note) = match name {
            "review" => (Action::Confirm, "Anything else waits in a box for the user to edit and send."),
            "readonly" => (Action::Block, "Read-only: anything but show, display and ping is refused."),
            "readwrite" => (Action::Allow, "Read/write: anything else runs without review."),
            _ => return None,
        };
        let mut rules = Policy::base();
        if name == "readonly" {
            // read-only means no writes at all, so a writing pipe is refused instead of asked about
            rules.iter_mut().filter(|r| r.id == "pipe-writes").for_each(|r| r.action = Action::Block);
        }
        Some(Policy { rules, default, default_note: note.into(), rev: 0 })
    }

    pub fn review() -> Policy {
        Policy::preset("review").expect("built in")
    }

    /// Checks sizes and gives every rule an id, then compiles the patterns. The error names the rule that is wrong.
    pub fn compile(&self) -> Result<Engine, String> {
        if self.rules.len() > MAX_RULES {
            return Err(format!("At most {MAX_RULES} rules."));
        }
        if self.default_note.chars().count() > MAX_TEXT {
            return Err(format!("The note of the default is longer than {MAX_TEXT} characters."));
        }
        let mut rules = Vec::with_capacity(self.rules.len());
        let mut used: Vec<String> = vec![];
        for (i, r) in self.rules.iter().enumerate() {
            let n = i + 1;
            if r.pattern.trim().is_empty() {
                return Err(format!("Rule {n} has no pattern."));
            }
            if r.pattern.chars().count() > MAX_TEXT || r.note.chars().count() > MAX_TEXT {
                return Err(format!("Rule {n}: the pattern and the note are at most {MAX_TEXT} characters."));
            }
            let src = match r.kind { Kind::Glob => glob_to_regex(&r.pattern), Kind::Regex => r.pattern.clone() };
            let re = RegexBuilder::new(&src).case_insensitive(true).size_limit(1 << 20).build()
                .map_err(|e| format!("Rule {n}: {} is not a valid {}: {}", r.pattern, if r.kind == Kind::Glob { "pattern" } else { "regular expression" },
                                     e.to_string().lines().last().unwrap_or("")))?;
            let mut id = r.id.trim().to_string();
            if id.is_empty() || used.contains(&id) {
                let mut k = n;
                while used.contains(&format!("rule-{k}")) { k += 1; }
                id = format!("rule-{k}");
            }
            used.push(id.clone());
            rules.push((Rule { id, ..r.clone() }, n, re));
        }
        Ok(Engine { rules, default: self.default, default_note: self.default_note.clone() })
    }
}

/// `show *` as a regular expression: anchored, `*` is any text, `?` is one character, everything else is literal.
fn glob_to_regex(p: &str) -> String {
    let mut out = String::from("^");
    for c in normalize(p).chars() {
        match c {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            c => out.push_str(&regex::escape(&c.to_string())),
        }
    }
    out.push('$');
    out
}

/// The line as rules see it: spaces trimmed, with runs of spaces made one space. Everything else is left alone, so a control character is
/// still there for a rule to find (`trim()` would drop a trailing VT, FF or U+2028 that a paste still sends). A TAB is not a space: sent to
/// a device it asks for command completion, so it stays visible to the rules.
fn normalize(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut space = false;
    for c in line.trim_matches(' ').chars() {
        if c == ' ' {
            if !space { out.push(' '); }
            space = true;
        } else {
            out.push(c);
            space = false;
        }
    }
    out
}

/// show, display or ping and nothing that chains, redirects or substitutes. The one definition: the built-in allow rule uses this same
/// pattern, and the app asks here when it decides whether to manage the pager around a command (whether a command may be sent at all
/// is the policy's decision, not this).
pub fn is_read_only(cmd: &str) -> bool {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| RegexBuilder::new(READ_ONLY).case_insensitive(true).build().expect("the built-in pattern compiles")).is_match(&normalize(cmd))
}

// ---------- checking lines ----------

/// The rule that decided, as the user and the AI are told about it.
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct RuleRef {
    pub id: String,
    /// Its place in the list, counting from 1.
    pub index: usize,
    pub action: Action,
    #[serde(rename = "match")]
    pub kind: Kind,
    pub pattern: String,
    pub source: Applies,
    pub note: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Verdict {
    pub action: Action,
    /// None: no rule matched, so the default applied.
    pub rule: Option<RuleRef>,
}

#[derive(Clone, Debug)]
pub struct Item {
    pub line: String,
    pub verdict: Verdict,
}

#[derive(Clone, Debug)]
pub struct SetVerdict {
    /// The worst of the lines: block, else confirm, else allow.
    pub action: Action,
    pub items: Vec<Item>,
}

#[derive(Debug)]
pub struct Engine {
    rules: Vec<(Rule, usize, Regex)>,
    default: Action,
    default_note: String,
}

impl Engine {
    #[cfg(test)]
    pub fn default_action(&self) -> Action {
        self.default
    }
    /// The rules as compiled: each with its id (made if it had none).
    pub fn rules(&self) -> Vec<Rule> {
        self.rules.iter().map(|(r, _, _)| r.clone()).collect()
    }

    pub fn evaluate(&self, line: &str, source: Source) -> Verdict {
        let text = normalize(line);
        for (r, n, re) in &self.rules {
            let applies = match r.source { Applies::Any => true, Applies::Ai => source == Source::Ai, Applies::Plugin => source == Source::Plugin };
            if r.enabled && applies && re.is_match(&text) {
                return Verdict { action: r.action, rule: Some(RuleRef { id: r.id.clone(), index: *n, action: r.action, kind: r.kind, pattern: r.pattern.clone(), source: r.source, note: r.note.clone() }) };
            }
        }
        Verdict { action: self.default, rule: None }
    }

    pub fn evaluate_set(&self, lines: &[String], source: Source) -> SetVerdict {
        let items: Vec<Item> = lines.iter().filter(|l| !l.trim_matches(' ').is_empty()).map(|l| Item { line: l.clone(), verdict: self.evaluate(l, source) }).collect();
        let action = items.iter().map(|i| i.verdict.action).max_by_key(|a| a.rank()).unwrap_or(Action::Allow);
        SetVerdict { action, items }
    }

    /// In words: which rule it was, or that none matched.
    pub fn describe(&self, v: &Verdict) -> String {
        match &v.rule {
            Some(r) => format!("rule {} ({}, {} `{}`){}", r.index, r.action.name(), if r.kind == Kind::Glob { "pattern" } else { "regex" }, r.pattern,
                               if r.note.is_empty() { String::new() } else { format!(": {}", r.note) }),
            None => format!("no rule matched, so the policy's default ({}) applied{}", self.default.name(), if self.default_note.is_empty() { String::new() } else { format!(": {}", self.default_note) }),
        }
    }

    /// For the window: the verdict of every line.
    pub fn json(&self, set: &SetVerdict) -> Value {
        json!({"action": set.action.name(), "defaultNote": self.default_note, "lines": set.items.iter().map(|i| json!({
            "line": i.line, "action": i.verdict.action.name(), "rule": i.verdict.rule, "why": self.describe(&i.verdict)})).collect::<Vec<_>>()})
    }

    /// For the AI: the policy it is working under, so it can avoid what would be refused.
    pub fn summary(&self) -> Value {
        json!({"default": self.default.name(), "defaultNote": self.default_note, "rules": self.rules.iter().filter(|(r, _, _)| r.enabled).map(|(r, n, _)| json!({
            "rule": n, "action": r.action.name(), "match": if r.kind == Kind::Glob { "pattern" } else { "regex" }, "pattern": r.pattern,
            "appliesTo": match r.source { Applies::Any => "AI and plugins", Applies::Ai => "AI", Applies::Plugin => "plugins" }, "note": r.note})).collect::<Vec<_>>()})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pol(rules: Vec<Rule>, default: Action) -> Engine {
        Policy { rules, default, default_note: String::new(), rev: 0 }.compile().unwrap()
    }
    fn r(action: Action, kind: Kind, pattern: &str) -> Rule {
        rule("", action, kind, pattern, Applies::Any, "")
    }
    fn act(e: &Engine, line: &str) -> Action {
        e.evaluate(line, Source::Ai).action
    }

    #[test]
    fn rules_are_checked_from_the_top_and_the_first_match_decides() {
        let e = pol(vec![r(Action::Allow, Kind::Glob, "show *"), r(Action::Confirm, Kind::Glob, "config t"), r(Action::Block, Kind::Glob, "*")], Action::Allow);
        assert_eq!(act(&e, "show version"), Action::Allow);
        assert_eq!(act(&e, "config t"), Action::Confirm);
        assert_eq!(act(&e, "reload"), Action::Block, "the catch-all at the end");
        // the order is the policy: the same rules, catch-all first, block everything
        let e = pol(vec![r(Action::Block, Kind::Glob, "*"), r(Action::Allow, Kind::Glob, "show *")], Action::Allow);
        assert_eq!(act(&e, "show version"), Action::Block);
        // no rule matches: the default
        assert_eq!(act(&pol(vec![r(Action::Allow, Kind::Glob, "show *")], Action::Confirm), "reload"), Action::Confirm);
        assert_eq!(act(&pol(vec![], Action::Block), "show version"), Action::Block);
        // the rule that decided is named
        let v = pol(vec![r(Action::Allow, Kind::Glob, "x"), r(Action::Block, Kind::Glob, "reload*")], Action::Allow).evaluate("reload in 5", Source::Ai);
        assert_eq!(v.rule.as_ref().map(|x| (x.index, x.action)), Some((2, Action::Block)));
        assert!(pol(vec![], Action::Confirm).evaluate("x", Source::Ai).rule.is_none());
    }

    #[test]
    fn patterns_are_whole_line_globs_that_ignore_case_and_extra_spaces() {
        let e = pol(vec![r(Action::Allow, Kind::Glob, "show *"), r(Action::Confirm, Kind::Glob, "conf?g t"), r(Action::Block, Kind::Glob, "write  erase")], Action::Block);
        assert_eq!(act(&e, "  SHOW   ip   route  "), Action::Allow);
        assert_eq!(act(&e, "show"), Action::Block, "`show *` needs something after the space");
        assert_eq!(act(&e, "showtech"), Action::Block);
        assert_eq!(act(&e, "config t"), Action::Confirm);
        assert_eq!(act(&e, "conf t"), Action::Block, "an abbreviation is different text: write it as a rule too");
        assert_eq!(act(&e, "config t extra"), Action::Block, "a glob matches the whole line");
        assert_eq!(act(&e, "write erase"), Action::Block);
        // characters that mean something in regular expressions are literal in a glob
        let e = pol(vec![r(Action::Allow, Kind::Glob, "show (a|b)+ [x].")], Action::Block);
        assert_eq!(act(&e, "show (a|b)+ [x]."), Action::Allow);
        assert_eq!(act(&e, "show ab [x]."), Action::Block);
    }

    #[test]
    fn regular_expressions_are_searched_anywhere_so_anchors_are_up_to_the_rule() {
        let e = pol(vec![r(Action::Block, Kind::Regex, r"\b(reload|erase)\b"), r(Action::Allow, Kind::Regex, r"^(show|ping)\b")], Action::Confirm);
        assert_eq!(act(&e, "show version"), Action::Allow);
        assert_eq!(act(&e, "show version; reload"), Action::Block, "found in the middle");
        assert_eq!(act(&e, "RELOAD in 5"), Action::Block);
        assert_eq!(act(&e, "reloader"), Action::Confirm, "the word boundary");
        assert_eq!(act(&e, "delete flash:x"), Action::Confirm);
        // abbreviations a rule has to know about
        let e = pol(vec![r(Action::Confirm, Kind::Regex, r"^conf\w*\s+t\w*$")], Action::Allow);
        for c in ["conf t", "config t", "configure terminal", "conf term", "CONFIGURE  T"] { assert_eq!(act(&e, c), Action::Confirm, "{c}"); }
        assert_eq!(act(&e, "configure memory"), Action::Allow);
    }

    #[test]
    fn a_rule_can_be_for_the_ai_or_for_plugins_and_can_be_switched_off() {
        let mut ai = r(Action::Block, Kind::Glob, "debug *");
        ai.source = Applies::Ai;
        let mut off = r(Action::Block, Kind::Glob, "show *");
        off.enabled = false;
        let e = pol(vec![ai, off, r(Action::Allow, Kind::Glob, "*")], Action::Block);
        assert_eq!(e.evaluate("debug all", Source::Ai).action, Action::Block);
        assert_eq!(e.evaluate("debug all", Source::Plugin).action, Action::Allow, "that rule is not for plugins");
        assert_eq!(e.evaluate("show run", Source::Ai).action, Action::Allow, "a disabled rule is skipped");
    }

    #[test]
    fn a_set_gets_the_worst_verdict_of_its_lines() {
        let e = Policy::review().compile().unwrap();
        let lines = |l: &[&str]| l.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(e.evaluate_set(&lines(&["show version", "show ip route"]), Source::Ai).action, Action::Allow);
        assert_eq!(e.evaluate_set(&lines(&["show version", "conf t", "interface x"]), Source::Ai).action, Action::Confirm);
        assert_eq!(e.evaluate_set(&lines(&["show version", "conf t", "show \u{7}x"]), Source::Ai).action, Action::Block);
        assert_eq!(e.evaluate_set(&lines(&["", "  "]), Source::Ai).action, Action::Allow, "nothing to send");
        let set = e.evaluate_set(&lines(&["show version", "conf t"]), Source::Ai);
        let j = e.json(&set);
        assert_eq!((j["action"].as_str(), j["lines"][1]["action"].as_str(), j["lines"][0]["rule"]["id"].as_str()), (Some("confirm"), Some("confirm"), Some("read-only-commands")));
        assert!(j["lines"][1]["why"].as_str().unwrap().contains("no rule matched"));
        assert!(e.describe(&set.items[0].verdict).starts_with("rule 4 (allow, regex"));
    }

    #[test]
    fn a_pipe_that_writes_a_file_is_asked_about_even_after_show_and_refused_in_read_only() {
        let (review, readonly) = (Policy::review().compile().unwrap(), Policy::preset("readonly").unwrap().compile().unwrap());
        let writes = ["show run | redirect tftp://10.9.9.9/x", "show run | append flash:x", "show run | tee flash:x", "show run | tee append flash:x", "SHOW RUN | REDIRECT x",
            "show run|redirect x", "show run | include vlan | redirect x", "show run | redir x", "show run | app x", "show run | a x", "show config | save /var/tmp/x"];
        for c in writes {
            assert_eq!(act(&review, c), Action::Confirm, "{c}");
            assert_eq!(act(&readonly, c), Action::Block, "{c}");
        }
        // reading pipes still run with no box
        for c in ["show run | include vlan", "show run | begin interface", "show run | section ospf", "show run | exclude !", "show ip route | count", "show version"] {
            assert_eq!(act(&review, c), Action::Allow, "{c}");
        }
        // a pipe into anything but a filter word is not a reading pipe: on a Unix shell it runs a command, on some devices it writes a file
        for c in ["ping -c1 127.0.0.1 | rm -rf x", "ping -c1 h | sh", "ping h | xargs rm x", "show run | file disk:/c.txt", "show run | include a | sh", "show run | bash"] {
            assert_eq!(act(&review, c), Action::Confirm, "{c}");
            assert_eq!(act(&readonly, c), Action::Block, "{c}");
        }
        assert_eq!(act(&review, "show run | include vlan | exclude 10"), Action::Allow, "filters can be chained");
        assert_eq!(review.evaluate("show run | redirect x", Source::Ai).rule.map(|r| r.id).as_deref(), Some("pipe-writes"), "the user is told which rule asked");
    }

    #[test]
    fn the_built_in_review_policy_is_the_old_read_only_gate_plus_a_confirm_for_everything_else() {
        let review = Policy::review().compile().unwrap();
        // the old read-only check, written out in full: what the starting rules must still do (now printable ASCII only, see READ_ONLY)
        let old_read_only = |cmd: &str| {
            let c = cmd.trim().to_lowercase();
            let first = c.split_whitespace().next().unwrap_or("");
            ["show", "display", "ping"].contains(&first) && c.is_ascii() && !c.chars().any(|ch| ch.is_control() || ";&`$<>".contains(ch))
        };
        let corpus = ["show version", "SHOW run", "display x", "ping 1.1.1.1", "show run | include a", "show x; reload", "show x && y", "show `x`", "show $x", "show x > f",
            "showtech", "show\tversion", "show", "  show  version  ", "conf t", "reload", "sh run", "show x\u{7}", "ping\u{a0}x", "show;reload", "ping -n 3 10.1.1.1", "write memory", "show ip int | begin Vlan"];
        for c in corpus {
            let v = review.evaluate(c, Source::Ai);
            assert_eq!(v.action == Action::Allow, old_read_only(c), "{c:?} -> {v:?}");
            assert_eq!(is_read_only(c), old_read_only(c), "the one definition agrees with the old check: {c:?}");
            if v.action != Action::Allow {
                // control characters were refused outright in Review mode; everything else that was not read-only was confirmed
                let control = c.chars().any(|ch| ch.is_control() && ch != '\t');
                assert_eq!(v.action, if control { Action::Block } else { Action::Confirm }, "{c:?}");
            }
        }
        // the other two presets: the same rules, a different default
        assert_eq!(Policy::preset("readonly").unwrap().compile().unwrap().evaluate("conf t", Source::Ai).action, Action::Block);
        assert_eq!(Policy::preset("readonly").unwrap().compile().unwrap().evaluate("show version", Source::Ai).action, Action::Allow);
        assert_eq!(Policy::preset("readwrite").unwrap().compile().unwrap().evaluate("conf t", Source::Ai).action, Action::Allow);
        assert_eq!(Policy::preset("readwrite").unwrap().compile().unwrap().evaluate("show x\u{1b}[A", Source::Ai).action, Action::Block, "control characters are blocked in every preset");
        assert!(Policy::preset("nope").is_none());
        // the AI cannot send a placeholder the app fills in; a plugin builds them on purpose
        for p in ["review", "readonly", "readwrite"] {
            let e = Policy::preset(p).unwrap().compile().unwrap();
            assert_eq!(e.evaluate("set token {{secret:team/service#a}} RO", Source::Ai).action, Action::Block, "{p}");
        }
        assert_ne!(Policy::review().compile().unwrap().evaluate("set token {{secret:team/service#a}} RO", Source::Plugin).action, Action::Block);
    }

    #[test]
    fn what_the_box_cannot_show_is_blocked_and_only_plain_ascii_runs_unasked() {
        let review = Policy::review().compile().unwrap();
        // invisible or reordering characters, and control characters at the end of a line that trim() would have dropped
        for c in ["show run\u{202e}", "conf t\u{200b}", "show x\u{2028}reload", "\u{feff}show run", "show x\u{b}", "show x\u{c}", "show x\u{85}", "\u{b}"] {
            assert_eq!(act(&review, c), Action::Block, "{c:?}");
            assert!(!is_read_only(c), "{c:?}");
        }
        // a 7-bit line drops the high bit: Í (C3 8D) arrives as C and a carriage return, so non-ASCII is never read-only
        for c in ["show x\u{cd}reload", "show \u{bb}x", "ping\u{a0}x", "show version\u{a0}", "show run | include \u{212a}", "show run |\tinclude x",
                  "\u{17f}how version", "di\u{17f}play cur", "show run | \u{17f}ection x"] {
            assert_eq!(act(&review, c), Action::Confirm, "{c:?}");
            assert!(!is_read_only(c), "{c:?}");
        }
        assert_eq!(act(&review, "  show version  "), Action::Allow, "spaces are still trimmed");
        assert_eq!(act(&review, "\tshow version"), Action::Confirm, "a tab is not trimmed: on a paste it is typed");
        assert_eq!(act(&review, "SHOW Version | INCLUDE x"), Action::Allow, "ASCII case is still ignored");
    }

    #[test]
    fn bad_policies_are_refused_with_the_rule_named() {
        let bad = |rules: Vec<Rule>| Policy { rules, default: Action::Confirm, default_note: String::new(), rev: 0 }.compile().err().unwrap();
        assert!(bad(vec![r(Action::Allow, Kind::Glob, "x"), r(Action::Block, Kind::Regex, "(unclosed")]).contains("Rule 2"));
        assert!(bad(vec![r(Action::Allow, Kind::Glob, "  ")]).contains("Rule 1 has no pattern"));
        assert!(bad(vec![r(Action::Allow, Kind::Regex, &"a".repeat(501))]).contains("at most 500"));
        assert!(bad((0..501).map(|i| r(Action::Allow, Kind::Glob, &format!("x{i}"))).collect()).contains("At most 500 rules"));
        assert!(bad(vec![r(Action::Allow, Kind::Regex, "(?<=a)b")]).contains("Rule 1"), "no look-behind: say so instead of silently misbehaving");
        // ids are made when missing or repeated
        let e = Policy { rules: vec![rule("same", Action::Allow, Kind::Glob, "a", Applies::Any, ""), rule("same", Action::Allow, Kind::Glob, "b", Applies::Any, ""), r(Action::Allow, Kind::Glob, "c")],
                         default: Action::Block, default_note: String::new(), rev: 0 }.compile().unwrap();
        let ids: Vec<&str> = e.rules.iter().map(|(r, _, _)| r.id.as_str()).collect();
        assert_eq!(ids[0], "same");
        assert!(ids[1] != "same" && ids[2] != ids[1] && ids[2] != "same", "{ids:?}");
    }

    #[test]
    fn a_policy_is_saved_and_read_as_json_with_the_names_the_window_uses() {
        let p: Policy = serde_json::from_value(json!({"rules": [{"action": "confirm", "match": "glob", "pattern": "config t", "note": "changes"},
            {"action": "allow", "match": "regex", "pattern": "^show", "source": "ai", "enabled": false}], "default": "block"})).unwrap();
        assert_eq!((p.rules[0].enabled, p.rules[0].source, p.rules[1].enabled, p.rules[1].source, p.default), (true, Applies::Any, false, Applies::Ai, Action::Block));
        let back = serde_json::to_value(&p).unwrap();
        assert_eq!(back["rules"][0]["match"], "glob");
        assert_eq!(back["default"], "block");
        assert!(serde_json::from_value::<Policy>(json!({"rules": [{"action": "maybe", "match": "glob", "pattern": "x"}]})).is_err());
        let empty: Policy = serde_json::from_value(json!({})).unwrap();
        assert_eq!((empty.rules.len(), empty.default), (0, Action::Confirm), "an empty file confirms everything");
        // the AI is told the policy in plain words, enabled rules only
        let s = Policy::review().compile().unwrap().summary();
        assert_eq!((s["default"].as_str(), s["rules"].as_array().unwrap().len(), s["rules"][1]["appliesTo"].as_str()), (Some("confirm"), 4, Some("AI")));
    }
}
