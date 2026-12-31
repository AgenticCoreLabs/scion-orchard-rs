//! Who does what in a Playbook: the places of `team.md`, the steps of the phase files, and the
//! rules that the owner wrote into `PLAYBOOK.md`.
//!
//! A step and a place are a section `## name` with lines `- key: value`. A name may stand in
//! `[[double brackets]]`. The words are the same as in the JavaScript edition.

use std::collections::BTreeMap;

use serde::Serialize;

/// Rules of the owner, places of a team and steps of a phase.
const MAX_RULES: usize = 50;
const MAX_PLACES: usize = 50;
const MAX_STEPS: usize = 100;
const MAX_TEXT: usize = 2000;

/// One step of a phase, as its file says it.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct StepSpec {
    pub name: String,
    /// The place of the person who answers for the step.
    pub builder: Option<String>,
    /// The place of the AI actor that does it; none for a step of the person.
    pub actor: Option<String>,
    pub does: Option<String>,
    pub done_when: Option<String>,
}

struct Section {
    name: String,
    keys: BTreeMap<String, String>,
}

struct Place {
    name: String,
    actor: bool,
    of: Option<String>,
}

/// `[[name]]` and `[[name|shown]]` give the name.
pub(crate) fn unwrap(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some((before, link)) = rest.split_once("[[") {
        let Some((inner, after)) = link.split_once("]]") else { break };
        out.push_str(before);
        out.push_str(inner.split('|').next().unwrap_or(inner));
        rest = after;
    }
    out.push_str(rest);
    out.trim().to_string()
}

fn clip(text: &str) -> String {
    text.chars().take(MAX_TEXT).collect()
}

/// The lines under the keys at the top, without the fenced blocks of code.
fn body(text: &str) -> Vec<&str> {
    let mut lines = text.trim_start_matches('\u{feff}').lines().peekable();
    if lines.peek().is_some_and(|l| l.trim() == "---") {
        lines.next();
        lines.by_ref().find(|l| l.trim() == "---");
    }
    let mut fenced = false;
    lines
        .filter(|l| {
            let fence = l.trim_start().starts_with("```") || l.trim_start().starts_with("~~~");
            fenced ^= fence;
            !fenced && !fence
        })
        .collect()
}

/// The level and the words of a heading.
fn heading(line: &str) -> Option<(usize, &str)> {
    let t = line.trim_start();
    let level = t.bytes().take_while(|b| *b == b'#').count();
    let words = t.get(level..)?;
    (1..=6).contains(&level).then_some(())?;
    words.starts_with([' ', '\t']).then(|| (level, words.trim().trim_end_matches('#').trim_end()))
}

fn sections(text: &str) -> Vec<Section> {
    let mut out: Vec<Section> = Vec::new();
    let mut on = false;
    for line in body(text) {
        if let Some((level, words)) = heading(line) {
            if level == 2 {
                out.push(Section { name: unwrap(words), keys: BTreeMap::new() });
            }
            on = level == 2 || (on && level > 2);
            continue;
        }
        let Some((key, value)) = line.trim_start().strip_prefix(['-', '*', '+']).and_then(|l| l.split_once(':')).filter(|_| on) else { continue };
        let key = key.split_whitespace().collect::<Vec<_>>().join("-").to_lowercase();
        if let Some(s) = out.last_mut() {
            s.keys.entry(key).or_insert_with(|| value.trim().to_string());
        }
    }
    out
}

fn named(s: &Section, key: &str) -> Option<String> {
    s.keys.get(key).map(|v| unwrap(v)).filter(|v| !v.is_empty())
}

/// The steps of one phase file, and what is wrong with them.
pub fn steps_in(phase: &str, text: &str) -> (Vec<StepSpec>, Vec<String>) {
    let mut steps: Vec<StepSpec> = Vec::new();
    let mut issues = Vec::new();
    // A section with none of these lines is a text for people, not a step.
    for s in sections(text).into_iter().filter(|s| ["builder", "actor", "does", "done-when"].iter().any(|k| s.keys.contains_key(*k))) {
        if s.name.is_empty() || s.name.contains('/') || s.name.contains(char::is_whitespace) {
            issues.push(format!("PLAYBOOK_PIECE: \"{}\" in the phase \"{phase}\" is not the name of a step; name it with one short word, such as \"## find-trends\"", s.name));
            continue;
        }
        if steps.iter().any(|o| o.name == s.name) {
            issues.push(format!("PLAYBOOK_PIECE: the step \"{}\" stands twice in the phase \"{phase}\"; keep one section for it", s.name));
            continue;
        }
        let words = |key: &str| s.keys.get(key).map(|v| clip(v)).filter(|v| !v.is_empty());
        steps.push(StepSpec { name: s.name.clone(), builder: named(&s, "builder"), actor: named(&s, "actor"), does: words("does"), done_when: words("done-when") });
    }
    if steps.len() > MAX_STEPS {
        issues.push(format!("PLAYBOOK_FORMAT: the phase \"{phase}\" has {} steps; the limit is {MAX_STEPS}", steps.len()));
    }
    (steps, issues)
}

/// The rules of the owner for whoever does the work: the list under the section of PLAYBOOK.md
/// whose name starts with "Rules" ("## Rules for every agent"), one text for each point.
pub fn rules_in(text: &str) -> (Vec<String>, Vec<String>) {
    let mut rules: Vec<String> = Vec::new();
    let mut on = false;
    // The last point goes on in the next line.
    let mut open = false;
    for line in body(text) {
        if let Some((level, words)) = heading(line) {
            on = level == 2 && words.split(|c: char| !c.is_alphanumeric()).next().is_some_and(|w| w.eq_ignore_ascii_case("rules"));
            open = false;
            continue;
        }
        let t = line.trim();
        if !on || t.is_empty() {
            open = false;
            continue;
        }
        if let Some(point) = point_of(t) {
            rules.push(unwrap(point));
            open = true;
        } else if let Some(last) = rules.last_mut().filter(|_| open) {
            last.push(' ');
            last.push_str(&unwrap(t));
        }
    }
    let issues = if rules.len() > MAX_RULES {
        vec![format!("PLAYBOOK_FORMAT: the Playbook has {} rules for those who do the work; the limit is {MAX_RULES}. Keep the rules that matter for every step, and write the others into the step they belong to", rules.len())]
    } else {
        Vec::new()
    };
    (rules.iter().map(|r| clip(r)).collect(), issues)
}

/// The text of a point of a list: `- text`, `1. text` or `1) text`.
fn point_of(t: &str) -> Option<&str> {
    let digits = t.bytes().take_while(u8::is_ascii_digit).count();
    let rest = if (1..=3).contains(&digits) { t[digits..].strip_prefix(['.', ')']) } else { t.strip_prefix(['-', '*', '+']) }?;
    rest.starts_with([' ', '\t']).then(|| rest.trim()).filter(|r| !r.is_empty())
}

fn places_in(text: &str, issues: &mut Vec<String>) -> Vec<Place> {
    let mut places: Vec<Place> = Vec::new();
    let mut all = sections(text);
    if all.len() > MAX_PLACES {
        issues.push(format!("PLAYBOOK_FORMAT: team.md has {} places; the limit is {MAX_PLACES}", all.len()));
        all.truncate(MAX_PLACES);
    }
    for s in all {
        if places.iter().any(|p| p.name == s.name) {
            issues.push(format!("PLAYBOOK_PLACE: the team place \"{}\" stands twice in team.md; keep one section for it", s.name));
            continue;
        }
        let actor = match named(&s, "kind").as_deref() {
            Some("builder") => false,
            Some("actor") => true,
            _ => {
                issues.push(format!("PLAYBOOK_PLACE: the team place \"{}\" does not say whether a builder or an AI actor fills it; add the line \"- kind: builder\" for a person, or \"- kind: actor\" for an agent", s.name));
                continue;
            }
        };
        let of = named(&s, "of");
        places.push(Place { name: s.name, actor, of });
    }
    let persons: Vec<&str> = places.iter().filter(|p| !p.actor).map(|p| p.name.as_str()).collect();
    for p in places.iter().filter(|p| p.actor) {
        match p.of.as_deref() {
            None => issues.push(format!("PLAYBOOK_PLACE: the AI actor place \"{}\" does not say which builder its actor works for; add the line \"- of: [[PLACE]]\" with the builder place behind it", p.name)),
            Some(of) if !persons.contains(&of) => issues.push(format!("PLAYBOOK_PLACE: the AI actor place \"{}\" names \"{of}\" as the builder behind it, and that is no builder place of team.md", p.name)),
            Some(_) => {}
        }
    }
    places
}

/// What does not fit between `team.md` and the rest of the Playbook. `lead`: the key `builder` of
/// PLAYBOOK.md. `phases`: each phase with its key `accountable` and its steps. A Playbook without
/// a `team.md` may name persons only.
pub fn team_issues(team: Option<&str>, lead: Option<&str>, phases: &[(&str, Option<&str>, &[StepSpec])]) -> Vec<String> {
    let mut issues = Vec::new();
    let places = team.map(|t| places_in(t, &mut issues));
    let kind = |name: &str| places.as_ref().and_then(|l| l.iter().find(|p| p.name == name));
    let is_person = |name: &str| places.is_none() || kind(name).is_some_and(|p| !p.actor);
    if let Some(l) = lead.map(unwrap).filter(|l| !is_person(l)) {
        issues.push(format!("PLAYBOOK_PLACE: the key \"builder\" of PLAYBOOK.md names \"{l}\", and that is no builder place of team.md"));
    }
    for (phase, accountable, steps) in phases {
        if let Some(a) = accountable.map(unwrap).filter(|a| !is_person(a)) {
            issues.push(format!("PLAYBOOK_ACCOUNTABLE: the phase \"{phase}\" names \"{a}\" as accountable, and that is no builder place of team.md; an AI actor is never accountable"));
        }
        for s in *steps {
            let id = format!("{phase}/{}", s.name);
            if let Some(b) = s.builder.as_deref().filter(|b| !is_person(b)) {
                issues.push(format!("PLAYBOOK_PIECE: the step \"{id}\" names \"{b}\" as its builder, and that is no builder place of team.md"));
            }
            let Some(a) = s.actor.as_deref() else { continue };
            if s.builder.is_none() {
                issues.push(format!("PLAYBOOK_PIECE_BUILDER: the step \"{id}\" is the work of the AI actor place \"{a}\", and no person answers for it; add the line \"- builder: [[PLACE]]\""));
            }
            match (&places, kind(a)) {
                (None, _) => issues.push(format!("PLAYBOOK_PIECE: the step \"{id}\" names the AI actor place \"{a}\", and there is no team.md; write one with a section \"## {a}\"")),
                (_, Some(p)) if p.actor => {
                    if let (Some(of), Some(b)) = (p.of.as_deref(), s.builder.as_deref()) {
                        if of != b {
                            issues.push(format!("PLAYBOOK_PIECE: the step \"{id}\" belongs to the builder place \"{b}\", and its AI actor place \"{a}\" works for \"{of}\""));
                        }
                    }
                }
                _ => issues.push(format!("PLAYBOOK_PIECE: the step \"{id}\" names \"{a}\" as its AI actor, and that is no AI actor place of team.md")),
            }
        }
    }
    issues
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEAM: &str = "---\nplaybook: posters\n---\n\n# Team\n\n## lead\n- kind: builder\n\n## maker\n- kind: actor\n- of: [[lead]]\n";

    fn step(actor: &str, builder: &str) -> Vec<StepSpec> {
        steps_in("make", &format!("---\nphase: make\n---\n\n# Make\n\n## sizes\n- actor: [[{actor}]]\n- builder: [[{builder}]]\n- does: makes two sizes\n- done when: both are there\n")).0
    }

    #[test]
    fn a_step_says_who_does_it_and_when_it_is_done() {
        let s = &step("maker", "lead")[0];
        assert_eq!((s.name.as_str(), s.actor.as_deref(), s.builder.as_deref()), ("sizes", Some("maker"), Some("lead")));
        assert_eq!((s.does.as_deref(), s.done_when.as_deref()), (Some("makes two sizes"), Some("both are there")));
    }

    #[test]
    fn a_team_that_does_not_fit_is_named() {
        let ok = step("maker", "lead");
        let check = |team: Option<&str>, steps: &[StepSpec], accountable: &str| team_issues(team, Some("lead"), &[("make", Some(accountable), steps)]).join("; ");
        assert_eq!(check(Some(TEAM), &ok, "lead"), "");
        for (team, steps, accountable, why) in [
            (Some(TEAM.replace("kind: builder", "kind: agent")), ok.clone(), "lead", "\"lead\" does not say whether"),
            (Some(TEAM.replace("kind: actor", "kind: nonsense")), ok.clone(), "lead", "\"maker\" does not say whether"),
            (Some(TEAM.replace("of: [[lead]]", "of: [[maker]]")), ok.clone(), "lead", "names \"maker\" as the builder behind it"),
            (Some(TEAM.replace("- of: [[lead]]\n", "")), ok.clone(), "lead", "does not say which builder"),
            (Some(format!("{TEAM}\n## maker\n- kind: actor\n- of: [[lead]]\n")), ok.clone(), "lead", "stands twice"),
            (Some(TEAM.to_string()), ok.clone(), "maker", "an AI actor is never accountable"),
            (Some(TEAM.to_string()), step("lead", "lead"), "lead", "no AI actor place"),
            (Some(TEAM.to_string()), step("maker", "maker"), "lead", "names \"maker\" as its builder"),
            (None, ok.clone(), "lead", "there is no team.md"),
        ] {
            let said = check(team.as_deref(), &steps, accountable);
            assert!(said.contains(why), "{why} is not in: {said}");
        }
    }

    #[test]
    fn the_rules_are_the_list_under_their_heading() {
        let text = "---\ntitle: x\n---\n\n# x\n\n- not this\n\n## Rules for every agent\n\n1. Keep the logo.\n2. Ask before you use a photo\n   that is not in [[the folder]].\n\n```\n- not code\n```\n\n## Notes\n\n- not this\n";
        assert_eq!(rules_in(text).0, ["Keep the logo.", "Ask before you use a photo that is not in the folder."]);
        assert!(rules_in(&format!("## Rules\n{}", "- one\n".repeat(51))).1[0].contains("51 rules"));
    }
}
