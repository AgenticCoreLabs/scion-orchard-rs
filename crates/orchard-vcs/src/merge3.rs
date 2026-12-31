//! Putting two versions of a text together, line by line, on the version both started from.
//! The same steps as `src/truth/merge3.mjs` of the JavaScript version, so that both programs
//! make the same bytes and find the same conflicts. A line and its ending are two tokens:
//! tokens at even places are the text of a line, tokens at odd places its ending.

use std::collections::HashMap;

pub const MAX_BYTES: usize = 1 << 20;
const MAX_LINES: usize = 20_000;
const BINARY_WINDOW: usize = 8192;
const COST_CAP: isize = 2048;
const REFINE_MAX: usize = 4000;

/// One place of a conflict: the first line (from 1) and the number of lines, on each side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub base: (usize, usize),
    pub ours: (usize, usize),
    pub theirs: (usize, usize),
}

impl Place {
    pub fn to_json(&self) -> serde_json::Value {
        let side = |(start, count): (usize, usize)| serde_json::json!({ "start": start, "count": count });
        serde_json::json!({ "base": side(self.base), "ours": side(self.ours), "theirs": side(self.theirs) })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Merged {
    Clean(Vec<u8>),
    /// The kind: `lines`, `add-add`, `binary` or `too-large`.
    Conflict(&'static str, Vec<Place>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Hunk {
    a_start: usize,
    a_end: usize,
    b_start: usize,
    b_end: usize,
}

fn line_tokens(bytes: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let Some(nl) = bytes[at..].iter().position(|b| *b == b'\n').map(|n| n + at) else {
            out.push(&bytes[at..]);
            break;
        };
        let end = if nl > at && bytes[nl - 1] == b'\r' { nl - 1 } else { nl };
        out.push(&bytes[at..end]);
        out.push(&bytes[end..=nl]);
        at = nl + 1;
    }
    out
}

/// A point in the middle of the shortest way from `a` to `b`, or `None`.
fn bisect(a: &[u32], b: &[u32]) -> Option<(usize, usize)> {
    let (n, m) = (a.len() as isize, b.len() as isize);
    let max_d = (n + m + 1) / 2;
    let off = max_d.min(COST_CAP) + 1;
    let len = 2 * off + 1;
    let mut v1 = vec![-1isize; len as usize];
    let mut v2 = vec![-1isize; len as usize];
    v1[(off + 1) as usize] = 0;
    v2[(off + 1) as usize] = 0;
    let delta = n - m;
    let front = delta & 1 != 0;
    let (mut k1start, mut k1end, mut k2start, mut k2end) = (0, 0, 0, 0);
    for d in 0..max_d {
        let mut best = (-1isize, -1isize);
        let mut k1 = -d + k1start;
        while k1 <= d - k1end {
            let i = (off + k1) as usize;
            let mut x1 = if k1 == -d || (k1 != d && v1[i - 1] < v1[i + 1]) { v1[i + 1] } else { v1[i - 1] + 1 };
            let mut y1 = x1 - k1;
            while x1 < n && y1 < m && a[x1 as usize] == b[y1 as usize] {
                x1 += 1;
                y1 += 1;
            }
            v1[i] = x1;
            if x1 > n {
                k1end += 2;
            } else if y1 > m {
                k1start += 2;
            } else {
                if x1 + y1 > best.0 + best.1 {
                    best = (x1, y1);
                }
                if front {
                    let j = off + delta - k1;
                    if j >= 0 && j < len && v2[j as usize] != -1 && x1 >= n - v2[j as usize] {
                        return Some((x1 as usize, y1 as usize));
                    }
                }
            }
            k1 += 2;
        }
        let mut k2 = -d + k2start;
        while k2 <= d - k2end {
            let i = (off + k2) as usize;
            let mut x2 = if k2 == -d || (k2 != d && v2[i - 1] < v2[i + 1]) { v2[i + 1] } else { v2[i - 1] + 1 };
            let mut y2 = x2 - k2;
            while x2 < n && y2 < m && a[(n - 1 - x2) as usize] == b[(m - 1 - y2) as usize] {
                x2 += 1;
                y2 += 1;
            }
            v2[i] = x2;
            if x2 > n {
                k2end += 2;
            } else if y2 > m {
                k2start += 2;
            } else if !front {
                let j = off + delta - k2;
                if j >= 0 && j < len && v1[j as usize] != -1 {
                    let x1 = v1[j as usize];
                    if x1 >= n - x2 {
                        return Some((x1 as usize, (x1 - (delta - k2)) as usize));
                    }
                }
            }
            k2 += 2;
        }
        if d >= COST_CAP && best.0 >= 0 {
            return Some((best.0 as usize, best.1 as usize));
        }
    }
    None
}

fn diff_ids(a: &[u32], b: &[u32]) -> Vec<Hunk> {
    let mut ca = vec![false; a.len()];
    let mut cb = vec![false; b.len()];
    let mut stack = vec![(0, a.len(), 0, b.len())];
    while let Some((mut x0, mut x1, mut y0, mut y1)) = stack.pop() {
        while x0 < x1 && y0 < y1 && a[x0] == b[y0] {
            x0 += 1;
            y0 += 1;
        }
        while x1 > x0 && y1 > y0 && a[x1 - 1] == b[y1 - 1] {
            x1 -= 1;
            y1 -= 1;
        }
        let split = if x0 == x1 || y0 == y1 { None } else { bisect(&a[x0..x1], &b[y0..y1]) };
        match split {
            Some((x, y)) if (x, y) != (0, 0) && (x, y) != (x1 - x0, y1 - y0) => {
                stack.push((x0 + x, x1, y0 + y, y1));
                stack.push((x0, x0 + x, y0, y0 + y));
            }
            _ => {
                ca[x0..x1].fill(true);
                cb[y0..y1].fill(true);
            }
        }
    }
    let mut hunks = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && !ca[i] && !cb[j] {
            i += 1;
            j += 1;
            continue;
        }
        let (a_start, b_start) = (i, j);
        while i < a.len() && ca[i] {
            i += 1;
        }
        while j < b.len() && cb[j] {
            j += 1;
        }
        hunks.push(Hunk { a_start, a_end: i, b_start, b_end: j });
    }
    hunks
}

fn side_diff(bt: &[u32], st: &[u32]) -> Vec<Hunk> {
    let texts = |t: &[u32]| t.iter().step_by(2).copied().collect::<Vec<u32>>();
    let ending = |t: &[u32], line: usize| t.get(2 * line + 1).copied();
    let mut raw: Vec<Hunk> = Vec::new();
    let endings = |raw: &mut Vec<Hunk>, from_a: usize, to_a: usize, from_b: usize| {
        for (n, i) in (from_a..to_a).enumerate() {
            let j = from_b + n;
            if ending(bt, i) != ending(st, j) {
                raw.push(Hunk { a_start: 2 * i + 1, a_end: (2 * i + 2).min(bt.len()), b_start: 2 * j + 1, b_end: (2 * j + 2).min(st.len()) });
            }
        }
    };
    let (mut la, mut lb) = (0, 0);
    for h in diff_ids(&texts(bt), &texts(st)) {
        endings(&mut raw, la, h.a_start, lb);
        // A text without a last line ending has one token less: a line added after it starts
        // at the end of the tokens, never behind it.
        let (a0, a1) = ((2 * h.a_start).min(bt.len()), (2 * h.a_end).min(bt.len()));
        let (b0, b1) = ((2 * h.b_start).min(st.len()), (2 * h.b_end).min(st.len()));
        if a1 > a0 && b1 > b0 && a1 - a0 + b1 - b0 <= REFINE_MAX {
            raw.extend(diff_ids(&bt[a0..a1], &st[b0..b1]).into_iter().map(|s| Hunk {
                a_start: a0 + s.a_start,
                a_end: a0 + s.a_end,
                b_start: b0 + s.b_start,
                b_end: b0 + s.b_end,
            }));
        } else {
            raw.push(Hunk { a_start: a0, a_end: a1, b_start: b0, b_end: b1 });
        }
        la = h.a_end;
        lb = h.b_end;
    }
    endings(&mut raw, la, bt.len().div_ceil(2), lb);
    // Changes that touch on the same side are one change.
    let mut hunks: Vec<Hunk> = Vec::new();
    for h in raw {
        match hunks.last_mut() {
            Some(last) if last.a_end == h.a_start && last.b_end == h.b_start => {
                last.a_end = h.a_end;
                last.b_end = h.b_end;
            }
            _ => hunks.push(h),
        }
    }
    slide_to_line_starts(&mut hunks, bt, st);
    hunks
}

fn slide_to_line_starts(hunks: &mut [Hunk], a: &[u32], b: &[u32]) {
    for k in 0..hunks.len() {
        let h = hunks[k];
        if h.a_start.is_multiple_of(2) {
            continue;
        }
        let prev = k.checked_sub(1).map(|p| hunks[p]);
        let next = hunks.get(k + 1).copied();
        let ins = h.a_start == h.a_end;
        if !ins && h.b_start != h.b_end {
            continue;
        }
        let (x, s, e) = if ins { (b, h.b_start, h.b_end) } else { (a, h.a_start, h.a_end) };
        let (other_len, other_at) = if ins { (a.len(), h.a_start) } else { (b.len(), h.b_start) };
        let room_down = e < x.len() && other_at < other_len && next.is_none_or(|n| n.a_start > h.a_end + 1 && n.b_start > h.b_end + 1);
        if room_down && x[s] == x[e] {
            hunks[k] = Hunk { a_start: h.a_start + 1, a_end: h.a_end + 1, b_start: h.b_start + 1, b_end: h.b_end + 1 };
            continue;
        }
        let room_up = s > 0 && other_at > 0 && prev.is_none_or(|p| p.a_end + 1 < h.a_start && p.b_end + 1 < h.b_start);
        if room_up && x[s - 1] == x[e - 1] {
            hunks[k] = Hunk { a_start: h.a_start - 1, a_end: h.a_end - 1, b_start: h.b_start - 1, b_end: h.b_end - 1 };
        }
    }
}

fn collide(x: &Hunk, y: &Hunk) -> bool {
    if x.a_start < y.a_end && y.a_start < x.a_end {
        return true;
    }
    let p = if x.a_end == y.a_start {
        x.a_end
    } else if y.a_end == x.a_start {
        y.a_end
    } else {
        return false;
    };
    let ending_only = |h: &Hunk| h.a_end - h.a_start == 1 && h.a_start % 2 == 1 && h.b_end - h.b_start == 1;
    p % 2 == 1 || !(ending_only(x) || ending_only(y))
}

fn lines(s: usize, e: usize) -> (usize, usize) {
    let start = s / 2 + 1;
    if s == e {
        return (start, s % 2);
    }
    (start, (e - 1) / 2 + 2 - start)
}

struct Cluster {
    lo: usize,
    hi: usize,
    members: Vec<(usize, Hunk)>,
}

/// `base`: the version both sides started from, or `None` when both added the file.
pub fn merge3(base: Option<&[u8]>, ours: &[u8], theirs: &[u8]) -> Merged {
    if ours == theirs || base == Some(theirs) {
        return Merged::Clean(ours.to_vec());
    }
    if base == Some(ours) {
        return Merged::Clean(theirs.to_vec());
    }
    let sides: Vec<&[u8]> = base.into_iter().chain([ours, theirs]).collect();
    if sides.iter().any(|s| s[..s.len().min(BINARY_WINDOW)].contains(&0)) {
        return Merged::Conflict("binary", vec![]);
    }
    if sides.iter().any(|s| s.len() > MAX_BYTES) {
        return Merged::Conflict("too-large", vec![]);
    }
    let bt = base.map(line_tokens).unwrap_or_default();
    let (ot, tt) = (line_tokens(ours), line_tokens(theirs));
    if [&bt, &ot, &tt].iter().any(|t| t.len().div_ceil(2) > MAX_LINES) {
        return Merged::Conflict("too-large", vec![]);
    }
    if base.is_none() {
        return Merged::Conflict("add-add", vec![Place { base: (1, 0), ours: lines(0, ot.len()), theirs: lines(0, tt.len()) }]);
    }
    let mut ids: HashMap<&[u8], u32> = HashMap::new();
    let (bi, oi, ti) = (intern(&mut ids, &bt), intern(&mut ids, &ot), intern(&mut ids, &tt));

    let mut all: Vec<(usize, Hunk)> = side_diff(&bi, &oi).into_iter().map(|h| (0, h)).chain(side_diff(&bi, &ti).into_iter().map(|h| (1, h))).collect();
    all.sort_by_key(|(side, h)| (h.a_start, h.a_end, *side));
    let mut clusters: Vec<Cluster> = Vec::new();
    for (side, h) in all {
        match clusters.last_mut() {
            Some(cur) if cur.members.iter().any(|(s, m)| *s != side && collide(m, &h)) => {
                cur.members.push((side, h));
                cur.lo = cur.lo.min(h.a_start);
                cur.hi = cur.hi.max(h.a_end);
            }
            _ => clusters.push(Cluster { lo: h.a_start, hi: h.a_end, members: vec![(side, h)] }),
        }
    }

    let side_tokens = [&ot, &tt];
    let mut delta = [0isize, 0isize];
    let mut out: Vec<u8> = Vec::with_capacity(ours.len().max(theirs.len()));
    let mut conflicts = Vec::new();
    let mut at = 0;
    for c in &clusters {
        let mut range = [(0usize, 0usize); 2];
        for s in 0..2 {
            let start = c.lo as isize + delta[s];
            for (_, m) in c.members.iter().filter(|(side, _)| *side == s) {
                delta[s] += (m.b_end - m.b_start) as isize - (m.a_end - m.a_start) as isize;
            }
            range[s] = (start as usize, (c.hi as isize + delta[s]) as usize);
        }
        let first = c.members[0].0;
        let take = if c.members.iter().all(|(s, _)| *s == first) {
            first
        } else if oi[range[0].0..range[0].1] == ti[range[1].0..range[1].1] {
            0
        } else {
            conflicts.push(Place { base: lines(c.lo, c.hi), ours: lines(range[0].0, range[0].1), theirs: lines(range[1].0, range[1].1) });
            continue;
        };
        if !conflicts.is_empty() {
            continue;
        }
        bt[at..c.lo].iter().chain(&side_tokens[take][range[take].0..range[take].1]).for_each(|t| out.extend_from_slice(t));
        at = c.hi;
    }
    if !conflicts.is_empty() {
        return Merged::Conflict("lines", conflicts);
    }
    bt[at..].iter().for_each(|t| out.extend_from_slice(t));
    Merged::Clean(out)
}

fn intern<'a>(ids: &mut HashMap<&'a [u8], u32>, tokens: &[&'a [u8]]) -> Vec<u32> {
    let mut one = |t: &&'a [u8]| {
        let next = ids.len() as u32;
        *ids.entry(t).or_insert(next)
    };
    tokens.iter().map(&mut one).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean(b: &str, o: &str, t: &str) -> String {
        match merge3(Some(b.as_bytes()), o.as_bytes(), t.as_bytes()) {
            Merged::Clean(x) => String::from_utf8(x).unwrap(),
            Merged::Conflict(kind, places) => panic!("a conflict: {kind} {places:?}"),
        }
    }

    #[test]
    fn puts_two_sides_together_and_finds_conflicts() {
        assert_eq!(clean("a\nb\nc\n", "A\nb\nc\n", "a\nb\nC\n"), "A\nb\nC\n");
        assert_eq!(clean("a\nb\nc", "a\nb\nc\nd", "x\na\nb\nc"), "x\na\nb\nc\nd");
        assert_eq!(clean("a\r\nb\r\n", "a\r\nb\r\nc\r\n", "z\r\nb\r\n"), "z\r\nb\r\nc\r\n");
        let c = merge3(Some(b"a\nb\nc\n"), b"a\nX\nc\n", b"a\nY\nc\n");
        assert_eq!(c, Merged::Conflict("lines", vec![Place { base: (2, 1), ours: (2, 1), theirs: (2, 1) }]));
        assert!(matches!(merge3(None, b"a\n", b"b\n"), Merged::Conflict("add-add", _)));
        assert!(matches!(merge3(Some(b"a"), b"a\0b", b"c"), Merged::Conflict("binary", _)));
    }
}
