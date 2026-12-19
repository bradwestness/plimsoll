//! Mermaid `## Topology` (`flowchart LR|RL|TB|TD|BT`) parser and cycle detector (`SPEC.md` §9.3).

use std::collections::{BTreeMap, BTreeSet};

use crate::spec::directives::is_canonical_capability;

/// A single directed edge parsed from a Mermaid `## Topology` flowchart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologyEdge {
    /// Source node identifier.
    pub from: String,
    /// Destination node identifier.
    pub to: String,
    /// Canonical lowercase capability labels attached to the edge (`-->|alloc, io|`).
    pub capabilities: Vec<String>,
}

/// Parsed Mermaid `flowchart` graph from `## Topology`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologyGraph {
    /// Flowchart direction (`LR`, `RL`, `TB`, `TD`, or `BT`).
    pub direction: String,
    /// Ordered list of directed edges.
    pub edges: Vec<TopologyEdge>,
}

/// Parses a Mermaid `## Topology` `flowchart` block.
pub fn parse_mermaid_topology(mermaid: &str) -> Result<TopologyGraph, String> {
    let mut direction: Option<String> = None;
    let mut edges = Vec::new();

    for (idx, raw) in mermaid.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with("%%") {
            continue;
        }
        if direction.is_none() {
            let mut parts = line.split_whitespace();
            let kw = parts.next().unwrap_or("");
            let dir = parts.next().unwrap_or("");
            if !kw.eq_ignore_ascii_case("flowchart")
                || !matches!(
                    dir.to_ascii_uppercase().as_str(),
                    "LR" | "RL" | "TB" | "TD" | "BT"
                )
                || parts.next().is_some()
            {
                return Err(format!(
                    "line {line_no}: '## Topology' must start with 'flowchart LR|RL|TB|TD|BT', got '{line}'"
                ));
            }
            direction = Some(dir.to_ascii_uppercase());
            continue;
        }
        if let Some(edge) = parse_topology_edge(line, line_no)? {
            edges.push(edge);
        }
    }

    let Some(dir) = direction else {
        return Err("'## Topology' block is empty; expected 'flowchart LR|RL|TB|TD|BT'".into());
    };
    Ok(TopologyGraph {
        direction: dir,
        edges,
    })
}

fn parse_topology_edge(line: &str, line_no: usize) -> Result<Option<TopologyEdge>, String> {
    let Some((lhs, rhs)) = line.split_once("-->") else {
        if is_valid_node_decl(line) {
            return Ok(None);
        }
        return Err(format!(
            "line {line_no}: malformed '## Topology' statement '{line}' (expected 'A -->|caps| B' or 'A --> B')"
        ));
    };
    let from = extract_node_id(lhs).ok_or_else(|| {
        format!("line {line_no}: missing or invalid source node in '## Topology' edge '{line}'")
    })?;
    let rhs = rhs.trim();
    let (capabilities, to_raw) = if let Some(after_open) = rhs.strip_prefix('|') {
        let Some((cap_str, rest)) = after_open.split_once('|') else {
            return Err(format!(
                "line {line_no}: unterminated capability label '|...|' in '## Topology' edge '{line}'"
            ));
        };
        let mut caps = Vec::new();
        for tok in cap_str.split(',') {
            let clean = tok.trim().trim_matches('`').trim().to_ascii_lowercase();
            if clean.is_empty() {
                continue;
            }
            if !is_canonical_capability(&clean) {
                return Err(format!(
                    "line {line_no}: unknown or removed capability '{clean}' on '## Topology' edge '{from} -> ...'"
                ));
            }
            caps.push(clean);
        }
        if caps.is_empty() {
            return Err(format!(
                "line {line_no}: empty capability label '| |' in '## Topology' edge '{line}'"
            ));
        }
        (caps, rest.trim())
    } else {
        (Vec::new(), rhs)
    };
    let to = extract_node_id(to_raw).ok_or_else(|| {
        format!("line {line_no}: missing or invalid target node in '## Topology' edge '{line}'")
    })?;
    Ok(Some(TopologyEdge {
        from,
        to,
        capabilities,
    }))
}

fn extract_node_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        return None;
    }
    let id = trimmed
        .split(['[', '(', '{'])
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches('`');
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'/' | b':'))
    {
        return None;
    }
    Some(id.to_string())
}

fn is_valid_node_decl(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.eq_ignore_ascii_case("end") || trimmed.starts_with("subgraph ") {
        return true;
    }
    extract_node_id(trimmed).is_some()
        && (trimmed.contains('[') || trimmed.contains('(') || trimmed.contains('{'))
}

/// Detects any directed cycle in `edges` (including self-loops) and returns the cycle node path.
pub(crate) fn detect_topology_cycle(edges: &[TopologyEdge]) -> Option<Vec<String>> {
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut nodes: BTreeSet<&str> = BTreeSet::new();
    for e in edges {
        adj.entry(e.from.as_str()).or_default().push(e.to.as_str());
        nodes.insert(e.from.as_str());
        nodes.insert(e.to.as_str());
    }
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    let mut stack: Vec<&str> = Vec::new();
    for node in nodes {
        if state.get(node).copied().unwrap_or(0) == 0
            && let Some(cycle) = dfs_cycle(node, &adj, &mut state, &mut stack)
        {
            return Some(cycle);
        }
    }
    None
}

fn dfs_cycle<'a>(
    node: &'a str,
    adj: &BTreeMap<&'a str, Vec<&'a str>>,
    state: &mut BTreeMap<&'a str, u8>,
    stack: &mut Vec<&'a str>,
) -> Option<Vec<String>> {
    state.insert(node, 1);
    stack.push(node);
    if let Some(neighbors) = adj.get(node) {
        for &next in neighbors {
            match state.get(next).copied().unwrap_or(0) {
                1 => {
                    let pos = stack.iter().position(|&n| n == next).unwrap_or(0);
                    let mut path: Vec<String> =
                        stack[pos..].iter().map(|s| (*s).to_string()).collect();
                    path.push(next.to_string());
                    return Some(path);
                }
                0 => {
                    if let Some(cycle) = dfs_cycle(next, adj, state, stack) {
                        return Some(cycle);
                    }
                }
                _ => {}
            }
        }
    }
    stack.pop();
    state.insert(node, 2);
    None
}
