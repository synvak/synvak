//! Symlink resolution at its limits: too-deep directories and hop counts.

use synvak_core::RepoPath;
use synvak_core::git::{
    MAX_NESTING_DEPTH, MAX_SYMLINK_HOPS, MAX_TARGET_BYTES, MemId, MemTreeStore, Node, RawEntry,
    Resolution, SkipReason, TreeIndex, walk,
};

fn entry(name: &[u8], mode: u16, id: MemId) -> RawEntry<MemId> {
    RawEntry {
        name: name.to_vec(),
        mode,
        id,
    }
}

fn p(path: &str) -> RepoPath {
    RepoPath::new(path.as_bytes().to_vec()).expect("valid path")
}

/// `d` repeated `levels` times, joined by `/`.
fn deep(levels: usize) -> String {
    vec!["d"; levels].join("/")
}

#[test]
fn links_into_too_deep_directories_are_unanalyzed() {
    let mut s = MemTreeStore::new();
    let file = s.add_blob(Vec::new());
    let mut dir = s.add_tree(vec![entry(b"f", 0o100_644, file)]);
    for _ in 1..MAX_NESTING_DEPTH {
        dir = s.add_tree(vec![entry(b"d", 0o040_000, dir)]);
    }
    let too_deep = deep(MAX_NESTING_DEPTH);
    let parent = deep(MAX_NESTING_DEPTH - 1);
    let links = [
        (b"to_deep".as_slice(), too_deep.clone()),
        (b"to_deep_up", format!("{too_deep}/..")),
        (b"to_parent", parent.clone()),
        (b"to_missing", format!("{parent}/missing")),
    ];
    let mut root = vec![entry(b"d", 0o040_000, dir)];
    for (name, target) in &links {
        root.push(entry(
            name,
            0o120_000,
            s.add_blob(target.clone().into_bytes()),
        ));
    }
    let root = s.add_tree(root);
    let tree = walk(&s, Some(&root)).expect("walk");
    let skipped: Vec<(&[u8], SkipReason)> = tree
        .skipped
        .iter()
        .map(|k| (k.path.as_slice(), k.reason))
        .collect();
    assert_eq!(skipped, vec![(too_deep.as_bytes(), SkipReason::TooDeep)]);

    let index = TreeIndex::from_walk(&s, &tree).expect("index");
    assert_eq!(index.resolve(&p("to_deep")), Resolution::Unanalyzed);
    assert_eq!(index.resolve(&p("to_deep_up")), Resolution::Unanalyzed);
    // Only skipped entries live below this directory, but a checkout has it.
    assert_eq!(index.resolve(&p("to_parent")), Resolution::Path(p(&parent)));
    assert_eq!(index.resolve(&p("to_missing")), Resolution::Dangling);
}

/// Link names of the chain `l0 -> ... -> l{links-1} -> big`: `links` links
/// followed before `big` (oversized) is reached.
fn chain(links: usize) -> Vec<(String, String)> {
    (0..links)
        .map(|i| {
            let next = if i + 1 == links {
                "big".to_owned()
            } else {
                format!("l{}", i + 1)
            };
            (format!("l{i}"), next)
        })
        .collect()
}

#[test]
fn oversized_target_counts_as_a_hop_via_new() {
    let resolve = |links: usize| {
        let mut nodes: Vec<(RepoPath, Node)> = chain(links)
            .into_iter()
            .map(|(name, target)| (p(&name), Node::Symlink(target.into_bytes())))
            .collect();
        nodes.push((p("big"), Node::OversizedSymlink));
        TreeIndex::new(nodes).resolve(&p("l0"))
    };
    assert_eq!(resolve(MAX_SYMLINK_HOPS - 1), Resolution::InvalidTarget);
    assert_eq!(resolve(MAX_SYMLINK_HOPS), Resolution::TooManyHops);
}

#[test]
fn oversized_target_counts_as_a_hop_via_from_walk() {
    let resolve = |links: usize| {
        let mut s = MemTreeStore::new();
        let mut root: Vec<RawEntry<MemId>> = chain(links)
            .into_iter()
            .map(|(name, target)| {
                let id = s.add_blob(target.into_bytes());
                entry(name.as_bytes(), 0o120_000, id)
            })
            .collect();
        let big = s.add_blob(vec![b'a'; MAX_TARGET_BYTES + 1]);
        root.push(entry(b"big", 0o120_000, big));
        let root = s.add_tree(root);
        let tree = walk(&s, Some(&root)).expect("walk");
        TreeIndex::from_walk(&s, &tree)
            .expect("index")
            .resolve(&p("l0"))
    };
    assert_eq!(resolve(MAX_SYMLINK_HOPS - 1), Resolution::InvalidTarget);
    assert_eq!(resolve(MAX_SYMLINK_HOPS), Resolution::TooManyHops);
}
