//! Pattern scope severity and built-in Git driver allowlists for A9.

use crate::finding::Severity;

/// Built-in Git hunk-header `diff=<driver>` names (from `gitattributes(5)`).
pub(super) const BUILTIN_DIFF_DRIVERS: &[&[u8]] = &[
    b"ada",
    b"bash",
    b"bibtex",
    b"cpp",
    b"csharp",
    b"css",
    b"dts",
    b"elixir",
    b"fortran",
    b"fountain",
    b"golang",
    b"html",
    b"java",
    b"kotlin",
    b"markdown",
    b"matlab",
    b"objc",
    b"pascal",
    b"perl",
    b"php",
    b"python",
    b"r",
    b"ruby",
    b"rust",
    b"scheme",
    b"solidity",
    b"tex",
];

/// Extensions representing non-code binary assets where `binary`/`-diff` is routine.
const BINARY_ASSET_EXTS: &[&[u8]] = &[
    b".png", b".jpg", b".jpeg", b".gif", b".webp", b".ico", b".bmp", b".tiff", b".tif", b".pdf",
    b".woff", b".woff2", b".ttf", b".otf", b".eot", b".mp3", b".mp4", b".wav", b".ogg", b".webm",
    b".zip", b".gz", b".tar", b".bz2", b".xz", b".7z", b".rar", b".sqlite", b".db", b".docx",
    b".xlsx", b".pptx",
];
// Executable/bytecode artifacts (.wasm .jar .war .class .pyc .so .dll .dylib .exe .bin) are
// deliberately absent: hiding their diffs conceals runnable code, so they must not be Low.

/// Extensions indicating code, scripts, CI, or structured configs.
const CODE_OR_CONFIG_EXTS: &[&[u8]] = &[
    b".rs", b".ts", b".tsx", b".js", b".jsx", b".mjs", b".cjs", b".py", b".go", b".java", b".kt",
    b".c", b".cc", b".cpp", b".h", b".hpp", b".cs", b".rb", b".php", b".sh", b".bash", b".zsh",
    b".ps1", b".bat", b".cmd", b".yml", b".yaml", b".json", b".jsonc", b".toml", b".ini", b".cfg",
    b".conf", b".xml", b".sql", b".tf", b".hcl", b".nix", b".lua", b".pl", b".swift", b".scala",
    b".ex", b".exs", b".zig", b".sol",
];

const SENSITIVE_PATH_MARKERS: &[&[u8]] = &[
    b".github",
    b".vscode",
    b".git",
    b".env",
    b".envrc",
    b"makefile",
    b"dockerfile",
    b"cargo.toml",
    b"package.json",
    b"codeowners",
    b"synvak.toml",
    // Hooks, CI definitions, and build/dependency manifests are executable code in
    // practice even without a code extension.
    b".husky/",
    b".githooks/",
    b"jenkinsfile",
    b"gemfile",
    b"rakefile",
    b"vagrantfile",
    b"pipfile",
    b"procfile",
    b"brewfile",
    b"podfile",
    b"fastfile",
    b"justfile",
    b"taskfile",
    b".circleci/",
    b".gitlab-ci",
    b"azure-pipelines",
    b".buildkite/",
    b".travis.yml",
    b"bitbucket-pipelines",
    b".drone.yml",
    b"cloudbuild",
    b"dangerfile",
    b"build.gradle",
    b"pom.xml",
    b"cmakelists",
    b"meson.build",
    b"sconstruct",
    b".npmrc",
    b".yarnrc",
    b".pre-commit-config",
];

/// Derives hiding severity (`High`/`Medium`/`Low`) from a `.gitattributes` pattern.
pub(super) fn hiding_severity(pattern: &[u8]) -> Severity {
    // Git's wildmatch treats `\x` as literal `x`, so `a.j\s` matches `a.js`; classify the
    // unescaped form or an attacker can dodge the extension checks with a backslash.
    let lower: Vec<u8> = unescape(pattern)
        .iter()
        .map(u8::to_ascii_lowercase)
        .collect();
    let s = lower.as_slice();
    if is_broad_pattern(s)
        || CODE_OR_CONFIG_EXTS.iter().any(|ext| s.ends_with(ext))
        || SENSITIVE_PATH_MARKERS
            .iter()
            .any(|marker| contains_bytes(s, marker))
    {
        return Severity::High;
    }
    if BINARY_ASSET_EXTS.iter().any(|ext| s.ends_with(ext)) {
        return Severity::Low;
    }
    // Fail closed on wildcard/character-class basenames (`?*`, `*.r[s]`, `src/*.*`)
    // that did not match a literal binary-asset extension above.
    let base = s.rsplit(|&b| b == b'/').next().unwrap_or(s);
    if base.iter().any(|&b| matches!(b, b'*' | b'?' | b'[')) {
        return Severity::High;
    }
    Severity::Medium
}

/// Drops each `\` and keeps the byte after it; a trailing lone `\` is kept.
fn unescape(pattern: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(pattern.len());
    let mut iter = pattern.iter().copied();
    while let Some(b) = iter.next() {
        if b == b'\\'
            && let Some(next) = iter.next()
        {
            out.push(next);
        } else {
            out.push(b);
        }
    }
    out
}

fn is_broad_pattern(pat: &[u8]) -> bool {
    matches!(pat, b"*" | b"**" | b"**/*" | b"*.*" | b"/*")
        || pat.ends_with(b"/*")
        || pat.ends_with(b"/**")
        || pat.ends_with(b"/")
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}
