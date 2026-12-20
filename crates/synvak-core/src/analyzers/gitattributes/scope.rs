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
    b".zip", b".gz", b".tar", b".bz2", b".xz", b".7z", b".rar", b".jar", b".war", b".class",
    b".pyc", b".so", b".dll", b".dylib", b".exe", b".bin", b".wasm", b".sqlite", b".db", b".docx",
    b".xlsx", b".pptx",
];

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
];

/// Derives hiding severity (`High`/`Medium`/`Low`) from a `.gitattributes` pattern.
pub(super) fn hiding_severity(pattern: &[u8]) -> Severity {
    let lower: Vec<u8> = pattern.iter().map(u8::to_ascii_lowercase).collect();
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

fn is_broad_pattern(pat: &[u8]) -> bool {
    matches!(pat, b"*" | b"**" | b"**/*" | b"*.*" | b"/*")
        || pat.ends_with(b"/*")
        || pat.ends_with(b"/**")
        || pat.ends_with(b"/")
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}
