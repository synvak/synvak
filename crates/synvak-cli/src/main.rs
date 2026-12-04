#![forbid(unsafe_code)]

//! CLI entrypoint for `synvak`.

fn main() {
    println!("synvak {}", synvak_core::ENGINE_VERSION);
}

#[cfg(test)]
mod tests {
    #[test]
    fn cli_links_core_version() {
        assert!(!synvak_core::ENGINE_VERSION.is_empty());
    }
}
