//! Compiles the Slint markup of the main window.

fn main() {
    // No standard widgets are used, so the style only matters for the defaults of `Window`.
    let config = slint_build::CompilerConfiguration::new().with_style("fluent".into());
    slint_build::compile_with_config("ui/main.slint", config).expect("the Slint markup compiles");
}
