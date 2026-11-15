//! Compiles the Slint markup: the main window (used by the library) and the gallery (used only by
//! `examples/gallery.rs`, which includes the generated file from `OUT_DIR`).

fn main() {
    // The gallery first: the environment variable that `slint::include_modules!` reads names the
    // file compiled last, which must be the main window.
    let gallery = slint_build::CompilerConfiguration::new().with_style("fluent".into());
    slint_build::compile_with_config("ui/gallery.slint", gallery).expect("the gallery compiles");
    // `std-widgets` is imported only for the scroll bars (`ListView`, `ScrollView`) and the colour
    // scheme; every other component is drawn from the palette.
    let config = slint_build::CompilerConfiguration::new().with_style("fluent".into());
    slint_build::compile_with_config("ui/main.slint", config).expect("the Slint markup compiles");
}
